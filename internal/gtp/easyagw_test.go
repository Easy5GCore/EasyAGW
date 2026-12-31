package gtp

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vectorcore/twag/internal/config"
	"github.com/vectorcore/twag/internal/metrics"
	"github.com/vectorcore/twag/internal/session"
)

func TestPCORequestEncoding(t *testing.T) {
	ie := pcoRequest()
	want := []byte{0x80, 0x00, 0x0c, 0x00, 0x00, 0x0d, 0x00}
	if ie.Type != 78 || !bytes.Equal(ie.Payload, want) {
		t.Fatalf("PCO request = type %d payload % x, want type 78 payload % x", ie.Type, ie.Payload, want)
	}
}

func TestParsePCO(t *testing.T) {
	payload := []byte{0x80,
		0x00, 0x0c, 4, 10, 10, 1, 5, // P-CSCF 1
		0x00, 0x0c, 4, 10, 10, 1, 6, // P-CSCF 2
		0x00, 0x0d, 4, 10, 10, 0, 53, // DNS
		0x00, 0x01, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, // P-CSCF IPv6 container ignored (length 16)
		0xff, 0x00, 0, // unknown empty container
	}
	pcscf, dns := parsePCO(payload)
	if len(pcscf) != 2 || pcscf[0].String() != "10.10.1.5" || pcscf[1].String() != "10.10.1.6" {
		t.Fatalf("pcscf = %v", pcscf)
	}
	if len(dns) != 1 || dns[0].String() != "10.10.0.53" {
		t.Fatalf("dns = %v", dns)
	}
	if p, d := parsePCO([]byte{0x00, 0x00, 0x0c, 4, 1, 2, 3, 4}); p != nil || d != nil {
		t.Fatal("PCO without the extension bit must be ignored")
	}
	if p, d := parsePCO(nil); p != nil || d != nil {
		t.Fatal("empty PCO")
	}
	// truncated container: keep what was parsed before it
	p, _ := parsePCO([]byte{0x80, 0x00, 0x0c, 4, 10, 10, 1, 5, 0x00, 0x0c, 4, 10})
	if len(p) != 1 {
		t.Fatalf("truncated PCO pcscf = %v", p)
	}
}

func payloadIEs(t *testing.T, client *GTPClient, sess *session.Session) []gtpv2IE {
	t.Helper()
	ies, err := decodeIEs(client.createSessionPayload(sess, 1, 2))
	if err != nil {
		t.Fatal(err)
	}
	return ies
}

func TestCreateSessionRequestCarriesPCOPCSCFOnlyInNativeIMSMode(t *testing.T) {
	client := &GTPClient{cfg: config.PGWConfig{LocalGTPCIP: "203.0.113.52", LocalGTPUIP: "203.0.113.52", APN: "internet"}}
	base := session.Session{IMSI: "001010000000001", APN: "ims", Realm: "epc.mnc001.mcc001.3gppnetwork.org"}

	native := base
	native.WiFiMode = config.WiFiModeNativeIMS
	pco, ok := findIE(payloadIEs(t, client, &native), iePCO, 0)
	if !ok || !bytes.Equal(pco.Payload, pcoRequest().Payload) {
		t.Fatalf("native_ims request must carry the P-CSCF/DNS PCO, got ok=%v payload=% x", ok, pco.Payload)
	}

	internet := base
	internet.WiFiMode = config.WiFiModeInternetViaEPDG
	pco, ok = findIE(payloadIEs(t, client, &internet), iePCO, 0)
	if !ok || !bytes.Equal(pco.Payload, pcoDNSRequest().Payload) {
		t.Fatalf("internet_via_epdg request must carry the DNS-only PCO, got ok=%v payload=% x", ok, pco.Payload)
	}
	if bytes.Equal(pcoDNSRequest().Payload, pcoRequest().Payload) {
		t.Fatal("the DNS-only PCO must not ask for a P-CSCF")
	}
	legacy := base // no mode set
	if pco, ok := findIE(payloadIEs(t, client, &legacy), iePCO, 0); !ok || !bytes.Equal(pco.Payload, pcoDNSRequest().Payload) {
		t.Fatal("request without a Wi-Fi mode must carry the DNS-only PCO")
	}
}

func apnString(ie gtpv2IE) string {
	var parts []string
	b := ie.Payload
	for len(b) > 0 {
		l := int(b[0])
		parts = append(parts, string(b[1:1+l]))
		b = b[1+l:]
	}
	return strings.Join(parts, ".")
}

func TestSessionAPNOverridesGlobalAPN(t *testing.T) {
	client := &GTPClient{cfg: config.PGWConfig{LocalGTPCIP: "203.0.113.52", LocalGTPUIP: "203.0.113.52", APN: "internet"}}
	ie, _ := findIE(payloadIEs(t, client, &session.Session{IMSI: "001010000000001", APN: "wifi"}), ieAPN, 0)
	if got := apnString(ie); got != "wifi" {
		t.Fatalf("APN = %q, want the session (SSID policy) APN", got)
	}
	ie, _ = findIE(payloadIEs(t, client, &session.Session{IMSI: "001010000000001"}), ieAPN, 0)
	if got := apnString(ie); got != "internet" {
		t.Fatalf("APN = %q, want the configured default", got)
	}
}

func TestParseCreateSessionResponseStoresPCO(t *testing.T) {
	client := &GTPClient{cfg: config.PGWConfig{RemotePGWGTPCIP: "198.51.100.37", RemotePGWGTPUIP: "198.51.100.37"}}
	resp := gtpv2Message{Type: gtpv2CreateSessionResp, HasTEID: true, TEID: 1, Sequence: 1, Payload: encodeIEs(
		gtpv2IE{Type: ieCause, Payload: []byte{causeRequestAccepted, 0}},
		gtpv2IE{Type: iePCO, Payload: []byte{0x80, 0x00, 0x0c, 4, 10, 10, 1, 5, 0x00, 0x0d, 4, 10, 10, 0, 53}},
		fteidIE(1, ifaceS2aPGWGTPC, 0x11, net.ParseIP("198.51.100.37")),
		paaIE(net.ParseIP("10.10.70.7")),
	)}
	result, _, err := client.parseCreateSessionResponse(resp, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.PCSCF) != 1 || result.PCSCF[0].String() != "10.10.1.5" || len(result.DNS) != 1 || result.DNS[0].String() != "10.10.0.53" {
		t.Fatalf("PCO result = pcscf %v dns %v", result.PCSCF, result.DNS)
	}
}

// TS 29.274 7.2.2: the PGW S2a GTP-C F-TEID is top-level instance 1 (interface
// type 36) and the PGW S2a-U F-TEID is bearer context instance 5 (type 37).
// The parser matches by interface type first and falls back to the standard
// instances, so a peer using other instances or a wrong interface type works.
func TestCreateSessionResponseFTEIDSpecAndFallbacks(t *testing.T) {
	client := &GTPClient{log: slog.New(slog.DiscardHandler), cfg: config.PGWConfig{RemotePGWGTPCIP: "198.51.100.37", RemotePGWGTPUIP: "198.51.100.38"}}
	pgwIP := net.ParseIP("198.51.100.40")
	build := func(ctrl, user gtpv2IE) gtpv2Message {
		return gtpv2Message{Type: gtpv2CreateSessionResp, HasTEID: true, TEID: 1, Sequence: 1, Payload: encodeIEs(
			gtpv2IE{Type: ieCause, Payload: []byte{causeRequestAccepted, 0}},
			ctrl, paaIE(net.ParseIP("10.10.70.7")),
			gtpv2IE{Type: ieBearerContext, Payload: encodeIEs(uint8IE(ieEBI, 5), user)},
		)}
	}
	cases := map[string]struct{ ctrl, user gtpv2IE }{
		"standard instances 1 and 5":                {fteidIE(1, ifaceS2aPGWGTPC, 0xaa, pgwIP), fteidIE(5, ifaceS2aPGWGTPU, 0xbb, pgwIP)},
		"non-standard instances, type decides":      {fteidIE(0, ifaceS2aPGWGTPC, 0xaa, pgwIP), fteidIE(2, ifaceS2aPGWGTPU, 0xbb, pgwIP)},
		"standard instances, other interface types": {fteidIE(1, 32, 0xaa, pgwIP), fteidIE(5, 33, 0xbb, pgwIP)},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			res, _, err := client.parseCreateSessionResponse(build(c.ctrl, c.user), 2)
			if err != nil {
				t.Fatal(err)
			}
			if res.GTPCTEID != 0xaa || res.RemoteGTPUTEID != 0xbb {
				t.Fatalf("teids = %#x/%#x", res.GTPCTEID, res.RemoteGTPUTEID)
			}
			if res.PGWControlIP.String() != "198.51.100.40" || res.PGWUserIP.String() != "198.51.100.40" {
				t.Fatalf("addresses = %v/%v", res.PGWControlIP, res.PGWUserIP)
			}
		})
	}
}

func TestCauseNameAndFailureClass(t *testing.T) {
	if CauseName(16) != "request_accepted" || CauseName(78) != "missing_or_unknown_apn" || CauseName(200) != "cause_200" {
		t.Fatal("CauseName mapping")
	}
	if got := createFailureCause(&GTPError{Cause: 93}); got != "apn_access_denied" {
		t.Fatalf("gtp error class = %s", got)
	}
	if createFailureCause(context.DeadlineExceeded) != "timeout" || createFailureCause(context.Canceled) != "canceled" || createFailureCause(errors.New("x")) != "error" {
		t.Fatal("failure classes")
	}
}

func TestCreateSessionEndToEndRecordsPCOAndMetrics(t *testing.T) {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close() //nolint:errcheck
	seen := make(chan []gtpv2IE, 1)
	go func() {
		req, peer := readGTPv2FromUDP(t, conn)
		ies, _ := decodeIEs(req.Payload)
		seen <- ies
		writeGTPv2ToUDP(t, conn, peer, gtpv2Message{Type: gtpv2CreateSessionResp, HasTEID: true, TEID: 5, Sequence: req.Sequence, Payload: encodeIEs(
			gtpv2IE{Type: ieCause, Payload: []byte{causeRequestAccepted, 0}},
			gtpv2IE{Type: iePCO, Payload: []byte{0x80, 0x00, 0x0c, 4, 10, 10, 1, 5}},
			fteidIE(1, ifaceS2aPGWGTPC, 0x42, net.ParseIP("127.0.0.1")),
			paaIE(net.ParseIP("10.10.70.9")),
			gtpv2IE{Type: ieBearerContext, Payload: encodeIEs(uint8IE(ieEBI, 5), fteidIE(5, ifaceS2aPGWGTPU, 0x43, net.ParseIP("127.0.0.1")))},
		)})
	}()
	client, err := newGTP(config.PGWConfig{LocalGTPCPort: freeLocalUDPPort(t), LocalGTPCIP: "127.0.0.1", LocalGTPUIP: "127.0.0.1", RemotePGWGTPCIP: "127.0.0.1", RemotePGWGTPUIP: "127.0.0.1", APN: "internet"},
		config.GTPEchoConfig{}, slog.New(slog.DiscardHandler), conn.LocalAddr().(*net.UDPAddr).Port)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close() //nolint:errcheck

	okBefore := metrics.Default.Value("easyagw_s2a_create_total", "ok", "request_accepted")
	latBefore := metrics.Default.HistogramCount("easyagw_s2a_create_seconds")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	res, err := client.CreateSession(ctx, &session.Session{ID: "x", IMSI: "001010000000001", APN: "ims", WiFiMode: config.WiFiModeNativeIMS, Realm: "epc.mnc001.mcc001.3gppnetwork.org"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.PCSCF) != 1 || res.PCSCF[0].String() != "10.10.1.5" || res.GTPCTEID != 0x42 || res.RemoteGTPUTEID != 0x43 {
		t.Fatalf("result = %+v", res)
	}
	if _, ok := findIE(<-seen, iePCO, 0); !ok {
		t.Fatal("request on the wire had no PCO")
	}
	if metrics.Default.Value("easyagw_s2a_create_total", "ok", "request_accepted") != okBefore+1 || metrics.Default.HistogramCount("easyagw_s2a_create_seconds") != latBefore+1 {
		t.Fatal("create metrics not recorded")
	}
}

func TestCreateSessionTimeoutRecordsFailureMetric(t *testing.T) {
	silent := silentUDPAddr(t)
	client := newTestGTPClient(t, silent, config.GTPEchoConfig{})
	before := metrics.Default.Value("easyagw_s2a_create_total", "error", "timeout")
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	if _, err := client.CreateSession(ctx, &session.Session{ID: "x", IMSI: "001010000000001", APN: "ims", Realm: "epc.mnc001.mcc001.3gppnetwork.org"}); err == nil {
		t.Fatal("expected timeout")
	}
	if metrics.Default.Value("easyagw_s2a_create_total", "error", "timeout") != before+1 {
		t.Fatal("timeout not counted")
	}
}

func TestServingNetworkUsesConfiguredMNCLength(t *testing.T) {
	ie, ok := servingNetworkIE("001", "01", "epc.mnc001.mcc001.3gppnetwork.org")
	if !ok || !bytes.Equal(ie.Payload, []byte{0x00, 0xf1, 0x10}) {
		t.Fatalf("2-digit MNC payload = % x ok=%v", ie.Payload, ok)
	}
	ie, _ = servingNetworkIE("310", "260", "")
	if !bytes.Equal(ie.Payload, []byte{0x13, 0x00, 0x62}) {
		t.Fatalf("3-digit MNC payload = % x", ie.Payload)
	}
	// realm fallback when nothing is configured: 3-digit MNC
	ie, ok = servingNetworkIE("", "", "epc.mnc260.mcc310.3gppnetwork.org")
	if !ok || !bytes.Equal(ie.Payload, []byte{0x13, 0x00, 0x62}) {
		t.Fatalf("realm fallback = % x ok=%v", ie.Payload, ok)
	}
}

func TestCreateSessionRequestFields(t *testing.T) {
	client := &GTPClient{cfg: config.PGWConfig{LocalGTPCIP: "203.0.113.52", LocalGTPUIP: "203.0.113.52", APN: "internet",
		ServingMCC: "001", ServingMNC: "01", APNAMBRUplinkKbps: 500, APNAMBRDownlinkKbps: 900}, restart: 7}
	sess := session.Session{IMSI: "001010000000001", CalledStationID: "AA-BB-CC-DD-EE-FF:Hotspot", SSID: "Hotspot"}
	ies := payloadIEs(t, client, &sess)
	if _, ok := findIE(ies, iePDNType, 0); ok {
		t.Fatal("PDN Type must not be sent on S2a")
	}
	if r, _ := findIE(ies, ieRecovery, 0); len(r.Payload) != 1 || r.Payload[0] != 7 {
		t.Fatalf("recovery = % x", r.Payload)
	}
	if sn, _ := findIE(ies, ieServingNetwork, 0); !bytes.Equal(sn.Payload, []byte{0x00, 0xf1, 0x10}) {
		t.Fatalf("serving network = % x", sn.Payload)
	}
	if a, ok := findIE(ies, ieAMBR, 0); !ok || !bytes.Equal(a.Payload, []byte{0, 0, 1, 0xf4, 0, 0, 3, 0x84}) {
		t.Fatalf("default AMBR = % x", a.Payload)
	}
	tw, ok := findIE(ies, ieTWANIdentifier, 0)
	want := append([]byte{0x01, 7}, []byte("Hotspot")...)
	want = append(want, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff)
	if !ok || !bytes.Equal(tw.Payload, want) {
		t.Fatalf("TWAN identifier = % x", tw.Payload)
	}
	// per-SSID AMBR wins; both zero omits the IE
	sess.AMBRUplinkKbps, sess.AMBRDownlinkKbps = 10, 20
	if a, _ := findIE(payloadIEs(t, client, &sess), ieAMBR, 0); !bytes.Equal(a.Payload, []byte{0, 0, 0, 10, 0, 0, 0, 20}) {
		t.Fatalf("SSID AMBR = % x", a.Payload)
	}
	client.cfg.APNAMBRUplinkKbps, client.cfg.APNAMBRDownlinkKbps = 0, 0
	sess.AMBRUplinkKbps, sess.AMBRDownlinkKbps = 0, 0
	if _, ok := findIE(payloadIEs(t, client, &sess), ieAMBR, 0); ok {
		t.Fatal("AMBR must be omitted when both are zero")
	}
}

func TestRestartCounterPersistsAndIncrements(t *testing.T) {
	f := filepath.Join(t.TempDir(), "sub", "counter")
	log := slog.New(slog.DiscardHandler)
	a, b, c := nextRestartCounter(f, log), nextRestartCounter(f, log), nextRestartCounter(f, log)
	if a != 1 || b != 2 || c != 3 {
		t.Fatalf("counters = %d %d %d", a, b, c)
	}
	_ = os.WriteFile(f, []byte("255\n"), 0o644)
	if got := nextRestartCounter(f, log); got != 0 {
		t.Fatalf("wraps to 0, got %d", got)
	}
}

func bearerClient(t *testing.T) (*GTPClient, *net.UDPConn, *net.UDPAddr, chan uint32) {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() }) //nolint:errcheck
	client, err := newGTP(config.PGWConfig{LocalGTPCPort: freeLocalUDPPort(t), LocalGTPCIP: "127.0.0.1", LocalGTPUIP: "127.0.0.1", RemotePGWGTPCIP: "127.0.0.1", RemotePGWGTPUIP: "127.0.0.1"},
		config.GTPEchoConfig{}, slog.New(slog.DiscardHandler), conn.LocalAddr().(*net.UDPAddr).Port)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() }) //nolint:errcheck
	got := make(chan uint32, 1)
	client.SetNetworkDeleteHandler(func(_ context.Context, teid uint32) { got <- teid })
	client.rememberTEID(0x1001, 0x2002)
	return client, conn, client.conn.LocalAddr().(*net.UDPAddr), got
}

func TestDeleteBearerRequestDefaultBearerTearsDown(t *testing.T) {
	_, conn, local, got := bearerClient(t)
	req := gtpv2Message{Type: gtpv2DeleteBearerReq, HasTEID: true, TEID: 0x1001, Sequence: 9,
		Payload: encodeIEs(uint8IE(ieEBI, 5))}
	writeGTPv2ToUDP(t, conn, local, req)
	resp, _ := readGTPv2FromUDP(t, conn)
	if resp.Type != gtpv2DeleteBearerResp || resp.Sequence != 9 || resp.TEID != 0x2002 {
		t.Fatalf("response = %+v", resp)
	}
	ies, _ := decodeIEs(resp.Payload)
	if c, _ := findIE(ies, ieCause, 0); c.Payload[0] != causeRequestAccepted {
		t.Fatalf("cause = %d", c.Payload[0])
	}
	if l, ok := findIE(ies, ieEBI, 0); !ok || l.Payload[0] != 5 {
		t.Fatal("response must echo the LBI")
	}
	select {
	case teid := <-got:
		if teid != 0x2002 {
			t.Fatalf("handler got TEID 0x%x, want the PGW TEID 0x2002", teid)
		}
	case <-time.After(time.Second):
		t.Fatal("session teardown handler not called")
	}
}

func TestDeleteBearerRequestDedicatedBearerRejected(t *testing.T) {
	_, conn, local, got := bearerClient(t)
	writeGTPv2ToUDP(t, conn, local, gtpv2Message{Type: gtpv2DeleteBearerReq, HasTEID: true, TEID: 0x1001, Sequence: 3,
		Payload: encodeIEs(gtpv2IE{Type: ieEBI, Instance: 1, Payload: []byte{6}})})
	resp, _ := readGTPv2FromUDP(t, conn)
	ies, _ := decodeIEs(resp.Payload)
	if resp.Type != gtpv2DeleteBearerResp || ies[0].Payload[0] != 64 {
		t.Fatalf("resp type %d cause % x", resp.Type, ies[0].Payload)
	}
	select {
	case <-got:
		t.Fatal("a dedicated bearer must not tear the session down")
	case <-time.After(150 * time.Millisecond):
	}
}

func TestCreateAndUpdateBearerRequestsAreRejected(t *testing.T) {
	_, conn, local, _ := bearerClient(t)
	bc := gtpv2IE{Type: ieBearerContext, Payload: encodeIEs(uint8IE(ieEBI, 0))}
	for _, tc := range []struct{ req, resp uint8 }{{gtpv2CreateBearerReq, gtpv2CreateBearerResp}, {gtpv2UpdateBearerReq, gtpv2UpdateBearerResp}} {
		writeGTPv2ToUDP(t, conn, local, gtpv2Message{Type: tc.req, HasTEID: true, TEID: 0x1001, Sequence: 4, Payload: encodeIEs(bc)})
		resp, _ := readGTPv2FromUDP(t, conn)
		ies, _ := decodeIEs(resp.Payload)
		if resp.Type != tc.resp || resp.Sequence != 4 || ies[0].Payload[0] != causeRequestRejected {
			t.Fatalf("req %d: resp type %d cause % x", tc.req, resp.Type, ies[0].Payload)
		}
	}
}

func TestInboundDeleteSessionRequestUsesPGWTEID(t *testing.T) {
	_, conn, local, got := bearerClient(t)
	writeGTPv2ToUDP(t, conn, local, gtpv2Message{Type: gtpv2DeleteSessionReq, HasTEID: true, TEID: 0x1001, Sequence: 5})
	resp, _ := readGTPv2FromUDP(t, conn)
	if resp.Type != gtpv2DeleteSessionResp || resp.TEID != 0x2002 {
		t.Fatalf("resp = %+v", resp)
	}
	if teid := <-got; teid != 0x2002 {
		t.Fatalf("handler TEID 0x%x", teid)
	}
}
