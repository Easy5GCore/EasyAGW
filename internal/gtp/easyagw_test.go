package gtp

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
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

func TestCreateSessionRequestCarriesPCOOnlyInNativeIMSMode(t *testing.T) {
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
	if _, ok := findIE(payloadIEs(t, client, &internet), iePCO, 0); ok {
		t.Fatal("internet_via_epdg request must not carry a PCO")
	}
	legacy := base // no mode set
	if _, ok := findIE(payloadIEs(t, client, &legacy), iePCO, 0); ok {
		t.Fatal("request without a Wi-Fi mode must not carry a PCO")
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
	client, err := newGTP(config.PGWConfig{LocalGTPCIP: "127.0.0.1", LocalGTPUIP: "127.0.0.1", RemotePGWGTPCIP: "127.0.0.1", RemotePGWGTPUIP: "127.0.0.1", APN: "internet"},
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
