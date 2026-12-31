package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"

	"github.com/vectorcore/twag/internal/aaa"
	"github.com/vectorcore/twag/internal/config"
	"github.com/vectorcore/twag/internal/events"
	"github.com/vectorcore/twag/internal/metrics"
	"github.com/vectorcore/twag/internal/pgw"
	"github.com/vectorcore/twag/internal/session"
)

func TestEAPOutcomeClassification(t *testing.T) {
	cases := []struct {
		resp          *EAPResponse
		err           error
		result, cause string
	}{
		{&EAPResponse{State: "challenge"}, nil, "challenge", ""},
		{&EAPResponse{State: "success"}, nil, "success", ""},
		{nil, aaa.ErrRejected, "failure", "aaa_rejected"},
		{nil, fmt.Errorf("wrapped: %w", aaa.ErrRejected), "failure", "aaa_rejected"},
		{nil, context.DeadlineExceeded, "failure", "timeout"},
		{nil, errors.New("GTP-C Create Session rejected with cause 78"), "failure", "s2a_failure"},
		{nil, errors.New("PGW session failed"), "failure", "s2a_failure"},
		{nil, errors.New("diameter peer is not open"), "failure", "sta_error"},
		{nil, errors.New("something odd"), "failure", "other"},
	}
	for _, c := range cases {
		r, cause := eapOutcome(c.resp, c.err)
		if r != c.result || cause != c.cause {
			t.Errorf("eapOutcome(%v,%v) = %s/%s, want %s/%s", c.resp, c.err, r, cause, c.result, c.cause)
		}
	}
}

func TestResolvePolicyDerivesSSIDAndMode(t *testing.T) {
	svc, _ := newTestService(t)
	// no resolver: default mode, SSID parsed from the Called-Station-Id
	r := svc.resolvePolicy(AttachRequest{CalledStationID: "AA-BB-CC-00-00-01:Hotspot"})
	if r.SSID != "Hotspot" || r.WiFiMode != config.WiFiModeInternetViaEPDG {
		t.Fatalf("no resolver: %+v", r)
	}
	svc.SetPolicyResolver(func(called string) (config.SSIDPolicy, bool) {
		if config.SSIDFromCalledStationID(called) == "IMS-WiFi" {
			return config.SSIDPolicy{SSID: "IMS-WiFi", APN: "ims", WiFiMode: config.WiFiModeNativeIMS}, true
		}
		return config.SSIDPolicy{}, false
	})
	r = svc.resolvePolicy(AttachRequest{CalledStationID: "AA-BB-CC-00-00-01:IMS-WiFi"})
	if r.WiFiMode != config.WiFiModeNativeIMS || r.SSID != "IMS-WiFi" {
		t.Fatalf("with resolver: %+v", r)
	}
	// an explicit mode on the request wins over the resolver
	r = svc.resolvePolicy(AttachRequest{CalledStationID: "AA-BB-CC-00-00-01:IMS-WiFi", WiFiMode: config.WiFiModeInternetViaEPDG})
	if r.WiFiMode != config.WiFiModeInternetViaEPDG {
		t.Fatalf("explicit mode overridden: %+v", r)
	}
}

type pcoPGW struct {
	*fakePGW
	pcscf []net.IP
}

func (p *pcoPGW) CreateSession(ctx context.Context, s *session.Session) (*pgw.CreateSessionResult, error) {
	res, err := p.fakePGW.CreateSession(ctx, s)
	if res != nil {
		res.PCSCF = p.pcscf
		res.DNS = []net.IP{net.ParseIP("10.10.0.53")}
	}
	return res, err
}

func TestAttachStoresModeSSIDAndPCOAndRecordsEvent(t *testing.T) {
	svc, deps := newTestService(t)
	svc.pgw = &pcoPGW{fakePGW: deps.pgw, pcscf: []net.IP{net.ParseIP("10.10.1.5")}}
	before := metrics.Default.Value("easyagw_attach_total", "success", config.WiFiModeNativeIMS)
	last := events.Default.Query(0, events.TypeAttach, 1)
	var lastID uint64
	if len(last) > 0 {
		lastID = last[0].ID
	}
	resp, err := svc.AttachAuthorized(context.Background(), AttachRequest{
		IMSI: "001010000000001", MSISDN: "17892000001", MACAddress: "aa:bb:cc:dd:ee:01", APN: "ims", WiFiMode: config.WiFiModeNativeIMS,
		CalledStationID: "AA-BB-CC-00-00-01:IMS-WiFi", NASIdentifier: "ap-lobby",
	}, nil)
	if err != nil {
		t.Fatalf("attach: %v", err)
	}
	sess, _ := deps.sessions.Get(resp.SessionID)
	if sess.WiFiMode != config.WiFiModeNativeIMS || sess.SSID != "IMS-WiFi" {
		t.Fatalf("session = %+v", sess)
	}
	if len(sess.PCSCF) != 1 || sess.PCSCF[0] != "10.10.1.5" || len(sess.PCODNS) != 1 {
		t.Fatalf("P-CSCF result not on the session: %v %v", sess.PCSCF, sess.PCODNS)
	}
	if metrics.Default.Value("easyagw_attach_total", "success", config.WiFiModeNativeIMS) != before+1 {
		t.Fatal("attach metric")
	}
	evs := events.Default.Query(lastID, events.TypeAttach, 5)
	if len(evs) != 1 || evs[0].Result != "success" || evs[0].SSID != "IMS-WiFi" || evs[0].AP != "ap-lobby" || evs[0].IP == "" {
		t.Fatalf("attach event = %+v", evs)
	}
	detBefore := metrics.Default.Value("easyagw_detach_total", "network_or_admin")
	if _, err := svc.Detach(context.Background(), DetachRequest{SessionID: resp.SessionID}); err != nil {
		t.Fatal(err)
	}
	if metrics.Default.Value("easyagw_detach_total", "network_or_admin") != detBefore+1 {
		t.Fatal("detach metric")
	}
	if e := events.Default.Query(0, events.TypeDetach, 1); len(e) != 1 || e[0].IMSI != "001010000000001" {
		t.Fatalf("detach event = %+v", e)
	}
}

func TestDetachReasonLabelIsBounded(t *testing.T) {
	for cause, want := range map[string]string{"": "network_or_admin", "User-Request": "user_request", "Idle-Timeout": "idle_timeout", "Weird Vendor Cause": "other"} {
		if got := detachReasonLabel(&session.Session{AcctTerminateCause: cause}); got != want {
			t.Errorf("detachReasonLabel(%q) = %q, want %q", cause, got, want)
		}
	}
}

type teidPGW struct{ *fakePGW }

func (p *teidPGW) CreateSession(ctx context.Context, s *session.Session) (*pgw.CreateSessionResult, error) {
	res, err := p.fakePGW.CreateSession(ctx, s)
	if res != nil {
		res.GTPCTEID = 0x2002
	}
	return res, err
}

type forcedDM struct{ disconnects []string }

func (f *forcedDM) DisconnectOrCoA(context.Context, *session.RecoveryTombstone) error { return nil }
func (f *forcedDM) Disconnect(_ context.Context, t *session.RecoveryTombstone) error {
	f.disconnects = append(f.disconnects, t.IMSI)
	return nil
}

func TestPGWInitiatedDeleteSendsDMEvenWithRecoveryOff(t *testing.T) {
	svc, deps := newTestService(t)
	svc.cfg.Recovery.Enabled = false
	dm := &forcedDM{}
	svc.SetDynamicAuthorizer(dm)
	svc.pgw = &teidPGW{fakePGW: deps.pgw}
	resp, err := svc.AttachAuthorized(context.Background(), AttachRequest{
		IMSI: "001010000000001", MACAddress: "aa:bb:cc:dd:ee:02", APN: "wifi", NASIP: "192.0.2.10",
	}, nil)
	if err != nil {
		t.Fatalf("attach: %v", err)
	}
	sess, _ := deps.sessions.Get(resp.SessionID)
	_ = sess
	svc.HandlePGWInitiatedDelete(context.Background(), 0x2002)
	if len(dm.disconnects) != 1 || dm.disconnects[0] != "001010000000001" {
		t.Fatalf("DM not sent: %v", dm.disconnects)
	}
	if _, ok := deps.sessions.Get(resp.SessionID); ok {
		t.Fatal("session still present")
	}
}

func TestResolvePolicyCarriesSSIDAMBR(t *testing.T) {
	svc, _ := newTestService(t)
	svc.SetPolicyResolver(func(string) (config.SSIDPolicy, bool) {
		return config.SSIDPolicy{WiFiMode: config.WiFiModeInternetViaEPDG, AMBRUplinkKbps: 10, AMBRDownlinkKbps: 20}, true
	})
	r := svc.resolvePolicy(AttachRequest{CalledStationID: "AA-BB-CC-00-00-01:Hotspot"})
	if r.AMBRUplinkKbps != 10 || r.AMBRDownlinkKbps != 20 {
		t.Fatalf("AMBR = %d/%d", r.AMBRUplinkKbps, r.AMBRDownlinkKbps)
	}
}

func TestFindAccountingSessionNeverCrossesMACs(t *testing.T) {
	svc, deps := newTestService(t)
	a := deps.sessions.Create(session.CreateInput{IMSI: "001010000000001", MACAddress: "aa:bb:cc:dd:ee:01", NASIP: "192.0.2.10"})
	b := deps.sessions.Create(session.CreateInput{IMSI: "001010000000001", MACAddress: "aa:bb:cc:dd:ee:02", NASIP: "192.0.2.20"})

	// MAC of device 1 seen from another NAS: still device 1, never device 2 by IMSI.
	got := svc.findAccountingSession(AccountingRequest{MACAddress: "aa:bb:cc:dd:ee:01", NASIP: "192.0.2.99", IMSI: "001010000000001"})
	if got == nil || got.ID != a.ID {
		t.Fatalf("matched %v, want session %s of the same MAC", got, a.ID)
	}
	// A MAC with no session matches nothing, even though the IMSI has sessions.
	if got := svc.findAccountingSession(AccountingRequest{MACAddress: "aa:bb:cc:dd:ee:03", NASIP: "192.0.2.10", IMSI: "001010000000001"}); got != nil {
		t.Fatalf("unknown MAC matched session %s", got.ID)
	}
	// The same NAS wins over another NAS for the same MAC.
	if got := svc.findAccountingSession(AccountingRequest{MACAddress: "aa:bb:cc:dd:ee:02", NASIP: "192.0.2.20"}); got == nil || got.ID != b.ID {
		t.Fatalf("matched %v, want %s", got, b.ID)
	}
	// Without a MAC the IMSI lookup still works.
	if got := svc.findAccountingSession(AccountingRequest{IMSI: "001010000000001"}); got == nil {
		t.Fatal("IMSI-only request found nothing")
	}
	// MAC + IMSI that disagree: no match.
	if got := svc.findAccountingSession(AccountingRequest{MACAddress: "aa:bb:cc:dd:ee:01", IMSI: "001010000000099"}); got != nil {
		t.Fatalf("MAC with a different IMSI matched %s", got.ID)
	}
}

func TestDNSForSessionPrefersPCO(t *testing.T) {
	static := []string{"10.10.0.53"}
	if d, src := dnsForSession([]string{"10.20.0.1", "10.20.0.2"}, static); src != "pco" || len(d) != 2 || d[0] != "10.20.0.1" {
		t.Fatalf("pco = %v %s", d, src)
	}
	if d, src := dnsForSession(nil, static); src != "static" || len(d) != 1 || d[0] != "10.10.0.53" {
		t.Fatalf("static = %v %s", d, src)
	}
	if d, src := dnsForSession([]string{"0.0.0.0", "2001:db8::1"}, nil); d != nil || src != "" {
		t.Fatalf("none = %v %s", d, src)
	}
}

func TestAttachRecordsDNSSource(t *testing.T) {
	svc, deps := newTestService(t)
	svc.cfg.Access.DNS = []string{"10.10.0.53"}
	svc.pgw = &pcoPGW{fakePGW: deps.pgw}
	resp, err := svc.AttachAuthorized(context.Background(), AttachRequest{IMSI: "001010000000001", MACAddress: "aa:bb:cc:dd:ee:01", APN: "internet", CalledStationID: "AA-BB-CC-00-00-01:Net"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	sess, _ := deps.sessions.Get(resp.SessionID)
	if sess.DNSSource != "pco" || len(sess.DNS) != 1 || sess.DNS[0] != "10.10.0.53" {
		t.Fatalf("dns = %v %s", sess.DNS, sess.DNSSource)
	}
}
