package radius

import (
	"context"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/vectorcore/twag/internal/config"
	"github.com/vectorcore/twag/internal/lifecycle"
	"github.com/vectorcore/twag/internal/metrics"
	radiustransport "layeh.com/radius"
	"layeh.com/radius/rfc2865"
	"layeh.com/radius/rfc2868"
)

var testSSIDs = []config.SSIDPolicy{
	{SSID: "Hotspot", APN: "wifi", WiFiMode: config.WiFiModeInternetViaEPDG, VLANID: 60},
	{SSID: "IMS-WiFi", APN: "ims", WiFiMode: config.WiFiModeNativeIMS},
	{SSID: "*", APN: "internet", WiFiMode: config.WiFiModeInternetViaEPDG},
}

func newPolicyServer(svc EAPService) *Server {
	s := New(config.RadiusConfig{
		Secret: "global", VLANID: 10,
		Clients: []config.RadiusClient{{Name: "ap-lobby", Source: "192.0.2.10", Secret: "lobby-secret"}, {Name: "site", Source: "192.0.2.0/24", Secret: "site-secret"}},
	}, config.SubscriberConfig{DefaultAPN: "default-apn", DefaultRealm: "epc.example"}, svc, slog.New(slog.DiscardHandler))
	s.SetSSIDPolicy(testSSIDs)
	return s
}

func requestWithCalled(t *testing.T, called string) *radiustransport.Packet {
	p := accessRequestPacket(t)
	if called != "" {
		_ = rfc2865.CalledStationID_SetString(p, called)
	}
	return p
}

func TestSecretSourcePerClient(t *testing.T) {
	s := newPolicyServer(nil)
	get := func(ip string, acct bool) string {
		b, err := secretSource{s: s, acct: acct}.RADIUSSecret(context.Background(), &net.UDPAddr{IP: net.ParseIP(ip), Port: 1})
		if err != nil {
			return "ERR"
		}
		return string(b)
	}
	if get("192.0.2.10", false) != "lobby-secret" || get("192.0.2.77", false) != "site-secret" || get("198.51.100.1", false) != "global" {
		t.Fatal("authentication secrets per client")
	}
	if get("192.0.2.10", true) != "lobby-secret" || get("198.51.100.1", true) != "global" {
		t.Fatal("accounting secrets per client")
	}
	empty := New(config.RadiusConfig{Clients: []config.RadiusClient{{Name: "a", Source: "192.0.2.10", Secret: "x"}}}, config.SubscriberConfig{}, nil, slog.New(slog.DiscardHandler))
	if _, err := (secretSource{s: empty}).RADIUSSecret(context.Background(), &net.UDPAddr{IP: net.ParseIP("203.0.113.9")}); err == nil {
		t.Fatal("unknown client without a global secret must have no secret")
	}
	if _, err := (secretSource{s: empty}).RADIUSSecret(context.Background(), nil); err == nil {
		t.Fatal("nil address must fail")
	}
}

func TestEAPRequestAppliesSSIDPolicy(t *testing.T) {
	s := newPolicyServer(nil)
	cases := []struct{ called, apn, mode, ssid string }{
		{"AA-BB-CC-00-00-01:Hotspot", "wifi", config.WiFiModeInternetViaEPDG, "Hotspot"},
		{"AA-BB-CC-00-00-01:IMS-WiFi", "ims", config.WiFiModeNativeIMS, "IMS-WiFi"},
		{"AA-BB-CC-00-00-01:Unknown", "internet", config.WiFiModeInternetViaEPDG, "Unknown"}, // wildcard
		{"", "internet", config.WiFiModeInternetViaEPDG, ""},                                 // no SSID: wildcard
	}
	for _, c := range cases {
		r := s.eapRequest(requestWithCalled(t, c.called), nil)
		if r.APN != c.apn || r.WiFiMode != c.mode || r.SSID != c.ssid {
			t.Errorf("called %q: apn=%s mode=%s ssid=%s", c.called, r.APN, r.WiFiMode, r.SSID)
		}
	}
	s.SetSSIDPolicy(nil)
	r := s.eapRequest(requestWithCalled(t, "AA-BB-CC-00-00-01:Hotspot"), nil)
	if r.APN != "default-apn" || r.WiFiMode != config.WiFiModeInternetViaEPDG {
		t.Fatalf("without a policy table the default APN applies: %+v", r)
	}
}

func TestAcceptVLANFollowsSSIDPolicyAndMetricsCountPerAP(t *testing.T) {
	svc := &fakeEAPService{resp: &lifecycle.EAPResponse{SessionID: "s", State: "success", IMSI: "311435300070580", SubscriberIP: "10.10.70.5"}}
	s := newPolicyServer(svc)
	remote := &net.UDPAddr{IP: net.ParseIP("192.0.2.10"), Port: 50000}

	before := metrics.Default.Value("easyagw_radius_ap_responses_total", "ap-lobby", "accept")
	reqBefore := metrics.Default.Value("easyagw_radius_ap_requests_total", "ap-lobby", "access_request")
	w := &captureWriter{}
	s.handle(w, &radiustransport.Request{RemoteAddr: remote, Packet: requestWithCalled(t, "AA-BB-CC-00-00-01:Hotspot")})
	if _, got := rfc2868.TunnelPrivateGroupID_GetString(w.packet); got != "60" {
		t.Fatalf("Hotspot VLAN = %q, want 60 (SSID policy)", got)
	}
	if svc.last.APN != "wifi" || svc.last.SSID != "Hotspot" {
		t.Fatalf("EAP request = %+v", svc.last)
	}
	w = &captureWriter{}
	s.handle(w, &radiustransport.Request{RemoteAddr: remote, Packet: requestWithCalled(t, "AA-BB-CC-00-00-01:IMS-WiFi")})
	if _, got := rfc2868.TunnelPrivateGroupID_GetString(w.packet); got != "10" {
		t.Fatalf("IMS VLAN = %q, want the global 10", got)
	}
	if svc.last.WiFiMode != config.WiFiModeNativeIMS {
		t.Fatalf("mode = %s", svc.last.WiFiMode)
	}
	if metrics.Default.Value("easyagw_radius_ap_responses_total", "ap-lobby", "accept") != before+2 ||
		metrics.Default.Value("easyagw_radius_ap_requests_total", "ap-lobby", "access_request") != reqBefore+2 {
		t.Fatal("per-AP counters")
	}
	recs := s.Registry().Snapshot()
	if len(recs) != 1 || recs[0].SourceIP != "192.0.2.10" || recs[0].AuthAccepts != 2 || recs[0].AuthRequestCount != 2 || recs[0].SSID == "" {
		t.Fatalf("registry = %+v", recs)
	}
}

func TestRejectAndDropCounters(t *testing.T) {
	s := newPolicyServer(&fakeEAPService{err: context.DeadlineExceeded})
	s.Reload(config.RadiusConfig{Secret: "global", AllowedSourceSubnets: []string{"192.0.2.0/24"}}, config.SubscriberConfig{}, nil)
	rejBefore := metrics.Default.Value("easyagw_radius_ap_responses_total", "192.0.2.50", "reject")
	dropBefore := metrics.Default.Value("easyagw_radius_dropped_total", "unauthorized_source")
	w := &captureWriter{}
	s.handle(w, &radiustransport.Request{RemoteAddr: &net.UDPAddr{IP: net.ParseIP("192.0.2.50"), Port: 1}, Packet: accessRequestPacket(t)})
	if w.packet == nil || w.packet.Code != radiustransport.CodeAccessReject {
		t.Fatalf("expected reject, got %+v", w.packet)
	}
	w = &captureWriter{}
	s.handle(w, &radiustransport.Request{RemoteAddr: &net.UDPAddr{IP: net.ParseIP("203.0.113.9"), Port: 1}, Packet: accessRequestPacket(t)})
	if w.packet != nil {
		t.Fatal("unauthorized source must get no answer")
	}
	if metrics.Default.Value("easyagw_radius_ap_responses_total", "192.0.2.50", "reject") != rejBefore+1 ||
		metrics.Default.Value("easyagw_radius_dropped_total", "unauthorized_source") != dropBefore+1 {
		t.Fatal("reject/drop counters")
	}
}

func TestReloadAppliesLiveKeysOnly(t *testing.T) {
	s := New(config.RadiusConfig{
		Enabled: true, ListenAddr: "0.0.0.0:1812", Secret: "old", VLANID: 10,
		AccessAccept: config.RadiusAccessAcceptConfig{SessionTimeoutSeconds: 300, TerminationAction: "radius_request"},
		Accounting:   config.RadiusAccountingConfig{Enabled: true, ListenAddr: "0.0.0.0:1813"},
	}, config.SubscriberConfig{DefaultAPN: "internet"}, nil, slog.New(slog.DiscardHandler))
	s.Reload(config.RadiusConfig{
		Enabled: false, ListenAddr: "127.0.0.1:9", Secret: "new", VLANID: 77,
		Clients:      []config.RadiusClient{{Name: "a", Source: "192.0.2.1", Secret: "c"}},
		AccessAccept: config.RadiusAccessAcceptConfig{SessionTimeoutSeconds: 1, TerminationAction: "default"},
		Accounting:   config.RadiusAccountingConfig{Enabled: false, ListenAddr: "127.0.0.1:10"},
	}, config.SubscriberConfig{DefaultAPN: "internet2"}, testSSIDs)
	cfg := s.lv().cfg
	if cfg.Secret != "new" || cfg.VLANID != 77 || len(cfg.Clients) != 1 || s.lv().sub.DefaultAPN != "internet2" || len(s.lv().ssids) != 3 {
		t.Fatalf("live keys not applied: %+v", cfg)
	}
	if !cfg.Enabled || cfg.ListenAddr != "0.0.0.0:1812" || cfg.Accounting.ListenAddr != "0.0.0.0:1813" || !cfg.Accounting.Enabled {
		t.Fatalf("site (listener) keys must keep their running values: %+v", cfg)
	}
	if cfg.AccessAccept.SessionTimeoutSeconds != 300 || cfg.AccessAccept.TerminationAction != "radius_request" {
		t.Fatalf("Access-Accept lifetime is a site key: %+v", cfg.AccessAccept)
	}
	if s.SecretFor(net.ParseIP("192.0.2.1")) != "c" || s.SecretFor(net.ParseIP("192.0.2.2")) != "new" {
		t.Fatal("SecretFor uses the live config")
	}
}

// End to end on a real UDP socket: a request signed with the client's own
// secret is answered, one signed with another secret is dropped.
func TestPerAPSecretOverUDP(t *testing.T) {
	svc := &fakeEAPService{resp: &lifecycle.EAPResponse{SessionID: "s", State: "success", IMSI: "311435300070580", SubscriberIP: "10.10.70.5"}}
	s := New(config.RadiusConfig{
		Enabled: true, ListenAddr: "127.0.0.1:0", Secret: "global", VLANID: 10,
		Clients: []config.RadiusClient{{Name: "loopback-ap", Source: "127.0.0.1", Secret: "ap-secret"}},
	}, config.SubscriberConfig{DefaultAPN: "internet"}, svc, slog.New(slog.DiscardHandler))
	// pick a free port first, the server API takes an address string
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().String()
	_ = pc.Close()
	cfg := s.lv().cfg
	cfg.ListenAddr = addr
	s.state.Store(&liveState{cfg: cfg, sub: s.lv().sub})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := s.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer s.Stop(context.Background()) //nolint:errcheck
	if !s.Running() {
		t.Fatal("Running() must be true after Start")
	}

	send := func(secret string) (*radiustransport.Packet, error) {
		p := radiustransport.New(radiustransport.CodeAccessRequest, []byte(secret))
		_ = rfc2865.UserName_SetString(p, "311435300070580")
		_ = rfc2865.CalledStationID_SetString(p, "AA-BB-CC-00-00-01:Hotspot")
		_ = rfc2865.NASIdentifier_SetString(p, "ap-lobby")
		ec := accessRequestPacket(t)
		p.Attributes = append(p.Attributes, ec.Attributes...)
		cctx, ccancel := context.WithTimeout(context.Background(), 800*time.Millisecond)
		defer ccancel()
		return radiustransport.Exchange(cctx, p, addr)
	}
	resp, err := send("ap-secret")
	if err != nil || resp.Code != radiustransport.CodeAccessAccept {
		t.Fatalf("request with the client secret: %v %+v", err, resp)
	}
	if _, err := send("global"); err == nil {
		t.Fatal("response to a request signed with the global secret must not verify for a client that has its own secret")
	}
}

func TestStopMakesRunningFalse(t *testing.T) {
	s := New(config.RadiusConfig{Enabled: false}, config.SubscriberConfig{}, nil, slog.New(slog.DiscardHandler))
	s.running.Store(true)
	if err := s.Stop(context.Background()); err != nil || s.Running() {
		t.Fatalf("stop: err=%v running=%v", err, s.Running())
	}
	a, b := s.ListenAddrs()
	_, _ = a, b
}

func TestIMSIFromNAIBareAndDecorated(t *testing.T) {
	for in, want := range map[string]string{
		"001010000000001@wlan.mnc001.mcc001.3gppnetwork.org":  "001010000000001", // bare IMSI starting with 0
		"0001010000000001@wlan.mnc001.mcc001.3gppnetwork.org": "001010000000001", // EAP-AKA prefix 0
		"6001010000000001@wlan.mnc001.mcc001.3gppnetwork.org": "001010000000001", // EAP-AKA' prefix 6
		"6311435000070571@wlan.mnc435.mcc311.3gppnetwork.org": "311435000070571",
		"311435000070571@wlan.mnc435.mcc311.3gppnetwork.org":  "311435000070571",
		"001010000000001": "001010000000001",
		"anonymous@x":     "",
	} {
		if got := imsiFromNAI(in); got != want {
			t.Errorf("imsiFromNAI(%q) = %q, want %q", in, got, want)
		}
	}
}
