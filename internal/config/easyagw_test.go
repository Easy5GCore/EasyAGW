package config

import (
	"net"
	"path/filepath"
	"strings"
	"testing"
)

func TestPerClientSecretMostSpecificWins(t *testing.T) {
	cfg := mustLoadYAML(t, minimalConfig()+`
  clients:
    - {name: site, source: 192.0.2.0/24, secret: site-secret}
    - {name: ap1, source: 192.0.2.10, secret: ap1-secret}
`)
	cases := map[string]string{
		"192.0.2.10":   "ap1-secret",
		"192.0.2.99":   "site-secret",
		"198.51.100.1": "testing123",
	}
	for ip, want := range cases {
		if got := cfg.Radius.SecretFor(net.ParseIP(ip)); got != want {
			t.Errorf("SecretFor(%s) = %q, want %q", ip, got, want)
		}
	}
	if cfg.Radius.ClientNameFor(net.ParseIP("192.0.2.10")) != "ap1" || cfg.Radius.ClientNameFor(net.ParseIP("198.51.100.1")) != "" {
		t.Fatal("ClientNameFor mismatch")
	}
}

func TestClientsReplaceGlobalSecret(t *testing.T) {
	y := strings.Replace(minimalConfig(), "  secret: testing123\n", "  clients:\n    - {name: a, source: 192.0.2.0/24, secret: s1}\n", 1)
	if _, err := loadYAML(t, y); err != nil {
		t.Fatalf("clients without global secret should load: %v", err)
	}
	if _, err := loadYAML(t, strings.Replace(minimalConfig(), "  secret: testing123\n", "", 1)); err == nil {
		t.Fatal("no secret and no clients must fail")
	}
}

func TestClientValidation(t *testing.T) {
	for name, extra := range map[string]string{
		"bad source": "  clients:\n    - {name: a, source: nonsense, secret: s}\n",
		"no secret":  "  clients:\n    - {name: a, source: 192.0.2.1}\n",
		"duplicate":  "  clients:\n    - {name: a, source: 192.0.2.1, secret: s}\n    - {name: b, source: 192.0.2.1, secret: s}\n",
	} {
		if _, err := loadYAML(t, minimalConfig()+extra); err == nil {
			t.Errorf("%s: expected validation error", name)
		}
	}
}

func TestSSIDPolicyValidationAndLookup(t *testing.T) {
	cfg := mustLoadYAML(t, minimalConfig()+`
ssids:
  - {ssid: Hotspot, apn: wifi, wifi_mode: internet_via_epdg, vlan_id: 60}
  - {ssid: IMS-WiFi, apn: ims, wifi_mode: native_ims}
  - {ssid: "*", apn: internet}
`)
	if p, ok := PolicyFor(cfg.SSIDs, "Hotspot"); !ok || p.APN != "wifi" || p.VLANID != 60 {
		t.Fatalf("Hotspot policy = %+v", p)
	}
	if p, _ := PolicyFor(cfg.SSIDs, "IMS-WiFi"); p.WiFiMode != WiFiModeNativeIMS {
		t.Fatalf("IMS policy = %+v", p)
	}
	if p, ok := PolicyFor(cfg.SSIDs, "Other"); !ok || p.APN != "internet" || p.WiFiMode != WiFiModeInternetViaEPDG {
		t.Fatalf("wildcard policy = %+v ok=%v", p, ok)
	}
	if _, ok := PolicyFor(nil, "x"); ok {
		t.Fatal("empty table must not match")
	}
	for name, extra := range map[string]string{
		"bad mode": "ssids:\n  - {ssid: A, apn: x, wifi_mode: weird}\n",
		"no apn":   "ssids:\n  - {ssid: A}\n",
		"dup":      "ssids:\n  - {ssid: A, apn: x}\n  - {ssid: A, apn: y}\n",
		"bad vlan": "ssids:\n  - {ssid: A, apn: x, vlan_id: 5000}\n",
		"no ssid":  "ssids:\n  - {apn: x}\n",
	} {
		if _, err := loadYAML(t, minimalConfig()+extra); err == nil {
			t.Errorf("%s: expected validation error", name)
		}
	}
}

func TestSSIDFromCalledStationID(t *testing.T) {
	for in, want := range map[string]string{
		"AA-BB-CC-DD-EE-FF:Hotspot":  "Hotspot",
		"aa:bb:cc:dd:ee:ff:Hot Spot": "Hot Spot",
		"AA-BB-CC-DD-EE-FF Hotspot":  "Hotspot",
		"AA-BB-CC-DD-EE-FF":          "",
		"":                           "",
		"not-a-mac-at-all:Hotspot":   "",
	} {
		if got := SSIDFromCalledStationID(in); got != want {
			t.Errorf("SSIDFromCalledStationID(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestHAIdentityDefaults(t *testing.T) {
	y := `
twag: {name: agw-a, realm: epc.example}
access: {interface: eth1, gateway_ip: 10.10.60.1}
aaa:
  sta: {origin_realm: epc.example, destination_realm: epc.example, peer_addr: "192.0.2.11:3868"}
gtp: {remote_pgw_gtpc_ip: 198.51.100.37, remote_pgw_gtpu_ip: 198.51.100.37}
radius: {secret: s}
ha: {node_loopback: 203.0.113.52}
`
	cfg := mustLoadYAML(t, y)
	if cfg.GTP.LocalGTPCIP != "203.0.113.52" || cfg.GTP.LocalGTPUIP != "203.0.113.52" {
		t.Fatalf("GTP source = %s/%s, want node loopback", cfg.GTP.LocalGTPCIP, cfg.GTP.LocalGTPUIP)
	}
	if cfg.AAA.STa.OriginHost != "agw-a.epc.example" {
		t.Fatalf("origin host = %q", cfg.AAA.STa.OriginHost)
	}
	if cfg.HA.InitialRole != RoleActive || cfg.HA.GratuitousARPCount != 3 {
		t.Fatalf("ha defaults = %+v", cfg.HA)
	}
	if _, err := loadYAML(t, y+"ha: {initial_role: boss}\n"); err == nil {
		// duplicate key ha is a YAML error anyway; check the role separately
		t.Log("duplicate ha key rejected as expected")
	}
	if _, err := loadYAML(t, strings.Replace(y, "ha: {node_loopback: 203.0.113.52}", "ha: {node_loopback: 203.0.113.52, initial_role: boss}", 1)); err == nil {
		t.Fatal("bad initial_role must fail")
	}
}

func TestAdminValidation(t *testing.T) {
	if _, err := loadYAML(t, minimalConfig()+"admin: {enabled: true}\n"); err == nil {
		t.Fatal("enabled without token_file must fail")
	}
	if _, err := loadYAML(t, minimalConfig()+"admin: {enabled: true, token_file: /x, listen_addr: '0.0.0.0:8085'}\n"); err == nil {
		t.Fatal("non-loopback without allow flag must fail")
	}
	cfg := mustLoadYAML(t, minimalConfig()+"admin: {enabled: true, token_file: /x}\n")
	if cfg.Admin.ListenAddr != "127.0.0.1:8085" {
		t.Fatalf("admin default listen = %q", cfg.Admin.ListenAddr)
	}
	if _, err := loadYAML(t, minimalConfig()+"admin: {enabled: true, token_file: /x, listen_addr: '0.0.0.0:8085', allow_non_loopback: true}\n"); err != nil {
		t.Fatalf("explicitly allowed non-loopback: %v", err)
	}
}

func TestDiffClassifiesLiveAndSiteKeys(t *testing.T) {
	oldCfg := mustLoadYAML(t, minimalConfig())
	newCfg := mustLoadYAML(t, minimalConfig()+`
ssids:
  - {ssid: A, apn: x}
`)
	newCfg.Radius.Secret = "changed"
	newCfg.Radius.VLANID = 99
	newCfg.GTP.RemotePGWGTPCIP = "127.0.0.9"
	newCfg.Logging.Level = "debug"
	ch, err := Diff(oldCfg, newCfg)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(ch.Live, ",")
	for _, k := range []string{"radius.secret", "radius.vlan_id", "ssids", "logging.level"} {
		if !strings.Contains(joined, k) {
			t.Errorf("live keys %v missing %s", ch.Live, k)
		}
	}
	if strings.Join(ch.RestartRequired, ",") != "gtp.remote_pgw_gtpc_ip" {
		t.Errorf("restart keys = %v", ch.RestartRequired)
	}
	same, _ := Diff(oldCfg, oldCfg)
	if !same.Empty() {
		t.Errorf("identical configs diff = %+v", same)
	}
}

func TestIsLiveKey(t *testing.T) {
	for k, want := range map[string]bool{
		"radius.secret": true, "radius.clients": true, "ssids": true, "radius.access_accept.idle_timeout_seconds": false,
		"radius.listen_addr": false, "gtp.apn": false, "access.interface": false, "ha.role_file": false, "access.dhcp.pcscf_option_120": true,
	} {
		if IsLiveKey(k) != want {
			t.Errorf("IsLiveKey(%q) = %v, want %v", k, !want, want)
		}
	}
}

func TestEasyAGWExampleLoads(t *testing.T) {
	cfg, err := Load(filepath.Join("..", "..", "examples", "easyagw.yaml"))
	if err != nil {
		t.Fatalf("Load(easyagw example) error = %v", err)
	}
	if cfg.AAA.STa.OriginHost != "agw-a.epc.mnc001.mcc001.3gppnetwork.org" || cfg.GTP.LocalGTPCIP != "203.0.113.52" {
		t.Fatalf("per-node identity not derived: origin=%s gtpc=%s", cfg.AAA.STa.OriginHost, cfg.GTP.LocalGTPCIP)
	}
	if len(cfg.SSIDs) != 3 || len(cfg.Radius.Clients) != 2 || !cfg.Admin.Enabled || cfg.HA.InitialRole != RoleStandby {
		t.Fatalf("example parsed wrong: %+v", cfg)
	}
}

func TestPLMNConfigValidationAndRealmFallback(t *testing.T) {
	base := func() *Config {
		cfg, err := Load(filepath.Join("..", "..", "examples", "easyagw.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	cfg := base()
	if cfg.GTP.ServingMCC != "001" || cfg.GTP.ServingMNC != "01" {
		t.Fatalf("serving PLMN = %s/%s", cfg.GTP.ServingMCC, cfg.GTP.ServingMNC)
	}
	if cfg.GTP.APNAMBRUplinkKbps != 1000000 || cfg.SSIDs[0].AMBRDownlinkKbps != 100000 {
		t.Fatalf("AMBR not parsed: %+v", cfg.SSIDs[0])
	}
	for _, bad := range []struct{ mcc, mnc string }{{"001", ""}, {"", "01"}, {"01", "01"}, {"001", "1"}, {"001", "0a"}} {
		c := base()
		c.TWAG.MCC, c.TWAG.MNC = bad.mcc, bad.mnc
		if err := c.Validate(); err == nil {
			t.Errorf("mcc=%q mnc=%q accepted", bad.mcc, bad.mnc)
		}
	}
	if mcc, mnc, ok := realmPLMN("epc.mnc260.mcc310.3gppnetwork.org"); !ok || mcc != "310" || mnc != "260" {
		t.Fatalf("realmPLMN = %s %s %v", mcc, mnc, ok)
	}
}

func TestAccessModeDefaultsToAuthOnly(t *testing.T) {
	cfg := mustLoadYAML(t, minimalConfig())
	if cfg.Access.DefaultMode != AccessModeAuthOnly {
		t.Fatalf("default_mode = %q, want auth_only", cfg.Access.DefaultMode)
	}
	if cfg.NeedsS2a() {
		t.Fatal("a config of auth_only only must not need S2a")
	}
	if cfg.AuthOnly.SessionTimeoutSeconds != cfg.Radius.AccessAccept.SessionTimeoutSeconds+300 {
		t.Fatalf("auth_only timeout = %d", cfg.AuthOnly.SessionTimeoutSeconds)
	}
}

func TestAccessModeValidationAndResolution(t *testing.T) {
	cfg := mustLoadYAML(t, minimalConfig()+`
  clients:
    - {name: tunnelled, source: 198.51.100.0/24, secret: s, access_mode: tunnel}
ssids:
  - {ssid: Hotspot, apn: wifi, access_mode: auth_only}
  - {ssid: Vlan, apn: wifi, access_mode: vlan}
tunnel:
  enabled: true
  local_ip: 192.0.2.1
  allowed_source_subnets: [198.51.100.0/24]
`)
	ap := net.ParseIP("198.51.100.4")
	for ssid, want := range map[string]string{"Hotspot": "auth_only", "Vlan": "vlan", "Other": "tunnel"} {
		if got := ResolveAccessMode(cfg.Access.DefaultMode, cfg.Radius.Clients, cfg.SSIDs, ap, ssid); got != want {
			t.Errorf("%s: %s, want %s", ssid, got, want)
		}
	}
	if got := ResolveAccessMode(cfg.Access.DefaultMode, cfg.Radius.Clients, cfg.SSIDs, net.ParseIP("192.0.2.77"), "Other"); got != "auth_only" {
		t.Errorf("unknown AP: %s", got)
	}
	if !cfg.NeedsS2a() {
		t.Fatal("tunnel and vlan modes need S2a")
	}
	if _, err := loadYAML(t, minimalConfig()+"ssids:\n  - {ssid: X, apn: wifi, access_mode: bogus}\n"); err == nil {
		t.Fatal("bad ssid access_mode accepted")
	}
	if _, err := loadYAML(t, minimalConfig()+"  clients:\n    - {name: a, source: 192.0.2.0/24, secret: s, access_mode: gre}\n"); err == nil {
		t.Fatal("bad client access_mode accepted")
	}
}

func TestTunnelModeNeedsTheTunnelSection(t *testing.T) {
	ssid := "ssids:\n  - {ssid: X, apn: wifi, access_mode: tunnel}\n"
	if _, err := loadYAML(t, minimalConfig()+ssid); err == nil || !strings.Contains(err.Error(), "tunnel.enabled") {
		t.Fatalf("tunnel mode without tunnel.enabled: %v", err)
	}
	for name, body := range map[string]string{
		"no local ip":      "tunnel:\n  enabled: true\n  allowed_source_subnets: [198.51.100.0/24]\n",
		"no allow list":    "tunnel:\n  enabled: true\n  local_ip: 192.0.2.1\n",
		"bad subnet":       "tunnel:\n  enabled: true\n  local_ip: 192.0.2.1\n  allowed_source_subnets: [nope]\n",
		"v6 local":         "tunnel:\n  enabled: true\n  local_ip: 2001:db8::1\n  allowed_source_subnets: [198.51.100.0/24]\n",
		"inner vlan range": "tunnel:\n  enabled: true\n  local_ip: 192.0.2.1\n  allowed_source_subnets: [198.51.100.0/24]\n  inner_vlan_id: 5000\n",
		"mtu":              "tunnel:\n  enabled: true\n  local_ip: 192.0.2.1\n  allowed_source_subnets: [198.51.100.0/24]\n  mtu: 100\n",
	} {
		if _, err := loadYAML(t, minimalConfig()+ssid+body); err == nil {
			t.Errorf("%s: expected a validation error", name)
		}
	}
	cfg := mustLoadYAML(t, minimalConfig()+ssid+"tunnel:\n  enabled: true\n  local_ip: 192.0.2.1\n  allowed_source_subnets: [198.51.100.0/24]\n")
	if cfg.Tunnel.IdleTimeoutSeconds != 300 || cfg.Tunnel.MTU != 1462 || !cfg.Tunnel.ManageBridgeOn() || !cfg.Tunnel.PortIsolationOn() || !cfg.Tunnel.ReflectKeepaliveOn() {
		t.Fatalf("tunnel defaults %+v", cfg.Tunnel)
	}
}

func TestRadSecValidation(t *testing.T) {
	cases := map[string]struct {
		body string
		ok   bool
	}{
		"complete":            {"  radsec:\n    enabled: true\n    cert_file: /c.pem\n    key_file: /k.pem\n    client_ca_file: /ca.pem\n", true},
		"lab without CA":      {"  radsec:\n    enabled: true\n    cert_file: /c.pem\n    key_file: /k.pem\n    require_client_cert: false\n", true},
		"no files":            {"  radsec:\n    enabled: true\n", false},
		"no client CA":        {"  radsec:\n    enabled: true\n    cert_file: /c.pem\n    key_file: /k.pem\n", false},
		"bad listen address":  {"  radsec:\n    enabled: true\n    listen_addr: nope\n    cert_file: /c.pem\n    key_file: /k.pem\n    client_ca_file: /ca.pem\n", false},
		"disabled needs none": {"  radsec:\n    enabled: false\n", true},
	}
	for name, c := range cases {
		_, err := loadYAML(t, minimalConfig()+c.body)
		if (err == nil) != c.ok {
			t.Errorf("%s: err = %v, want ok=%v", name, err, c.ok)
		}
	}
	cfg := mustLoadYAML(t, minimalConfig()+cases["complete"].body)
	if cfg.Radius.RadSec.ListenAddr != "0.0.0.0:2083" || !cfg.Radius.RadSec.ClientCertRequired() {
		t.Fatalf("radsec defaults %+v", cfg.Radius.RadSec)
	}
}

func TestAccessModeKeysAreLiveAndTunnelSiteKeysAreNot(t *testing.T) {
	live := strings.Join(LiveKeyPrefixes, " ")
	for _, k := range []string{"access.default_mode", "tunnel.allowed_source_subnets", "tunnel.idle_timeout_seconds", "ssids", "radius.clients"} {
		if !strings.Contains(live, k) {
			t.Errorf("%s is not a live key", k)
		}
	}
	for _, k := range []string{"tunnel.local_ip", "tunnel.enabled", "radius.radsec.cert_file"} {
		if strings.Contains(live, k) {
			t.Errorf("%s must be a site key", k)
		}
	}
}
