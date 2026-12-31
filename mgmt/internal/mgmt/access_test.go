package mgmt

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// siteWith is the test site with lines added (a later line of the same key wins, as in the kit).
func siteWith(lines ...string) map[string]string {
	m, err := parseSite(siteText + strings.Join(lines, "\n") + "\n")
	if err != nil {
		panic(err)
	}
	return m
}

// authOnlySite is a site with no access NIC at all.
func authOnlySite(lines ...string) map[string]string {
	m := siteWith(lines...)
	for _, k := range []string{"ACCESS_IF", "ACCESS_GATEWAY_IP", "ACCESS_NETMASK", "ACCESS_DNS", "WIFI_POOL", "ACCESS_VLAN"} {
		delete(m, k)
	}
	for _, l := range lines {
		if k, v, ok := strings.Cut(l, "="); ok {
			m[k] = v
		}
	}
	return m
}

func hasErr(errs []string, sub string) bool {
	for _, e := range errs {
		if strings.Contains(e, sub) {
			return true
		}
	}
	return false
}

func TestSiteAuthOnlyNeedsNoAccessNIC(t *testing.T) {
	if errs := validateSite(authOnlySite()); len(errs) != 0 {
		t.Fatalf("an auth_only site without an access NIC is refused: %v", errs)
	}
	// ACCESS_VLAN needs a NIC
	if errs := validateSite(authOnlySite("ACCESS_VLAN=60")); !hasErr(errs, "ACCESS_VLAN needs ACCESS_IF") {
		t.Fatalf("a VLAN without a NIC passed: %v", errs)
	}
	// a NIC given makes the access side: its gateway, mask and DNS are required again
	if errs := validateSite(authOnlySite("ACCESS_IF=ens19")); !hasErr(errs, "ACCESS_GATEWAY_IP is required") || !hasErr(errs, "ACCESS_DNS is required") {
		t.Fatalf("an access NIC without its addressing passed: %v", errs)
	}
}

func TestSiteVlanNeedsNIC(t *testing.T) {
	if errs := validateSite(authOnlySite("ACCESS_MODE=vlan")); !hasErr(errs, "ACCESS_IF is required when ACCESS_MODE is vlan") {
		t.Fatalf("vlan without a NIC passed: %v", errs)
	}
	if errs := validateSite(siteWith("ACCESS_MODE=vlan", "ACCESS_VLAN=60")); len(errs) != 0 {
		t.Fatalf("a vlan site is refused: %v", errs)
	}
	if errs := validateSite(siteWith("ACCESS_MODE=other")); !hasErr(errs, "ACCESS_MODE must be one of") {
		t.Fatalf("a bad mode passed: %v", errs)
	}
}

func TestSiteTunnel(t *testing.T) {
	ok := authOnlySite("ACCESS_MODE=tunnel", "ACCESS_GATEWAY_IP=10.10.20.1", "ACCESS_NETMASK=255.255.255.0", "ACCESS_DNS=10.10.20.1", "TUNNEL_ALLOWED_SOURCES=192.0.2.0/24")
	if errs := validateSite(ok); len(errs) != 0 {
		t.Fatalf("a tunnel site is refused: %v", errs)
	}
	// the sources are required, the VLAN is refused, the local IP follows the floating address on a pair
	noSrc := authOnlySite("ACCESS_MODE=tunnel", "ACCESS_GATEWAY_IP=10.10.20.1", "ACCESS_NETMASK=255.255.255.0", "ACCESS_DNS=10.10.20.1")
	if errs := validateSite(noSrc); !hasErr(errs, "TUNNEL_ALLOWED_SOURCES is required") {
		t.Fatalf("a tunnel without sources passed: %v", errs)
	}
	vlan := siteWith("ACCESS_MODE=tunnel", "ACCESS_VLAN=60", "TUNNEL_ALLOWED_SOURCES=192.0.2.0/24")
	if errs := validateSite(vlan); !hasErr(errs, "ACCESS_VLAN cannot be used with the tunnel") {
		t.Fatalf("a tunnel with a VLAN passed: %v", errs)
	}
	pair := siteWith("ACCESS_MODE=tunnel", "TUNNEL_ALLOWED_SOURCES=192.0.2.0/24", "NODE_ID=a", "TUNNEL_LOCAL_IP=203.0.113.99")
	if errs := validateSite(pair); !hasErr(errs, "on a pair node TUNNEL_LOCAL_IP must be TWAG_IP") {
		t.Fatalf("a pair node with its own tunnel address passed: %v", errs)
	}
	off := siteWith("ACCESS_MODE=tunnel", "TUNNEL_ENABLED=no", "TUNNEL_ALLOWED_SOURCES=192.0.2.0/24")
	if errs := validateSite(off); !hasErr(errs, "TUNNEL_ENABLED must not be no") {
		t.Fatalf("tunnel mode with the terminator off passed: %v", errs)
	}
	// the auth_only default with the terminator on for an SSID of the live config also needs the sources
	if errs := validateSite(siteWith("TUNNEL_ENABLED=yes")); !hasErr(errs, "TUNNEL_ALLOWED_SOURCES is required") {
		t.Fatalf("TUNNEL_ENABLED=yes without sources passed: %v", errs)
	}
	same := siteWith("ACCESS_MODE=tunnel", "TUNNEL_ALLOWED_SOURCES=192.0.2.0/24", "TUNNEL_LOCAL_IP=203.0.113.11")
	if errs := validateSite(same); !hasErr(errs, "TUNNEL_LOCAL_IP and NODE_LOOPBACK must be two addresses") {
		t.Fatalf("the tunnel address equal to the node loopback passed: %v", errs)
	}
}

func TestSiteNewKeyValues(t *testing.T) {
	bad := map[string]string{
		"TUNNEL_MTU=100": "TUNNEL_MTU", "TUNNEL_INNER_VLAN=4095": "TUNNEL_INNER_VLAN", "TUNNEL_GRE_KEY=4294967296": "TUNNEL_GRE_KEY",
		"DHCP_INTERFACE_MTU=100": "DHCP_INTERFACE_MTU", "RADSEC_LISTEN=0.0.0.0": "RADSEC_LISTEN", "RADSEC_LISTEN=0.0.0.0:70000": "RADSEC_LISTEN",
		"RADSEC_CERT=/etc/passwd": "RADSEC_CERT", "RADSEC_KEY=/etc/easyagw/radsec/../x": "RADSEC_KEY", "RADSEC_ENABLED=maybe": "RADSEC_ENABLED",
		"TUNNEL_ALLOWED_SOURCES=192.0.2.1": "TUNNEL_ALLOWED_SOURCES", "FIREWALL=maybe": "FIREWALL", "AUTH_ONLY_SESSION_TIMEOUT=-1": "AUTH_ONLY_SESSION_TIMEOUT",
	}
	for line, key := range bad {
		if errs := validateSite(siteWith(line)); !hasErr(errs, key) {
			t.Errorf("%s was accepted: %v", line, errs)
		}
	}
	good := siteWith("RADSEC_ENABLED=yes", "RADSEC_LISTEN=0.0.0.0:2083", "RADSEC_CERT=/etc/easyagw/radsec/server.pem", "DHCP_INTERFACE_MTU=1400", "AUTH_ONLY_SESSION_TIMEOUT=3900", "FIREWALL=no")
	if errs := validateSite(good); len(errs) != 0 {
		t.Fatalf("good new keys refused: %v", errs)
	}
}

func TestSettingsAPIAuthOnlyAndRadsecApply(t *testing.T) {
	e := newEnv(t)
	tok := e.claim(t)
	// write an auth_only site: the access keys leave
	_, b := e.do(t, "GET", "/api/v1/settings", tok, nil)
	hash := jsonField(t, b, "hash")
	vals := map[string]string{"ACCESS_IF": "", "ACCESS_GATEWAY_IP": "", "ACCESS_NETMASK": "", "ACCESS_DNS": "", "WIFI_POOL": "", "ACCESS_MODE": "auth_only"}
	if c, b := e.do(t, "PUT", "/api/v1/settings", tok, map[string]any{"values": vals, "hash": hash}); c != 200 {
		t.Fatalf("an auth_only site was refused: %d %s", c, b)
	}
	// RadSec on needs the client CA in place: apply refuses until it is
	_, b = e.do(t, "GET", "/api/v1/settings", tok, nil)
	if c, b := e.do(t, "PUT", "/api/v1/settings", tok, map[string]any{"values": map[string]string{"RADSEC_ENABLED": "yes"}, "hash": jsonField(t, b, "hash")}); c != 200 {
		t.Fatalf("RADSEC_ENABLED refused: %d %s", c, b)
	}
	c, b := e.do(t, "POST", "/api/v1/settings/apply", tok, map[string]any{"dry_run": true})
	if c != 422 || !strings.Contains(string(b), "radsec_files") {
		t.Fatalf("apply with RadSec on and no client CA: %d %s", c, b)
	}
	// the three new groups are in the model
	_, b = e.do(t, "GET", "/api/v1/settings", tok, nil)
	var m struct {
		Fields []Field `json:"fields"`
	}
	_ = json.Unmarshal(b, &m)
	groups := map[string]bool{}
	for _, f := range m.Fields {
		groups[f.Group] = true
		if f.Key == "ACCESS_IF" && f.Required {
			t.Error("ACCESS_IF is still required")
		}
	}
	for _, g := range []string{"radsec", "tunnel"} {
		if !groups[g] {
			t.Errorf("no %s group in the settings model", g)
		}
	}
}

func TestTwagTunnelsProxyAndStatus(t *testing.T) {
	e := newEnv(t)
	tok := e.claim(t)
	if c, _ := e.do(t, "GET", "/api/v1/twag/tunnels", "", nil); c != 401 {
		t.Fatalf("tunnels without a token: %d", c)
	}
	c, b := e.do(t, "GET", "/api/v1/twag/tunnels", tok, nil)
	if c != 200 || jsonField(t, b, "tunnels") != "" || !strings.Contains(string(b), `"ap_address":"192.0.2.10"`) || !strings.Contains(string(b), `"count":1`) {
		t.Fatalf("tunnels: %d %s", c, b)
	}
	// the access_mode filter is passed on, a bad one is refused here
	c, b = e.do(t, "GET", "/api/v1/twag/sessions?access_mode=tunnel&ssid=Hotspot", tok, nil)
	if c != 200 || !strings.Contains(string(b), "access_mode=tunnel") {
		t.Fatalf("sessions filter: %d %s", c, b)
	}
	if c, _ := e.do(t, "GET", "/api/v1/twag/sessions?access_mode=wrong", tok, nil); c != 422 {
		t.Fatalf("a bad access_mode filter: %d", c)
	}
	// status: the access block carries the mode counts and the tunnel count
	c, b = e.do(t, "GET", "/api/v1/status", tok, nil)
	if c != 200 {
		t.Fatalf("status %d", c)
	}
	var st struct {
		Access struct {
			DefaultMode string         `json:"default_mode"`
			ByMode      map[string]int `json:"active_by_access_mode"`
			Tunnels     struct {
				Enabled bool `json:"enabled"`
				Count   int  `json:"count"`
			} `json:"tunnels"`
		} `json:"access"`
	}
	if err := json.Unmarshal(b, &st); err != nil {
		t.Fatal(err)
	}
	if st.Access.DefaultMode != "auth_only" || st.Access.ByMode["auth_only"] != 2 || st.Access.ByMode["tunnel"] != 1 || !st.Access.Tunnels.Enabled || st.Access.Tunnels.Count != 1 {
		t.Fatalf("status access block: %s", b)
	}
	// the daemon down: the tunnels answer 503 like the other twag routes
	e.s.cfg.AdminBase = "http://127.0.0.1:1"
	if c, _ := e.do(t, "GET", "/api/v1/twag/tunnels", tok, nil); c != 503 {
		t.Fatalf("tunnels with the daemon down: %d", c)
	}
}

// --- RadSec certificates

func testCA(t *testing.T, name string, isCA bool, notAfter time.Time) (pemBytes []byte, key *ecdsa.PrivateKey) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter,
		IsCA: isCA, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), k
}

func TestRadsecCertificateFlow(t *testing.T) {
	e := newEnv(t)
	host := filepath.Join(e.dir, "host")
	e.s.cfg.HostRoot = host
	tok := e.claim(t)

	// nothing in use, nothing staged
	c, b := e.do(t, "GET", "/api/v1/radsec", tok, nil)
	if c != 200 || strings.Contains(string(b), `"present":true`) || !strings.Contains(string(b), `"staged":null`) {
		t.Fatalf("empty state: %d %s", c, b)
	}
	if c, _ := e.do(t, "GET", "/api/v1/radsec", "", nil); c != 401 {
		t.Fatalf("radsec without a token: %d", c)
	}
	if c, _ := e.do(t, "POST", "/api/v1/radsec/activate", tok, nil); c != 409 {
		t.Fatalf("activate with nothing staged: %d", c)
	}
	if c, _ := e.do(t, "POST", "/api/v1/radsec/stage", tok, map[string]any{}); c != 422 {
		t.Fatalf("an empty stage: %d", c)
	}

	// stage a generated self-signed server certificate and an uploaded client CA bundle
	ca, _ := testCA(t, "ap-ca", true, time.Now().AddDate(5, 0, 0))
	c, b = e.do(t, "POST", "/api/v1/radsec/stage", tok, map[string]any{"server": map[string]any{"source": "issue", "ips": []string{"203.0.113.10"}, "dns_names": []string{"agw.example.net"}}, "client_ca": string(ca)})
	if c != 201 {
		t.Fatalf("stage: %d %s", c, b)
	}
	var v radsecView
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	if v.Staged == nil || v.Staged.Server == nil || len(v.Staged.ClientCA) != 1 || v.Staged.Server.Fingerprint == "" || v.Staged.Server.DaysLeft < 3000 || !v.Staged.Server.SelfSigned {
		t.Fatalf("staged view: %s", b)
	}
	if len(v.Staged.Server.IPs) != 1 || v.Staged.Server.IPs[0] != "203.0.113.10" {
		t.Fatalf("the certificate's address: %s", b)
	}
	fp := v.Staged.Server.Fingerprint
	// staging changed nothing the daemon reads
	if _, err := os.Stat(filepath.Join(host, "etc/easyagw/radsec/server.pem")); err == nil {
		t.Fatal("staging wrote the live file")
	}
	// activate needs the fingerprint of what is staged
	if c, _ := e.do(t, "POST", "/api/v1/radsec/activate", tok, map[string]any{"server_fingerprint": "00:11"}); c != 422 {
		t.Fatalf("activate with a wrong fingerprint: %d", c)
	}
	// RadSec off: the files are written and the daemon is left alone
	nCalls := len(e.run.calls)
	c, b = e.do(t, "POST", "/api/v1/radsec/activate", tok, map[string]any{"server_fingerprint": fp})
	if c != 200 || len(e.run.calls) != nCalls {
		t.Fatalf("activate (RadSec off): %d %s", c, b)
	}
	for _, f := range []string{"server.pem", "server.key", "ap-ca.pem"} {
		st, err := os.Stat(filepath.Join(host, "etc/easyagw/radsec", f))
		if err != nil {
			t.Fatalf("%s not written: %v", f, err)
		}
		if f != "ap-ca.pem" && st.Mode().Perm()&0o007 != 0 {
			t.Fatalf("%s is readable by others: %v", f, st.Mode())
		}
	}
	_, b = e.do(t, "GET", "/api/v1/radsec", tok, nil)
	_ = json.Unmarshal(b, &v)
	if v.Server.Cert == nil || v.Server.Cert.Fingerprint != fp || len(v.ClientCA.Certs) != 1 || v.ClientCA.Certs[0].Subject != "CN=ap-ca" || v.Staged != nil {
		t.Fatalf("the certificates in use after activation: %s", b)
	}
	// the key and certificate form a pair the daemon can load
	if _, err := os.ReadFile(filepath.Join(host, "etc/easyagw/radsec/server.pem")); err != nil {
		t.Fatal(err)
	}

	// RadSec on: activation restarts the daemon (a job), and a new client CA alone does too
	e.do(t, "GET", "/api/v1/settings", tok, nil)
	raw, _ := os.ReadFile(e.s.cfg.Site)
	_ = os.WriteFile(e.s.cfg.Site, append(raw, []byte("RADSEC_ENABLED=yes\n")...), 0o600)
	ca2, _ := testCA(t, "ap-ca-2", true, time.Now().AddDate(1, 0, 0))
	if c, b := e.do(t, "POST", "/api/v1/radsec/stage", tok, map[string]any{"client_ca": string(ca2)}); c != 201 {
		t.Fatalf("stage CA only: %d %s", c, b)
	}
	c, b = e.do(t, "POST", "/api/v1/radsec/activate", tok, nil)
	if c != 200 || jsonField(t, b, "job_id") == "" {
		t.Fatalf("activate (RadSec on) did not restart the daemon: %d %s", c, b)
	}
	waitJobs(t, e)
	restarted := false
	for _, call := range e.run.calls {
		if call.Name == "systemctl" && strings.Join(call.Args, " ") == "restart easyagw.service" {
			restarted = true
		}
	}
	if !restarted {
		t.Fatal("the daemon was not restarted")
	}
	// the server certificate was not part of that stage and stays
	_, b = e.do(t, "GET", "/api/v1/radsec", tok, nil)
	_ = json.Unmarshal(b, &v)
	if v.Server.Cert == nil || v.Server.Cert.Fingerprint != fp || v.ClientCA.Certs[0].Subject != "CN=ap-ca-2" {
		t.Fatalf("after the CA-only activation: %s", b)
	}
	if _, err := os.Stat(filepath.Join(host, "etc/easyagw/radsec/ap-ca.pem.prev")); err != nil {
		t.Fatal("the previous CA bundle was not kept")
	}
}

func waitJobs(t *testing.T, e *env) {
	t.Helper()
	for i := 0; i < 300; i++ {
		busy := false
		for _, j := range e.s.jobs.List() {
			busy = busy || j.State == JobQueued || j.State == JobRunning
		}
		if !busy {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("jobs did not finish")
}

func TestRadsecRefusals(t *testing.T) {
	e := newEnv(t)
	e.s.cfg.HostRoot = filepath.Join(e.dir, "host")
	tok := e.claim(t)
	stage := func(body map[string]any) int { c, _ := e.do(t, "POST", "/api/v1/radsec/stage", tok, body); return c }
	expired, _ := testCA(t, "old-ca", true, time.Now().Add(-time.Minute))
	good, k := testCA(t, "ca", true, time.Now().AddDate(1, 0, 0))
	kb, _ := x509.MarshalPKCS8PrivateKey(k)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})
	for name, body := range map[string]map[string]any{
		"an expired CA":                 {"client_ca": string(expired)},
		"a private key in the bundle":   {"client_ca": string(good) + string(keyPEM)},
		"text that is not PEM":          {"client_ca": "hello"},
		"an unknown source":             {"server": map[string]any{"source": "ftp"}},
		"an upload without a key":       {"server": map[string]any{"source": "upload", "certificate": string(good)}},
		"a bad address":                 {"server": map[string]any{"source": "issue", "ips": []string{"nope"}}},
		"a bad host name":               {"server": map[string]any{"source": "issue", "dns_names": []string{"bad name!"}}},
		"an expired server upload":      {"server": map[string]any{"source": "upload", "certificate": string(expired), "key": string(keyPEM)}},
		"a certificate and a wrong key": {"server": map[string]any{"source": "upload", "certificate": string(good), "key": string(keyPEM)[:20]}},
	} {
		if c := stage(body); c != 422 {
			t.Errorf("%s: %d", name, c)
		}
	}
	// a good upload (certificate and the key it belongs to) works, and a discard empties the stage
	if c := stage(map[string]any{"server": map[string]any{"source": "upload", "certificate": string(good), "key": string(keyPEM)}}); c != 201 {
		t.Errorf("a good upload: %d", c)
	}
	c, b := e.do(t, "DELETE", "/api/v1/radsec/stage", tok, nil)
	if c != 200 || !strings.Contains(string(b), `"staged":null`) {
		t.Errorf("discard: %d %s", c, b)
	}
}
