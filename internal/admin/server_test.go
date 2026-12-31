package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vectorcore/twag/internal/config"
	"github.com/vectorcore/twag/internal/diameter"
	"github.com/vectorcore/twag/internal/events"
	"github.com/vectorcore/twag/internal/metrics"
	"github.com/vectorcore/twag/internal/radius"
	"github.com/vectorcore/twag/internal/session"
)

const testCfg = `
twag: {name: agw-test, realm: epc.example}
access: {interface: eth1, gateway_ip: 10.10.60.1}
aaa:
  sta: {origin_host: agw.epc.example, origin_realm: epc.example, destination_realm: epc.example, peer_addr: "192.0.2.11:3868"}
gtp: {local_gtpc_ip: 127.0.0.1, local_gtpu_ip: 127.0.0.1, remote_pgw_gtpc_ip: 198.51.100.37, remote_pgw_gtpu_ip: 198.51.100.37}
radius:
  secret: s3cret
  clients:
    - {name: ap-lobby, source: 192.0.2.10, secret: ap-secret}
`

type fixture struct {
	t        *testing.T
	srv      *Server
	cfgPath  string
	role     string
	applied  int
	released []string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte("tok-123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(testCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, cfgPath: cfgPath, role: "active"}
	now := time.Now()
	sessions := []session.Session{{
		ID: "s1", IMSI: "001010000000001", MSISDN: "15550001", MACAddress: "aa:bb:cc:dd:ee:01", SubscriberIP: net.ParseIP("10.10.70.5"),
		State: session.Active, CalledStationID: "AA-BB-CC-00-00-01:Hotspot", WiFiMode: config.WiFiModeNativeIMS, NASIP: "192.0.2.10",
		NASIdentifier: "ap-lobby", APN: "ims", CreatedAt: now.Add(-90 * time.Second), AcctInputOctets: 10, AcctOutputOctets: 20,
		PCSCF: []string{"10.10.1.5"},
	}}
	ev := events.NewRing(10)
	ev.Add(events.Event{Type: events.TypeAuth, Result: "success", IMSI: "001010000000001"})
	ev.Add(events.Event{Type: events.TypeDetach, IMSI: "001010000000002"})
	reg := metrics.NewRegistry()
	reg.NewCounter("easyagw_test_total", "t").Inc()
	d := Deps{
		Started: now.Add(-time.Minute), NodeName: "agw-test", Realm: "epc.example", TokenFile: tokenFile,
		Role:     func() (string, string, time.Time) { return f.role, "initial", now },
		SetRole:  func(r string) error { f.role = r; return nil },
		Sessions: func() []session.Session { return sessions },
		APs: func() []radius.APRecord {
			return []radius.APRecord{{SourceIP: "192.0.2.10", NASIdentifier: "ap-lobby", SSID: "Hotspot", AuthAccepts: 3, AuthRejects: 1, AuthRequestCount: 6, FirstSeen: now, LastSeen: now}}
		},
		STa: func() diameter.STaStatus {
			return diameter.STaStatus{PeerAddr: "192.0.2.11:3868", State: "open", CERComplete: true}
		},
		STaOrigin:    "agw.epc.example",
		S2a:          func() S2aInfo { return S2aInfo{LocalIP: "127.0.0.1", PeerIP: "198.51.100.37", Echo: "healthy"} },
		GTPInterface: "gtp0", GTPUp: func() bool { return true },
		Listeners: func() Listeners { return Listeners{AuthBound: true, AcctBound: true, DHCP: true, ARPProxy: true} },
		Release: func(_ context.Context, imsi, mac string) (ReleaseResult, error) {
			if imsi == "001010000000001" || mac == "aa:bb:cc:dd:ee:01" {
				f.released = append(f.released, imsi+mac)
				return ReleaseResult{SessionID: "s1", IMSI: "001010000000001", MAC: "aa:bb:cc:dd:ee:01", S2aDelete: "ok", DM: "ack"}, nil
			}
			return ReleaseResult{}, ErrNotFound
		},
		Config: NewConfigManager(cfgPath, loaded, func(*config.Config) error { f.applied++; return nil }),
		Events: ev, Metrics: reg,
	}
	f.srv = New("127.0.0.1:0", d)
	return f
}

func (f *fixture) do(method, path, body string, token string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rr := httptest.NewRecorder()
	f.srv.Handler().ServeHTTP(rr, req)
	return rr
}

func (f *fixture) get(path string) map[string]any {
	rr := f.do("GET", path, "", "tok-123")
	if rr.Code != 200 {
		f.t.Fatalf("GET %s = %d %s", path, rr.Code, rr.Body)
	}
	var m map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &m); err != nil {
		f.t.Fatalf("decode: %v", err)
	}
	return m
}

func TestAuth(t *testing.T) {
	f := newFixture(t)
	for name, tok := range map[string]string{"none": "", "wrong": "nope"} {
		rr := f.do("GET", "/api/v1/status", "", tok)
		if rr.Code != 401 {
			t.Errorf("%s token: code %d", name, rr.Code)
		}
		if !strings.Contains(rr.Body.String(), `"code":"unauthorized"`) {
			t.Errorf("%s: error body %s", name, rr.Body)
		}
	}
	for _, p := range []string{"/metrics", "/api/v1/sessions", "/api/v1/config", "/api/v1/events", "/api/v1/aps", "/api/v1/ha"} {
		if rr := f.do("GET", p, "", ""); rr.Code != 401 {
			t.Errorf("%s without token = %d", p, rr.Code)
		}
	}
	if rr := f.do("GET", "/api/v1/health", "", ""); rr.Code != 200 {
		t.Errorf("health must be open: %d", rr.Code)
	}
	// token rotation is picked up without restart
	if err := os.WriteFile(f.srv.d.TokenFile, []byte("rotated\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(f.srv.d.TokenFile, future, future)
	if rr := f.do("GET", "/api/v1/status", "", "tok-123"); rr.Code != 401 {
		t.Errorf("old token after rotation = %d", rr.Code)
	}
	if rr := f.do("GET", "/api/v1/status", "", "rotated"); rr.Code != 200 {
		t.Errorf("new token = %d", rr.Code)
	}
}

func TestStatusAndHealth(t *testing.T) {
	f := newFixture(t)
	st := f.get("/api/v1/status")
	if st["role"] != "active" || st["build"].(map[string]any)["product"] != "EasyAGW" {
		t.Fatalf("status = %v", st)
	}
	if st["sta"].(map[string]any)["state"] != "open" || st["s2a"].(map[string]any)["echo"] != "healthy" || st["gtp0"].(map[string]any)["up"] != true {
		t.Fatalf("status components = %v", st)
	}
	if st["sessions"].(map[string]any)["total"].(float64) != 1 || st["aps"].(float64) != 1 {
		t.Fatalf("counts = %v", st)
	}
	if st["sessions"].(map[string]any)["active_by_wifi_mode"].(map[string]any)["native_ims"].(float64) != 1 {
		t.Fatalf("by mode = %v", st["sessions"])
	}
	h := f.get("/api/v1/health")
	if h["ok"] != true {
		t.Fatalf("health = %v", h)
	}
	f.srv.d.GTPUp = func() bool { return false }
	if rr := f.do("GET", "/api/v1/health", "", ""); rr.Code != 503 {
		t.Fatalf("health with gtp0 down = %d", rr.Code)
	}
	// a standby is healthy without RADIUS listeners
	f.srv.d.GTPUp = func() bool { return true }
	f.role = "standby"
	f.srv.d.Listeners = func() Listeners { return Listeners{} }
	if rr := f.do("GET", "/api/v1/health", "", ""); rr.Code != 200 {
		t.Fatalf("standby health = %d %s", rr.Code, rr.Body)
	}
}

func TestSessionsAPsEvents(t *testing.T) {
	f := newFixture(t)
	s := f.get("/api/v1/sessions")
	list := s["sessions"].([]any)
	if len(list) != 1 {
		t.Fatalf("sessions = %v", s)
	}
	v := list[0].(map[string]any)
	for k, want := range map[string]any{"imsi": "001010000000001", "msisdn": "15550001", "mac": "aa:bb:cc:dd:ee:01", "ip": "10.10.70.5",
		"ssid": "Hotspot", "apn": "ims", "wifi_mode": "native_ims", "ap": "ap-lobby", "bytes_in": 10.0} {
		if v[k] != want {
			t.Errorf("session[%s] = %v, want %v", k, v[k], want)
		}
	}
	if v["age_seconds"].(float64) < 89 || v["pcscf"].([]any)[0] != "10.10.1.5" {
		t.Errorf("session = %v", v)
	}
	if n := f.get("/api/v1/sessions?imsi=999")["count"].(float64); n != 0 {
		t.Errorf("imsi filter count = %v", n)
	}
	aps := f.get("/api/v1/aps")["aps"].([]any)[0].(map[string]any)
	if aps["name"] != "ap-lobby" || aps["auth_ok"].(float64) != 3 || aps["auth_fail"].(float64) != 1 || aps["sessions"].(float64) != 1 {
		t.Errorf("ap = %v", aps)
	}
	ev := f.get("/api/v1/events")["events"].([]any)
	if len(ev) != 2 || ev[0].(map[string]any)["type"] != "detach" {
		t.Errorf("events (newest first) = %v", ev)
	}
	if n := f.get("/api/v1/events?type=auth")["count"].(float64); n != 1 {
		t.Errorf("type filter = %v", n)
	}
	if rr := f.do("GET", "/api/v1/events?limit=0", "", "tok-123"); rr.Code != 400 {
		t.Errorf("bad limit = %d", rr.Code)
	}
}

func TestReleaseAndDisconnect(t *testing.T) {
	f := newFixture(t)
	rr := f.do("POST", "/api/v1/sessions/001010000000001/release", "", "tok-123")
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), `"dm":"ack"`) || !strings.Contains(rr.Body.String(), `"s2a_delete":"ok"`) {
		t.Fatalf("release = %d %s", rr.Code, rr.Body)
	}
	if rr := f.do("POST", "/api/v1/sessions/001010000000009/release", "", "tok-123"); rr.Code != 404 {
		t.Errorf("unknown imsi = %d", rr.Code)
	}
	if rr := f.do("POST", "/api/v1/sessions/notanimsi/release", "", "tok-123"); rr.Code != 400 {
		t.Errorf("bad imsi = %d", rr.Code)
	}
	if rr := f.do("POST", "/api/v1/sessions/AA-BB-CC-DD-EE-01/disconnect", "", "tok-123"); rr.Code != 200 {
		t.Errorf("disconnect dash mac = %d %s", rr.Code, rr.Body)
	}
	if rr := f.do("POST", "/api/v1/sessions/zz/disconnect", "", "tok-123"); rr.Code != 400 {
		t.Errorf("bad mac = %d", rr.Code)
	}
	if rr := f.do("POST", "/api/v1/sessions/aa:bb:cc:dd:ee:99/disconnect", "", "tok-123"); rr.Code != 404 {
		t.Errorf("unknown mac = %d", rr.Code)
	}
	if len(f.released) != 2 {
		t.Errorf("released = %v", f.released)
	}
	if rr := f.do("POST", "/api/v1/sessions/001010000000001/release", "", ""); rr.Code != 401 {
		t.Errorf("release without token = %d", rr.Code)
	}
	if rr := f.do("GET", "/api/v1/sessions/001010000000001/release", "", "tok-123"); rr.Code != 405 {
		t.Errorf("GET release = %d", rr.Code)
	}
}

func jsonBody(t *testing.T, v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestConfigGetValidateApply(t *testing.T) {
	f := newFixture(t)
	g := f.get("/api/v1/config")
	if !strings.Contains(g["yaml"].(string), "ap-secret") || g["path"] != f.cfgPath {
		t.Fatalf("config get = %v", g)
	}
	red := f.get("/api/v1/config?redact=1")["yaml"].(string)
	if strings.Contains(red, "ap-secret") || strings.Contains(red, "s3cret") || !strings.Contains(red, "********") {
		t.Fatalf("redacted config leaks secrets:\n%s", red)
	}

	live := strings.Replace(testCfg, "{name: ap-lobby, source: 192.0.2.10, secret: ap-secret}", "{name: ap-lobby, source: 192.0.2.10, secret: new-secret}\n    - {name: ap-gym, source: 192.0.2.11, secret: gym}", 1)
	rr := f.do("POST", "/api/v1/config/validate", jsonBody(t, map[string]any{"yaml": live}), "tok-123")
	var p Plan
	_ = json.Unmarshal(rr.Body.Bytes(), &p)
	if rr.Code != 200 || !p.Valid || len(p.Live) == 0 || len(p.RestartRequired) != 0 {
		t.Fatalf("validate live = %d %+v", rr.Code, p)
	}
	if f.applied != 0 {
		t.Fatal("validate must not apply")
	}
	if b, _ := os.ReadFile(f.cfgPath); string(b) != testCfg {
		t.Fatal("validate must not write")
	}
	// dry run
	rr = f.do("PUT", "/api/v1/config", jsonBody(t, map[string]any{"yaml": live, "dry_run": true}), "tok-123")
	if rr.Code != 200 || f.applied != 0 {
		t.Fatalf("dry run = %d applied=%d", rr.Code, f.applied)
	}
	// apply live change
	rr = f.do("PUT", "/api/v1/config", jsonBody(t, map[string]any{"yaml": live}), "tok-123")
	_ = json.Unmarshal(rr.Body.Bytes(), &p)
	if rr.Code != 200 || !p.Applied || f.applied != 1 {
		t.Fatalf("apply live = %d %s applied=%d", rr.Code, rr.Body, f.applied)
	}
	if b, _ := os.ReadFile(f.cfgPath); string(b) != live {
		t.Fatal("file not written")
	}
	if b, _ := os.ReadFile(f.cfgPath + ".bak"); string(b) != testCfg {
		t.Fatal("backup not kept")
	}
	// site key change: applied to file, flagged restart_required
	site := strings.Replace(live, "198.51.100.37", "198.51.100.38", 2)
	rr = f.do("PUT", "/api/v1/config", jsonBody(t, map[string]any{"yaml": site}), "tok-123")
	p = Plan{}
	_ = json.Unmarshal(rr.Body.Bytes(), &p)
	if rr.Code != 200 || len(p.RestartRequired) == 0 || !strings.Contains(strings.Join(p.RestartRequired, ","), "gtp.remote_pgw_gtpc_ip") {
		t.Fatalf("site change = %d %s", rr.Code, rr.Body)
	}
	if got := f.get("/api/v1/status")["config"].(map[string]any)["restart_required"].([]any); len(got) == 0 {
		t.Errorf("status must list restart_required")
	}
	// invalid
	rr = f.do("PUT", "/api/v1/config", jsonBody(t, map[string]any{"yaml": "twag: {}"}), "tok-123")
	if rr.Code != 422 || !strings.Contains(rr.Body.String(), `"valid":false`) {
		t.Fatalf("invalid apply = %d %s", rr.Code, rr.Body)
	}
	if b, _ := os.ReadFile(f.cfgPath); string(b) != site {
		t.Fatal("invalid config must not change the file")
	}
	if rr := f.do("PUT", "/api/v1/config", `{"yaml":"x","bogus":1}`, "tok-123"); rr.Code != 400 {
		t.Errorf("unknown field = %d", rr.Code)
	}
}

func TestConfigReloadFromFile(t *testing.T) {
	f := newFixture(t)
	if err := os.WriteFile(f.cfgPath, []byte(strings.Replace(testCfg, "s3cret", "rotated-secret", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := f.srv.d.Config.Reload()
	if err != nil || !p.Applied || f.applied != 1 || !strings.Contains(strings.Join(p.Live, ","), "radius.secret") {
		t.Fatalf("reload = %+v err=%v applied=%d", p, err, f.applied)
	}
	_ = os.WriteFile(f.cfgPath, []byte("garbage: ["), 0o600)
	if _, err := f.srv.d.Config.Reload(); err == nil || f.applied != 1 {
		t.Fatal("invalid file must not be applied")
	}
}

func TestHARoleEndpoint(t *testing.T) {
	f := newFixture(t)
	rr := f.do("POST", "/api/v1/ha/role", `{"role":"standby"}`, "tok-123")
	if rr.Code != 200 || f.role != "standby" {
		t.Fatalf("set role = %d %s role=%s", rr.Code, rr.Body, f.role)
	}
	if rr := f.do("POST", "/api/v1/ha/role", `{"role":"boss"}`, "tok-123"); rr.Code != 400 {
		t.Errorf("bad role = %d", rr.Code)
	}
	if f.get("/api/v1/ha")["role"] != "standby" {
		t.Error("ha get")
	}
}

func TestMetricsEndpointAndStart(t *testing.T) {
	f := newFixture(t)
	rr := f.do("GET", "/metrics", "", "tok-123")
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), "easyagw_test_total 1") || !strings.HasPrefix(rr.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("metrics = %d %s", rr.Code, rr.Body)
	}
	// real listener on an ephemeral loopback port
	if err := f.srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer f.srv.Stop(context.Background()) //nolint:errcheck
	req, _ := http.NewRequest("GET", "http://"+f.srv.Addr()+"/api/v1/status", nil)
	req.Header.Set("Authorization", "Bearer tok-123")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close() //nolint:errcheck
	if resp.StatusCode != 200 {
		t.Fatalf("live GET = %d", resp.StatusCode)
	}
}

func TestStartFailsWithoutToken(t *testing.T) {
	f := newFixture(t)
	f.srv.tok.path = filepath.Join(t.TempDir(), "missing")
	if err := f.srv.Start(); err == nil {
		t.Fatal("expected token error")
	}
	empty := filepath.Join(t.TempDir(), "empty")
	_ = os.WriteFile(empty, []byte("\n"), 0o600)
	f.srv.tok.path = empty
	if err := f.srv.Start(); err == nil {
		t.Fatal("empty token must fail")
	}
}

func TestRedactSecretsFlowAndBlock(t *testing.T) {
	in := "radius:\n  secret: abc\n  clients:\n    - {name: a, source: 1.2.3.4, secret: xyz}\n    - name: b\n      secret: qqq\n"
	out := redactSecrets(in)
	for _, leak := range []string{"abc", "xyz", "qqq"} {
		if strings.Contains(out, leak) {
			t.Errorf("leaked %s:\n%s", leak, out)
		}
	}
	if !strings.Contains(out, "name: a") || !bytes.Contains([]byte(out), []byte("source: 1.2.3.4")) {
		t.Errorf("non-secret content lost:\n%s", out)
	}
}
