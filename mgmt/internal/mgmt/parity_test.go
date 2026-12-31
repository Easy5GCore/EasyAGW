package mgmt

import (
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"strings"
	"testing"
)

const liveYAML = `logging:
  level: info
access:
  default_mode: auth_only
  dhcp:
    pcscf_option_120: false
radius:
  secret: site-secret-value
  vlan_id: 0
  clients:
    - {name: ap-lobby, source: 192.0.2.10, secret: ap-secret-1}
ssids:
  - {ssid: "*", apn: internet, wifi_mode: internet_via_epdg}
gtp:
  control_echo: {enabled: true, interval_seconds: 60, timeout_seconds: 5, max_failures: 3}
`

func (e *env) setYAML(y string) {
	e.dm.mu.Lock()
	e.dm.yaml = y
	e.dm.mu.Unlock()
}

func TestLiveGetMasksSecretsAndListsSiteKeys(t *testing.T) {
	e := newEnv(t)
	tok := e.claim(t)
	e.setYAML(liveYAML)
	c, b := e.do(t, "GET", "/api/v1/twag/live", tok, nil)
	if c != 200 || strings.Contains(string(b), "ap-secret-1") || strings.Contains(string(b), "site-secret-value") {
		t.Fatalf("%d %s", c, b)
	}
	var out struct {
		Doc struct {
			AP []struct {
				Name      string `json:"name"`
				SecretSet bool   `json:"secret_set"`
				Secret    string `json:"secret"`
			} `json:"ap_groups"`
			SSIDs []map[string]any `json:"ssids"`
		} `json:"doc"`
		Site []map[string]any `json:"site"`
		Hash string           `json:"hash"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Doc.AP) != 1 || !out.Doc.AP[0].SecretSet || out.Doc.AP[0].Secret != "" || len(out.Doc.SSIDs) != 1 || out.Hash == "" {
		t.Fatalf("%+v", out)
	}
	var sawVLAN bool
	for _, s := range out.Site {
		sawVLAN = sawVLAN || (s["key"] == "radius.vlan_id" && s["setting"] == "ACCESS_VLAN")
	}
	if !sawVLAN {
		t.Fatalf("site keys: %v", out.Site)
	}
}

func TestLivePlanThenPutKeepsSecretsAndRefusesSiteKeys(t *testing.T) {
	e := newEnv(t)
	tok := e.claim(t)
	e.setYAML(liveYAML)
	doc := map[string]any{
		"ssids":     []map[string]any{{"ssid": "Hotspot", "apn": "wifi", "wifi_mode": "internet_via_epdg"}, {"ssid": "*", "apn": "internet"}},
		"ap_groups": []map[string]any{{"name": "ap-lobby", "source": "192.0.2.10"}, {"name": "ap-new", "source": "192.0.2.0/24", "secret": "brand-new-secret", "access_mode": "tunnel"}},
		"dhcp":      map[string]any{"pcscf_option_120": true},
		"timers":    map[string]any{"s2a": map[string]any{"control_echo": map[string]any{"interval_seconds": 120}}},
		"passpoint": map[string]any{"domains": []string{"example.net"}},
	}
	// a site key in the document is refused with the way to change it
	if c, b := e.do(t, "POST", "/api/v1/twag/live/plan", tok, map[string]any{"doc": map[string]any{"radius": map[string]any{"vlan_id": 5}}}); c != 422 || !strings.Contains(string(b), "settings") {
		t.Fatalf("site key: %d %s", c, b)
	}
	// an unknown field inside a section is refused (a typo does not apply nothing silently)
	if c, _ := e.do(t, "POST", "/api/v1/twag/live/plan", tok, map[string]any{"doc": map[string]any{"ssids": []map[string]any{{"ssid": "x", "apn": "y", "wifi-mode": "z"}}}}); c != 422 {
		t.Fatalf("typo: %d", c)
	}
	c, b := e.do(t, "POST", "/api/v1/twag/live/plan", tok, map[string]any{"doc": doc})
	if c != 200 {
		t.Fatalf("plan: %d %s", c, b)
	}
	plan := jsonField(t, b, "plan_id")
	if plan == "" || strings.Contains(string(b), "brand-new-secret") || strings.Contains(string(b), "ap-secret-1") {
		t.Fatalf("plan: %s", b)
	}
	// not the reviewed document: refused
	other := map[string]any{"dhcp": map[string]any{"pcscf_option_120": false}}
	if c, _ := e.do(t, "PUT", "/api/v1/twag/live", tok, map[string]any{"doc": other, "plan_id": plan}); c != 409 {
		t.Fatalf("an unreviewed document applied: %d", c)
	}
	if c, b = e.do(t, "PUT", "/api/v1/twag/live", tok, map[string]any{"doc": doc, "plan_id": plan}); c != 200 {
		t.Fatalf("put: %d %s", c, b)
	}
	e.dm.mu.Lock()
	got := e.dm.yaml
	e.dm.mu.Unlock()
	for _, want := range []string{"ap-secret-1", "brand-new-secret", "name: ap-new", "access_mode: tunnel", "ssid: Hotspot", "pcscf_option_120: true", "interval_seconds: 120", "example.net", "site-secret-value"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	// the secret of an existing group was kept, not blanked
	if strings.Count(got, "secret: ap-secret-1") != 1 {
		t.Errorf("the kept secret is gone:\n%s", got)
	}
}

func TestPasspointGetAndPut(t *testing.T) {
	e := newEnv(t)
	tok := e.claim(t)
	e.setYAML(liveYAML)
	c, b := e.do(t, "GET", "/api/v1/twag/passpoint", tok, nil)
	if c != 200 || jsonField(t, b, "realm") != "epc.example" {
		t.Fatalf("%d %s", c, b)
	}
	if c, b = e.do(t, "PUT", "/api/v1/twag/passpoint", tok, map[string]any{"hessid": "aa:bb:cc:00:00:01", "domains": []string{"example.net"}}); c != 200 {
		t.Fatalf("put: %d %s", c, b)
	}
	e.dm.mu.Lock()
	got := e.dm.yaml
	e.dm.mu.Unlock()
	if !strings.Contains(got, "hessid: aa:bb:cc:00:00:01") || !strings.Contains(got, "pcscf_option_120") {
		t.Fatalf("passpoint not stored, or the rest of the file lost:\n%s", got)
	}
}

func TestSessionsAndEventsQueries(t *testing.T) {
	e := newEnv(t)
	tok := e.claim(t)
	c, b := e.do(t, "GET", "/api/v1/twag/sessions?mac=aa:bb:cc:dd:ee:01&limit=10&offset=0&q=lobby&apn=ims", tok, nil)
	if c != 200 || !strings.Contains(string(b), "mac=aa") || !strings.Contains(string(b), "limit=10") {
		t.Fatalf("%d %s", c, b)
	}
	if c, _ = e.do(t, "GET", "/api/v1/twag/sessions?limit=x", tok, nil); c != 422 {
		t.Fatalf("bad limit: %d", c)
	}
	if c, _ = e.do(t, "GET", "/api/v1/twag/sessions?bogus=1", tok, nil); c != 422 {
		t.Fatalf("unknown parameter: %d", c)
	}
	c, b = e.do(t, "GET", "/api/v1/twag/events?after=0&limit=500", tok, nil)
	if c != 200 || !strings.Contains(string(b), "boot_id") || !strings.Contains(string(b), "after=0") {
		t.Fatalf("%d %s", c, b)
	}
	if c, _ = e.do(t, "GET", "/api/v1/twag/events?after=x", tok, nil); c != 422 {
		t.Fatalf("bad cursor: %d", c)
	}
}

func TestMetricsSummaryAndPassthrough(t *testing.T) {
	e := newEnv(t)
	tok := e.claim(t)
	c, b := e.do(t, "GET", "/api/v1/metrics/summary", tok, nil)
	if c != 200 {
		t.Fatalf("%d %s", c, b)
	}
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	get := func(path ...string) float64 {
		var v any = m
		for _, k := range path {
			v, _ = v.(map[string]any)[k]
		}
		f, _ := v.(float64)
		return f
	}
	if get("attach", "success") != 9 || get("attach", "failure") != 1 || get("eap", "failure") != 2 || get("eap", "failure_by_cause", "aaa_rejected") != 2 ||
		get("sta", "der_avg_seconds") != 0.5 || get("s2a", "create_failed") != 2 || get("s2a", "create_failed_by_cause", "timeout") != 2 ||
		get("gtp0", "bytes", "rx") != 1000 || get("gtp0", "error_indications") != 3 || get("auth_cache", "hit") != 5 || get("dm", "disconnect", "ack") != 2 {
		t.Fatalf("summary: %s", b)
	}
	if m["role"] != "active" {
		t.Fatalf("role: %v", m["role"])
	}
	aps := m["radius"].(map[string]any)["aps"].([]any)
	if len(aps) != 1 || aps[0].(map[string]any)["auth_failure_rate"].(float64) != 0.1 {
		t.Fatalf("aps: %v", aps)
	}
	for _, p := range []string{"/api/v1/metrics", "/api/v1/twag/metrics"} {
		if c, b := e.do(t, "GET", p, tok, nil); c != 200 || !strings.Contains(string(b), "easyagw_sessions") {
			t.Fatalf("%s: %d", p, c)
		}
	}
}

func TestParsePromHandlesQuotedCommas(t *testing.T) {
	ss := parseProm("x_total{a=\"1,2\",b=\"q\\\"uote\"} 3\ny 4\n# c\n")
	if len(ss) != 2 || ss[0].labels["a"] != "1,2" || ss[0].labels["b"] != `q"uote` || ss[1].v != 4 {
		t.Fatalf("%+v", ss)
	}
}

func TestStoredBackupsAndMockRestore(t *testing.T) {
	scryptWork = 10
	e := newEnv(t)
	tok := e.claim(t)
	c, b := e.do(t, "POST", "/api/v1/backups/full", tok, map[string]any{"passphrase": "correct horse battery", "store": true})
	if c != 201 {
		t.Fatalf("store: %d %s", c, b)
	}
	name := jsonField(t, b, "name")
	c, b = e.do(t, "GET", "/api/v1/backups", tok, nil)
	if c != 200 || !strings.Contains(string(b), name) {
		t.Fatalf("list: %d %s", c, b)
	}
	c, arch := e.do(t, "GET", "/api/v1/backups/"+name, tok, nil)
	if c != 200 || bytes.Contains(arch, []byte("TWAG_IP")) {
		t.Fatalf("download: %d", c)
	}
	if c, _ = e.do(t, "GET", "/api/v1/backups/..%2Fowner.json", tok, nil); c != 404 {
		t.Fatalf("a path outside the backups: %d", c)
	}
	// the mock restore reports and writes nothing
	before, _ := readFileString(e.s.cfg.Site)
	mock := func(path string) (int, []byte) {
		var body bytes.Buffer
		mw := multipart.NewWriter(&body)
		fw, _ := mw.CreateFormFile("file", "b.age")
		_, _ = fw.Write(arch)
		_ = mw.WriteField("passphrase", "correct horse battery")
		_ = mw.Close()
		rq, _ := http.NewRequest("POST", e.ts.URL+path, &body)
		rq.Header.Set("Authorization", "Bearer "+tok)
		rq.Header.Set("Content-Type", mw.FormDataContentType())
		rs, err := e.cl.Do(rq)
		if err != nil {
			t.Fatal(err)
		}
		defer rs.Body.Close()
		out, _ := io.ReadAll(rs.Body)
		return rs.StatusCode, out
	}
	_ = writeFile(e.s.cfg.Site, []byte("# changed\n"), 0o644)
	for _, p := range []string{"/api/v1/backups/inspect", "/api/v1/restore?dry_run=true"} {
		c, b = mock(p)
		if c != 200 || !strings.Contains(string(b), `"dry_run":true`) || !strings.Contains(string(b), `"differs"`) {
			t.Fatalf("%s: %d %s", p, c, b)
		}
	}
	if got, _ := readFileString(e.s.cfg.Site); got != "# changed\n" {
		t.Fatalf("the mock restore wrote the site file (was %q)", before)
	}
	if c, _ = e.do(t, "DELETE", "/api/v1/backups/"+name, tok, nil); c != 200 {
		t.Fatalf("delete: %d", c)
	}
	if c, _ = e.do(t, "GET", "/api/v1/backups/"+name, tok, nil); c != 404 {
		t.Fatalf("deleted backup still there: %d", c)
	}
}

func readFileString(p string) (string, error) {
	b, err := readFile(p)
	return string(b), err
}

func readFile(p string) ([]byte, error) { return os.ReadFile(p) }
