package mgmt

import (
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestClaimThenOwnerOnly(t *testing.T) {
	e := newEnv(t)
	if c, _ := e.do(t, "GET", "/api/v1/status", "", nil); c != 401 {
		t.Fatalf("status before a claim: %d", c)
	}
	tok := e.claim(t)
	if !strings.HasPrefix(tok, "eagw_") {
		t.Fatalf("token %q", tok)
	}
	if c, _ := e.do(t, "GET", "/api/v1/status", "eagw_wrong", nil); c != 401 {
		t.Fatalf("wrong token: %d", c)
	}
	c, b := e.do(t, "GET", "/api/v1/status", tok, nil)
	if c != 200 || !strings.Contains(string(b), `"manager_name":"test-manager"`) {
		t.Fatalf("status: %d %s", c, b)
	}
	if jsonField(t, b, "role") != "active" {
		t.Fatalf("role: %s", b)
	}
	raw, _ := os.ReadFile(e.s.cfg.ownerFile())
	if strings.Contains(string(raw), tok) {
		t.Fatal("the token is stored in owner.json")
	}
	if _, _, err := e.s.MakeCode(); err == nil {
		t.Fatal("a code was made for an owned node")
	}
	al, _ := os.ReadFile(e.s.cfg.AuditLog)
	if strings.Contains(string(al), tok) {
		t.Fatal("the audit log carries the token")
	}
}

func TestHealthIsOpen(t *testing.T) {
	e := newEnv(t)
	if c, _ := e.do(t, "GET", "/api/v1/health", "", nil); c != 200 {
		t.Fatalf("health: %d", c)
	}
}

func TestTwagProxy(t *testing.T) {
	e := newEnv(t)
	tok := e.claim(t)
	if c, _ := e.do(t, "GET", "/api/v1/twag/sessions", "", nil); c != 401 {
		t.Fatal("proxy without a token")
	}
	c, b := e.do(t, "GET", "/api/v1/twag/sessions?imsi=001010000000001", tok, nil)
	if c != 200 || !strings.Contains(string(b), "imsi=001010000000001") {
		t.Fatalf("sessions: %d %s", c, b)
	}
	if c, _ := e.do(t, "GET", "/api/v1/twag/sessions?evil=1", tok, nil); c != 422 {
		t.Fatalf("unknown query parameter: %d", c)
	}
	if c, _ := e.do(t, "POST", "/api/v1/twag/sessions/notanimsi/release", tok, nil); c != 400 {
		t.Fatalf("bad imsi: %d", c)
	}
	if c, _ := e.do(t, "POST", "/api/v1/twag/sessions/001010000000001/release", tok, nil); c != 200 {
		t.Fatalf("release: %d", c)
	}
	c, b = e.do(t, "POST", "/api/v1/twag/sessions/001019999999999/release", tok, nil)
	if c != 404 || jsonField(t, b, "code") != "twag.not_found" {
		t.Fatalf("daemon error: %d %s", c, b)
	}
}

func TestConfigReviewFlow(t *testing.T) {
	e := newEnv(t)
	tok := e.claim(t)
	c, b := e.do(t, "GET", "/api/v1/twag/config", tok, nil)
	if c != 200 || strings.Contains(string(b), "s3cret-value") || !strings.Contains(string(b), "redacted") {
		t.Fatalf("config get must mask: %d %s", c, b)
	}
	if c, b = e.do(t, "GET", "/api/v1/twag/config?redact=0", tok, nil); c != 200 || !strings.Contains(string(b), "s3cret-value") {
		t.Fatalf("unmasked read: %d %s", c, b)
	}
	proposed := strings.Replace(e.dm.yaml, "level: info", "level: debug", 1)
	// no plan: refused
	if c, b = e.do(t, "PUT", "/api/v1/twag/config", tok, map[string]any{"yaml": proposed}); c != 409 {
		t.Fatalf("put without a review: %d %s", c, b)
	}
	c, b = e.do(t, "POST", "/api/v1/twag/config/review", tok, map[string]any{"yaml": proposed})
	if c != 200 {
		t.Fatalf("review: %d %s", c, b)
	}
	plan := jsonField(t, b, "plan_id")
	if plan == "" || !strings.Contains(jsonField(t, b, "diff"), "+  level: debug") {
		t.Fatalf("review: %s", b)
	}
	// another text with that plan: refused
	if c, _ = e.do(t, "PUT", "/api/v1/twag/config", tok, map[string]any{"yaml": proposed + "#x\n", "plan_id": plan}); c != 409 {
		t.Fatalf("another text: %d", c)
	}
	if c, b = e.do(t, "PUT", "/api/v1/twag/config", tok, map[string]any{"yaml": proposed, "plan_id": plan}); c != 200 {
		t.Fatalf("put: %d %s", c, b)
	}
	if !strings.Contains(e.dm.yaml, "level: debug") {
		t.Fatal("the daemon did not get it")
	}
	// the file changed: the old plan is stale
	if c, _ = e.do(t, "PUT", "/api/v1/twag/config", tok, map[string]any{"yaml": proposed, "plan_id": plan}); c != 409 {
		t.Fatalf("stale plan: %d", c)
	}
	// an invalid file gets no plan_id
	c, b = e.do(t, "POST", "/api/v1/twag/config/review", tok, map[string]any{"yaml": "BAD"})
	if c != 200 || jsonField(t, b, "plan_id") != "" {
		t.Fatalf("invalid review: %d %s", c, b)
	}
}

func TestHARole(t *testing.T) {
	e := newEnv(t)
	tok := e.claim(t)
	if c, _ := e.do(t, "POST", "/api/v1/ha/role", tok, map[string]any{"role": "master"}); c != 422 {
		t.Fatal("bad role accepted")
	}
	c, b := e.do(t, "POST", "/api/v1/ha/role", tok, map[string]any{"role": "standby"})
	if c != 200 || jsonField(t, b, "via") != "daemon" || e.dm.role != "standby" {
		t.Fatalf("set: %d %s", c, b)
	}
	// without a node identity the controller has no pair to report
	c, b = e.do(t, "GET", "/api/v1/ha", tok, nil)
	if c != 200 || strings.TrimSpace(string(b)) != `{"paired":false}` {
		t.Fatalf("get: %d %s", c, b)
	}
}

func TestSettingsValidation(t *testing.T) {
	e := newEnv(t)
	tok := e.claim(t)
	c, b := e.do(t, "GET", "/api/v1/settings", tok, nil)
	if c != 200 {
		t.Fatalf("%d %s", c, b)
	}
	hash := jsonField(t, b, "hash")
	if strings.Contains(string(b), "testsecret-one") {
		t.Fatal("the RADIUS secret is shown")
	}
	c, b = e.do(t, "PUT", "/api/v1/settings", tok, map[string]any{"values": map[string]string{"TWAG_IP": "not-an-ip"}, "hash": hash})
	if c != 422 {
		t.Fatalf("bad ip: %d %s", c, b)
	}
	c, b = e.do(t, "PUT", "/api/v1/settings", tok, map[string]any{"values": map[string]string{"DHCP_LEASE_SEC": "900"}, "hash": hash})
	if c != 200 {
		t.Fatalf("good value: %d %s", c, b)
	}
	raw, _ := os.ReadFile(e.s.cfg.Site)
	if !strings.Contains(string(raw), "DHCP_LEASE_SEC=900") {
		t.Fatalf("not written: %s", raw)
	}
	// the stale hash is refused
	if c, _ = e.do(t, "PUT", "/api/v1/settings", tok, map[string]any{"values": map[string]string{"DHCP_LEASE_SEC": "800"}, "hash": hash}); c != 409 {
		t.Fatalf("stale hash: %d", c)
	}
}

func TestFilesHandEditAndKept(t *testing.T) {
	e := newEnv(t)
	tok := e.claim(t)
	// the kit wrote the config: the base copy is what it wrote
	base := filepath.Join(e.s.cfg.Prefix, ".base", e.s.cfg.Config)
	if err := os.MkdirAll(filepath.Dir(base), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(base, []byte(e.dm.yaml), 0o644)
	c, b := e.do(t, "GET", "/api/v1/files", tok, nil)
	if c != 200 || !strings.Contains(string(b), `"state":"in_sync"`) {
		t.Fatalf("list: %d %s", c, b)
	}
	if c, _ = e.do(t, "GET", "/api/v1/files/etc/passwd", tok, nil); c != 404 {
		t.Fatalf("a file outside the list: %d", c)
	}
	if c, _ = e.do(t, "GET", "/api/v1/files/..%2f..%2fetc%2fpasswd", tok, nil); c != 404 && c != 400 {
		t.Fatalf("traversal: %d", c)
	}
	p := "/api/v1/files" + e.s.cfg.Config
	c, b = e.do(t, "GET", p, tok, nil)
	if c != 200 || strings.Contains(string(b), "s3cret-value") {
		t.Fatalf("get must mask: %d %s", c, b)
	}
	hash := jsonField(t, b, "sha256")
	edited := strings.Replace(e.dm.yaml, "level: info", "level: debug", 1)
	e.run.answer[e.s.cfg.Bin] = "ok"
	if c, b = e.do(t, "PUT", p, tok, map[string]any{"content": edited, "hash": hash}); c != 200 {
		t.Fatalf("put: %d %s", c, b)
	}
	live, _ := os.ReadFile(e.s.cfg.Config)
	if string(live) != edited {
		t.Fatal("not written")
	}
	// logging.level is a live key of the daemon: not a hand edit. Another key is.
	if _, b = e.do(t, "GET", p, tok, nil); jsonField(t, b, "state") != "in_sync" {
		t.Fatalf("a live key counts as a hand edit: %s", b)
	}
	edited2 := strings.Replace(edited, "0.0.0.0:1812", "0.0.0.0:1813", 1)
	if c, b = e.do(t, "PUT", p, tok, map[string]any{"content": edited2, "hash": hash}); c != 409 {
		t.Fatalf("stale hash: %d %s", c, b)
	}
	_, b = e.do(t, "GET", p, tok, nil)
	if c, b = e.do(t, "PUT", p, tok, map[string]any{"content": edited2, "hash": jsonField(t, b, "sha256")}); c != 200 {
		t.Fatalf("put 2: %d %s", c, b)
	}
	if _, b = e.do(t, "GET", p, tok, nil); jsonField(t, b, "state") != "hand_edited" {
		t.Fatalf("not seen as a hand edit: %s", b)
	}
	// a kept .new: adopt replaces the file and the base
	_ = os.WriteFile(e.s.cfg.Config+".new", []byte(e.dm.yaml), 0o660)
	_, b = e.do(t, "GET", p, tok, nil)
	if jsonField(t, b, "new_pending") == "" && !strings.Contains(string(b), `"new_pending":true`) {
		t.Fatalf("new not listed: %s", b)
	}
	if c, b = e.do(t, "POST", "/api/v1/settings/kept"+e.s.cfg.Config, tok, map[string]any{"action": "adopt"}); c != 200 {
		t.Fatalf("adopt: %d %s", c, b)
	}
	live, _ = os.ReadFile(e.s.cfg.Config)
	if string(live) != e.dm.yaml {
		t.Fatal("adopt did not replace the file")
	}
	if _, err := os.Stat(e.s.cfg.Config + ".new"); err == nil {
		t.Fatal(".new is still there")
	}
}

func TestUpgradePinRefusals(t *testing.T) {
	e := newEnv(t)
	tok := e.claim(t)
	for _, in := range []map[string]any{
		{"ref": "v1.0.0"},
		{"ref": "../x", "expected_commit": strings.Repeat("a", 40)},
		{"ref": "v1.0.0", "expected_commit": "abc"},
	} {
		if c, b := e.do(t, "POST", "/api/v1/upgrade", tok, in); c != 422 {
			t.Fatalf("%v: %d %s", in, c, b)
		}
	}
	if c, _ := e.do(t, "POST", "/api/v1/upgrade/rollback", tok, nil); c != 409 {
		t.Fatalf("rollback without a previous build: %d", c)
	}
}

func TestServicesAllowList(t *testing.T) {
	e := newEnv(t)
	tok := e.claim(t)
	if c, _ := e.do(t, "POST", "/api/v1/services/sshd.service/stop", tok, nil); c != 404 {
		t.Fatalf("a unit outside the list: %d", c)
	}
	if c, _ := e.do(t, "POST", "/api/v1/services/easyagw-api.service/stop", tok, nil); c != 422 {
		t.Fatalf("self stop: %d", c)
	}
	if c, _ := e.do(t, "POST", "/api/v1/services/easyagw.service/restart", tok, nil); c != 202 {
		t.Fatalf("restart: %d", c)
	}
	if c, _ := e.do(t, "GET", "/api/v1/logs?unit=sshd.service", tok, nil); c != 404 {
		t.Fatalf("logs of another unit: %d", c)
	}
	if c, _ := e.do(t, "GET", "/api/v1/logs?since=x%20y", tok, nil); c != 422 {
		t.Fatalf("bad since: %d", c)
	}
}

func TestBackupRoundTrip(t *testing.T) {
	scryptWork = 10
	e := newEnv(t)
	tok := e.claim(t)
	if c, _ := e.do(t, "POST", "/api/v1/backups/full", tok, map[string]any{"passphrase": "short"}); c != 422 {
		t.Fatal("a short passphrase was accepted")
	}
	req, _ := http.NewRequest("POST", e.ts.URL+"/api/v1/backups/full", strings.NewReader(`{"passphrase":"correct horse battery"}`))
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := e.cl.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	arch, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || bytes.Contains(arch, []byte("testsecret-one")) {
		t.Fatalf("backup: %d (plaintext leak or error)", resp.StatusCode)
	}
	man, files, err := openBackup(arch, "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if len(man.Files) < 3 || files["manifest.json"] == nil {
		t.Fatalf("manifest: %+v", man)
	}
	if _, _, err := openBackup(arch, "wrong passphrase!!"); err == nil {
		t.Fatal("wrong passphrase accepted")
	}
	// the owner record is saved, an open offer is not
	var hasOwner bool
	for _, f := range man.Files {
		hasOwner = hasOwner || strings.HasSuffix(f.Path, "owner.json")
		if strings.HasSuffix(f.Path, "offer.json") {
			t.Fatal("an owner offer is in the backup")
		}
	}
	if !hasOwner {
		t.Fatal("owner.json is not in the backup")
	}
	// restore: break the site file, restore it
	_ = os.WriteFile(e.s.cfg.Site, []byte("# gone\n"), 0o644)
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fw, _ := mw.CreateFormFile("file", "b.age")
	_, _ = fw.Write(arch)
	_ = mw.WriteField("passphrase", "correct horse battery")
	_ = mw.Close()
	rq, _ := http.NewRequest("POST", e.ts.URL+"/api/v1/restore", &body)
	rq.Header.Set("Authorization", "Bearer "+tok)
	rq.Header.Set("Content-Type", mw.FormDataContentType())
	rs, err := e.cl.Do(rq)
	if err != nil {
		t.Fatal(err)
	}
	rb, _ := io.ReadAll(rs.Body)
	rs.Body.Close()
	if rs.StatusCode != 200 {
		t.Fatalf("restore: %d %s", rs.StatusCode, rb)
	}
	got, _ := os.ReadFile(e.s.cfg.Site)
	if !strings.Contains(string(got), "TWAG_IP=203.0.113.10") {
		t.Fatalf("site file not restored: %s", got)
	}
	var out map[string]any
	_ = json.Unmarshal(rb, &out)
}

func TestYamlLive(t *testing.T) {
	rendered := "logging:\n  level: info\nradius:\n  secret: new\n  clients: []\nssids: []\naccess:\n  dhcp:\n    lease: 600\n"
	installed := "logging:\n  level: debug\nradius:\n  secret: old\n  clients:\n    - name: ap1\n      secret: x\nssids:\n  - name: wifi\naccess:\n  dhcp:\n    lease: 300\n    pcscf_option_120: [\"10.10.1.1\"]\n"
	out, err := LiveMerge([]byte(rendered), []byte(installed))
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	for _, want := range []string{"level: debug", "name: ap1", "name: wifi", "secret: new", "lease: 600", "pcscf_option_120"} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %q in\n%s", want, s)
		}
	}
	if strings.Contains(s, "secret: old") || strings.Contains(s, "lease: 300") {
		t.Fatalf("a site key was taken from the installed file:\n%s", s)
	}
	st, err := LiveStrip([]byte(installed))
	if err != nil || strings.Contains(string(st), "ap1") || strings.Contains(string(st), "level") || !strings.Contains(string(st), "lease: 300") {
		t.Fatalf("strip: %v\n%s", err, st)
	}
	if _, err := LiveMerge([]byte("a: b\n"), []byte("- x\n")); err == nil {
		t.Fatal("a non-mapping was accepted")
	}
}

func TestUnifiedDiff(t *testing.T) {
	d, n := unifiedDiff("a\nb\nc\n", "a\nB\nc\n")
	if n != 2 || !strings.Contains(d, "-b") || !strings.Contains(d, "+B") {
		t.Fatalf("%d\n%s", n, d)
	}
	if d, n := unifiedDiff("a\n", "a\n"); n != 0 || d != "" {
		t.Fatal("no change must be empty")
	}
}

func TestMaskSecrets(t *testing.T) {
	got := maskSecrets("a:\n  secret: abc123\n  other: x\n- {secret: \"q\", n: 1}\n")
	if strings.Contains(got, "abc123") || strings.Contains(got, `"q"`) || !strings.Contains(got, "other: x") {
		t.Fatal(got)
	}
}
