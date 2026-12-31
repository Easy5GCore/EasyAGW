package mgmt

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/ownerclaim"
)

type fakeRunner struct {
	mu     sync.Mutex
	calls  []Cmd
	answer map[string]string
	fail   map[string]bool
}

func (f *fakeRunner) Run(ctx context.Context, c Cmd) (Result, error) {
	f.mu.Lock()
	f.calls = append(f.calls, c)
	key := c.Name + " " + strings.Join(c.Args, " ")
	var out string
	var failed bool
	for p, o := range f.answer {
		if strings.HasPrefix(key, p) {
			out, failed = o, f.fail[p]
			break
		}
	}
	f.mu.Unlock()
	if c.Out != nil {
		_, _ = io.WriteString(c.Out, out)
	}
	if failed {
		return Result{Output: out, ExitCode: 1}, os.ErrInvalid
	}
	return Result{Output: out}, nil
}

func coreInfo() ownerclaim.CoreInfo {
	return ownerclaim.CoreInfo{InstanceID: "em-1", Name: "test-manager", Product: "easymanager", Version: "t"}
}

func ownerIn() ownerclaim.Owner {
	return ownerclaim.Owner{InstanceID: "em-1", Name: "test-manager", Product: "easymanager", Version: "t",
		Nodes: []ownerclaim.OwnerNode{{Name: "em", URL: "https://203.0.113.5:8443", Fingerprint: "00:11"}}, CallerAddresses: []string{"127.0.0.0/8"}}
}

func selfSigned(t *testing.T, dir string) tls.Certificate {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "easyagw-api"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	kb, _ := x509.MarshalECPrivateKey(k)
	_ = os.MkdirAll(filepath.Join(dir, "tls"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "tls", "api.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "tls", "api.key"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600)
	c, err := tls.LoadX509KeyPair(filepath.Join(dir, "tls", "api.crt"), filepath.Join(dir, "tls", "api.key"))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

const siteText = `# site
TWAG_IP=203.0.113.10
NODE_LOOPBACK=203.0.113.11
AAA_IP=198.51.100.36
PGW_GTPC_IP=198.51.100.37
PGW_GTPU_IP=198.51.100.37
MCC=001
MNC=01
ACCESS_IF=ens19
ACCESS_GATEWAY_IP=10.10.20.1
ACCESS_NETMASK=255.255.255.0
WIFI_POOL=10.10.20.0/24
RADIUS_SECRET=testsecret-one
AP_SUBNETS=192.0.2.0/24
NODE_NAME=agw-a
TRANSIT_IF=ens20
TRANSIT_IP=192.0.2.11
TRANSIT_GW=192.0.2.1
MGMT_IP=192.0.2.101
ACCESS_DNS=10.10.20.1
OSPF_IMPORT_NETS=198.51.100.0/24
`

// fakeDaemon stands in for the gateway daemon's admin API.
type fakeDaemon struct {
	mu   sync.Mutex
	yaml string
	role string
	puts []string
}

func (d *fakeDaemon) handler() http.Handler {
	mux := http.NewServeMux()
	jw := func(w http.ResponseWriter, code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, r *http.Request) { jw(w, 200, map[string]any{"ok": true}) })
	mux.HandleFunc("GET /api/v1/status", func(w http.ResponseWriter, r *http.Request) {
		d.mu.Lock()
		defer d.mu.Unlock()
		jw(w, 200, map[string]any{"role": d.role, "build": map[string]any{"version": "v1"},
			"sessions": map[string]any{"total": 3, "active_by_access_mode": map[string]any{"auth_only": 2, "tunnel": 1}},
			"tunnels":  map[string]any{"enabled": true, "count": 1}})
	})
	mux.HandleFunc("GET /api/v1/tunnels", func(w http.ResponseWriter, r *http.Request) {
		jw(w, 200, map[string]any{"enabled": true, "count": 1, "tunnels": []any{map[string]any{"ap_address": "192.0.2.10", "interface": "agwgre0", "sessions": 1}}})
	})
	mux.HandleFunc("GET /api/v1/ha", func(w http.ResponseWriter, r *http.Request) {
		d.mu.Lock()
		defer d.mu.Unlock()
		jw(w, 200, map[string]any{"role": d.role})
	})
	mux.HandleFunc("POST /api/v1/ha/role", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Role string }
		_ = json.NewDecoder(r.Body).Decode(&in)
		d.mu.Lock()
		d.role = in.Role
		d.mu.Unlock()
		jw(w, 200, map[string]any{"role": in.Role})
	})
	mux.HandleFunc("GET /api/v1/sessions", func(w http.ResponseWriter, r *http.Request) {
		jw(w, 200, map[string]any{"sessions": []any{}, "q": r.URL.RawQuery})
	})
	mux.HandleFunc("POST /api/v1/sessions/{k}/release", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("k") == "001019999999999" {
			jw(w, 404, map[string]any{"error": map[string]any{"code": "not_found", "message": "no such session"}})
			return
		}
		jw(w, 200, map[string]any{"released": r.PathValue("k")})
	})
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, promText)
	})
	mux.HandleFunc("GET /api/v1/passpoint", func(w http.ResponseWriter, r *http.Request) {
		jw(w, 200, map[string]any{"enforced": false, "realm": "epc.example", "nai_realms": []any{}})
	})
	mux.HandleFunc("GET /api/v1/events", func(w http.ResponseWriter, r *http.Request) {
		jw(w, 200, map[string]any{"boot_id": "b1", "next": 0, "events": []any{}, "q": r.URL.RawQuery})
	})
	mux.HandleFunc("GET /api/v1/config", func(w http.ResponseWriter, r *http.Request) {
		d.mu.Lock()
		defer d.mu.Unlock()
		y := d.yaml
		if r.URL.Query().Get("redact") == "1" {
			y = maskSecrets(y)
		}
		jw(w, 200, map[string]any{"path": "/etc/easyagw/config.yaml", "yaml": y, "redacted": r.URL.Query().Get("redact") == "1"})
	})
	mux.HandleFunc("POST /api/v1/config/validate", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ YAML string }
		_ = json.NewDecoder(r.Body).Decode(&in)
		if strings.Contains(in.YAML, "BAD") {
			jw(w, 422, map[string]any{"valid": false, "errors": []string{"bad value"}})
			return
		}
		jw(w, 200, map[string]any{"valid": true, "restart_required": []string{"radius.listen"}})
	})
	mux.HandleFunc("PUT /api/v1/config", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			YAML   string
			DryRun bool `json:"dry_run"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		d.mu.Lock()
		if !in.DryRun {
			d.yaml = in.YAML
		}
		d.puts = append(d.puts, in.YAML)
		d.mu.Unlock()
		jw(w, 200, map[string]any{"valid": true, "restart_required": []string{"radius.listen"}})
	})
	return mux
}

type env struct {
	s   *Server
	ts  *httptest.Server
	run *fakeRunner
	dm  *fakeDaemon
	dir string
	cl  *http.Client
}

func newEnv(t *testing.T) *env {
	t.Helper()
	dir := t.TempDir()
	cert := selfSigned(t, filepath.Join(dir, "etc"))
	run := &fakeRunner{answer: map[string]string{}, fail: map[string]bool{}}
	dm := &fakeDaemon{yaml: "logging:\n  level: info\nradius:\n  secret: s3cret-value\n  listen: 0.0.0.0:1812\n", role: "active"}
	dts := httptest.NewServer(dm.handler())
	t.Cleanup(dts.Close)
	cfg := Config{Kit: filepath.Join(dir, "kit"), Etc: filepath.Join(dir, "etc"), State: filepath.Join(dir, "state"), Prefix: filepath.Join(dir, "opt"),
		Site: filepath.Join(dir, "site.env"), Config: filepath.Join(dir, "daemon", "config.yaml"), Token: filepath.Join(dir, "daemon", "admin.token"),
		KitState: filepath.Join(dir, "kitstate"), RoleFile: filepath.Join(dir, "run", "role"), AdminBase: dts.URL,
		AuditLog: filepath.Join(dir, "audit.jsonl"), ConfirmWindow: 300 * time.Millisecond, LocalSock: filepath.Join(dir, "run", "local.sock")}
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(dir, "daemon"), 0o755))
	must(os.WriteFile(cfg.Site, []byte(siteText), 0o644))
	must(os.WriteFile(cfg.Config, []byte(dm.yaml), 0o660))
	must(os.WriteFile(cfg.Token, []byte("tok\n"), 0o640))
	s := New(cfg, run, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ts := httptest.NewUnstartedServer(s.Handler())
	ts.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	ts.StartTLS()
	t.Cleanup(ts.Close)
	t.Cleanup(func() {
		s.netMu.Lock()
		if s.pend != nil && s.pend.timer != nil {
			s.pend.timer.Stop()
		}
		s.netMu.Unlock()
		for i := 0; i < 300; i++ {
			busy := false
			for _, j := range s.jobs.List() {
				busy = busy || j.State == JobQueued || j.State == JobRunning
			}
			if !busy {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	})
	s.cfg.Listen = strings.TrimPrefix(ts.URL, "https://")
	return &env{s: s, ts: ts, run: run, dm: dm, dir: dir, cl: &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}}
}

func (e *env) do(t *testing.T, method, path, token string, body any) (int, []byte) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, e.ts.URL+path, rd)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := e.cl.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func (e *env) claim(t *testing.T) string {
	t.Helper()
	code, _, err := e.s.MakeCode()
	if err != nil {
		t.Fatal(err)
	}
	cl, err := Spec.NewClient(code, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	res, err := cl.Claim(context.Background(), coreInfo(), ownerIn())
	if err != nil {
		t.Fatal(err)
	}
	return res.Token
}

func jsonField(t *testing.T, b []byte, path ...string) string {
	t.Helper()
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err, string(b))
	}
	for _, k := range path {
		m, ok := v.(map[string]any)
		if !ok {
			t.Fatalf("no %s in %s", k, b)
		}
		v = m[k]
	}
	s, _ := v.(string)
	return s
}

const promText = `# HELP easyagw_sessions x
# TYPE easyagw_sessions gauge
easyagw_sessions{state="active"} 4
easyagw_attach_total{result="success",wifi_mode="internet_via_epdg"} 9
easyagw_attach_total{result="failure",wifi_mode="internet_via_epdg"} 1
easyagw_eap_total{cause="",result="success"} 8
easyagw_eap_total{cause="aaa_rejected",result="failure"} 2
easyagw_sta_up 1
easyagw_sta_der_total{result="ok"} 10
easyagw_sta_der_seconds_sum 5
easyagw_sta_der_seconds_count 10
easyagw_s2a_create_total{cause="request_accepted",result="ok"} 7
easyagw_s2a_create_total{cause="timeout",result="error"} 2
easyagw_gtp0_bytes_total{direction="rx"} 1000
easyagw_gtp0_bytes_total{direction="tx"} 2000
easyagw_gtpu_error_indications_total 3
easyagw_auth_cache_total{result="hit"} 5
easyagw_radius_ap_requests_total{ap="ap-lobby",kind="access_request"} 12
easyagw_radius_ap_responses_total{ap="ap-lobby",code="accept"} 9
easyagw_radius_ap_responses_total{ap="ap-lobby",code="reject"} 1
easyagw_dm_total{kind="disconnect",result="ack"} 2
easyagw_ha_role{role="active"} 1
`
