package mgmt

// The gateway daemon's admin API (127.0.0.1:8085, bearer token from a file) through this one, so EasyManager reaches
// it with the owner token and the daemon's port never has to leave the host. Paths are fixed (no pass-through of an
// arbitrary path); the answers keep the daemon's JSON and its status codes.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// errDown: the daemon's admin API does not answer.
var errDown = errors.New("the gateway daemon's admin API does not answer on this node")

// adminBase is the daemon's admin API base URL.
func (s *Server) adminBase() string {
	if s.cfg.AdminBase != "" {
		return s.cfg.AdminBase
	}
	addr := "127.0.0.1:8085"
	if b, err := os.ReadFile(s.cfg.root(s.cfg.Config)); err == nil {
		var c struct {
			Admin struct {
				Listen string `yaml:"listen_addr"`
			} `yaml:"admin"`
		}
		if yaml.Unmarshal(b, &c) == nil && c.Admin.Listen != "" {
			addr = c.Admin.Listen
		}
	}
	if h, p, err := net.SplitHostPort(addr); err == nil && (h == "" || h == "0.0.0.0") {
		addr = net.JoinHostPort("127.0.0.1", p)
	}
	return "http://" + addr
}

func (s *Server) adminToken() string {
	b, err := os.ReadFile(s.cfg.root(s.cfg.Token))
	if err != nil {
		return ""
	}
	t, _, _ := strings.Cut(string(b), "\n")
	return strings.TrimSpace(t)
}

// daemon calls the daemon's admin API. It returns the status, the body and the content type; an error only when the
// daemon cannot be reached.
func (s *Server) daemon(ctx context.Context, method, path string, body any) (int, []byte, string, error) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, method, s.adminBase()+path, rd)
	if err != nil {
		return 0, nil, "", err
	}
	if t := s.adminToken(); t != "" {
		req.Header.Set("Authorization", "Bearer "+t)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := s.httpc.Do(req)
	if err != nil {
		return 0, nil, "", fmt.Errorf("%w (%v)", errDown, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	return resp.StatusCode, b, resp.Header.Get("Content-Type"), nil
}

// daemonErr turns the daemon's error body ({"error":{"code","message"}}) into this API's problem answer.
func (s *Server) daemonErr(w http.ResponseWriter, status int, body []byte) {
	var e struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &e) == nil && e.Error.Code != "" {
		s.problem(w, status, "twag."+e.Error.Code, e.Error.Message)
		return
	}
	s.problem(w, status, "twag.error", fmt.Sprintf("the gateway daemon answered %d", status))
}

// forward answers with the daemon's JSON (a 200), or its error as a problem.
func (s *Server) forward(w http.ResponseWriter, r *http.Request, method, path string, body any) {
	status, b, ct, err := s.daemon(r.Context(), method, path, body)
	if err != nil {
		s.problem(w, 503, "twag.down", err.Error()+" (normal while the daemon is stopped)")
		return
	}
	if status != 200 {
		s.daemonErr(w, status, b)
		return
	}
	if ct == "" {
		ct = "application/json"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(200)
	_, _ = w.Write(b)
}

// query keeps the listed parameters of the request's query, each checked against its pattern.
func query(r *http.Request, allowed map[string]*regexp.Regexp) (string, error) {
	out := url.Values{}
	for k, v := range r.URL.Query() {
		re, ok := allowed[k]
		if !ok {
			return "", fmt.Errorf("unknown parameter %q", k)
		}
		if len(v) != 1 || !re.MatchString(v[0]) {
			return "", fmt.Errorf("parameter %q has a wrong value", k)
		}
		out.Set(k, v[0])
	}
	if len(out) == 0 {
		return "", nil
	}
	return "?" + out.Encode(), nil
}

var (
	reDigits = regexp.MustCompile(`^[0-9]{1,16}$`)
	reTok    = regexp.MustCompile(`^[A-Za-z0-9 ._:*-]{1,64}$`)
	reImsi   = regexp.MustCompile(`^[0-9]{5,16}$`)
	// reAccessMode: the filter of GET /sessions (the daemon's access modes).
	reAccessMode = regexp.MustCompile(`^(auth_only|tunnel|vlan)$`)
	reMAC        = regexp.MustCompile(`^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$`)
	reFree       = regexp.MustCompile(`^.{1,64}$`)
)

func (s *Server) twagStatus(w http.ResponseWriter, r *http.Request, _ *Owner) {
	s.forward(w, r, "GET", "/api/v1/status", nil)
}

func (s *Server) twagSessions(w http.ResponseWriter, r *http.Request, _ *Owner) {
	q, err := query(r, map[string]*regexp.Regexp{"imsi": reDigits, "msisdn": reDigits, "state": reTok, "ssid": reFree, "access_mode": reAccessMode,
		"mac": reMAC, "apn": reFree, "ap": reFree, "q": reFree, "limit": reDigits, "offset": reDigits})
	if err != nil {
		s.problem(w, 422, "twag.query", err.Error())
		return
	}
	s.forward(w, r, "GET", "/api/v1/sessions"+q, nil)
}

// twagTunnels is GET /twag/tunnels: the SoftGRE / EoGRE tunnels the daemon learned ({enabled, count, tunnels[]}), as the daemon answers.
func (s *Server) twagTunnels(w http.ResponseWriter, r *http.Request, _ *Owner) {
	s.forward(w, r, "GET", "/api/v1/tunnels", nil)
}

func (s *Server) twagAPs(w http.ResponseWriter, r *http.Request, _ *Owner) {
	s.forward(w, r, "GET", "/api/v1/aps", nil)
}

func (s *Server) twagEvents(w http.ResponseWriter, r *http.Request, _ *Owner) {
	// after + limit: the history feed in the ePDG's shape ({boot_id, next, lost, events[]}, oldest first); since_id + type + limit: the
	// newest-first list.
	q, err := query(r, map[string]*regexp.Regexp{"limit": reDigits, "since_id": reDigits, "type": reTok, "after": regexp.MustCompile(`^[0-9]{0,18}$`)})
	if err != nil {
		s.problem(w, 422, "twag.query", err.Error())
		return
	}
	s.forward(w, r, "GET", "/api/v1/events"+q, nil)
}

// twagRelease is POST /twag/sessions/{imsi}/release: S2a Delete Session, the auth cache entry, and a Disconnect-Request to the AP.
func (s *Server) twagRelease(w http.ResponseWriter, r *http.Request, _ *Owner) {
	key := r.PathValue("key")
	if !reImsi.MatchString(key) {
		s.problem(w, 400, "twag.imsi", "the IMSI is 5 to 16 digits")
		return
	}
	s.act(w, r, "twag.release", key, "/api/v1/sessions/"+key+"/release")
}

// twagDisconnect is POST /twag/sessions/{mac}/disconnect: the same, looked up by MAC.
func (s *Server) twagDisconnect(w http.ResponseWriter, r *http.Request, _ *Owner) {
	key := r.PathValue("key")
	if !reMAC.MatchString(key) {
		s.problem(w, 400, "twag.mac", "the MAC is aa:bb:cc:dd:ee:ff (or with dashes)")
		return
	}
	s.act(w, r, "twag.disconnect", key, "/api/v1/sessions/"+url.PathEscape(key)+"/disconnect")
}

func (s *Server) act(w http.ResponseWriter, r *http.Request, action, target, path string) {
	status, b, _, err := s.daemon(r.Context(), "POST", path, nil)
	result := "ok"
	switch {
	case err != nil:
		result = "failed: down"
	case status != 200:
		result = fmt.Sprintf("failed: %d", status)
	}
	s.audit.Write(AuditEntry{Action: action, Target: target, Result: result, Remote: clientIP(r)})
	if err != nil {
		s.problem(w, 503, "twag.down", err.Error())
		return
	}
	if status != 200 {
		s.daemonErr(w, status, b)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(b)
}

func (s *Server) twagRestart(w http.ResponseWriter, r *http.Request, _ *Owner) {
	j, err := s.jobs.Submit("twag.restart", "Restart the gateway daemon", func(ctx context.Context, jc *JobCtx) error {
		return s.step(ctx, jc, "systemctl restart easyagw.service", Cmd{Name: "systemctl", Args: []string{"restart", "easyagw.service"}})
	})
	if err != nil {
		s.problem(w, 429, "busy", err.Error())
		return
	}
	s.audit.Write(AuditEntry{Action: "twag.restart", Target: j.ID, Result: "queued", Remote: clientIP(r)})
	s.json(w, 202, map[string]any{"job_id": j.ID})
}

// ---- config: the daemon's config file, with the review flow

type daemonConfig struct {
	Path     string   `json:"path"`
	YAML     string   `json:"yaml"`
	Redacted bool     `json:"redacted"`
	Live     []string `json:"live_key_prefixes"`
	Restart  []string `json:"restart_required"`
}

func (s *Server) getDaemonConfig(ctx context.Context, redact bool) (*daemonConfig, int, []byte, error) {
	p := "/api/v1/config"
	if redact {
		p += "?redact=1"
	}
	status, b, _, err := s.daemon(ctx, "GET", p, nil)
	if err != nil || status != 200 {
		return nil, status, b, err
	}
	var c daemonConfig
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, status, b, err
	}
	return &c, 200, b, nil
}

// twagConfigGet is GET /twag/config: the daemon's config, secrets masked unless redact=0 (the editor reads it that way).
// hash is the sha256 of the unmasked file: the review and the apply refer to it.
func (s *Server) twagConfigGet(w http.ResponseWriter, r *http.Request, _ *Owner) {
	redact := r.URL.Query().Get("redact") != "0"
	full, status, b, err := s.getDaemonConfig(r.Context(), false)
	if err != nil {
		s.problem(w, 503, "twag.down", err.Error())
		return
	}
	if full == nil {
		s.daemonErr(w, status, b)
		return
	}
	out := map[string]any{"path": full.Path, "yaml": full.YAML, "hash": sha([]byte(full.YAML)), "redacted": false,
		"live_key_prefixes": full.Live, "restart_required": full.Restart}
	if redact {
		red, _, _, err := s.getDaemonConfig(r.Context(), true)
		if err != nil || red == nil {
			s.problem(w, 503, "twag.down", "the redacted config could not be read")
			return
		}
		out["yaml"], out["redacted"] = red.YAML, true
	}
	s.json(w, 200, out)
}

type configIn struct {
	YAML   string `json:"yaml"`
	PlanID string `json:"plan_id"`
	DryRun bool   `json:"dry_run"`
	// Restart restarts the daemon after the write when the change needs it (site keys).
	Restart bool `json:"restart"`
}

func (s *Server) twagConfigValidate(w http.ResponseWriter, r *http.Request, _ *Owner) {
	var in configIn
	if !s.decode(w, r, &in) {
		return
	}
	status, b, _, err := s.daemon(r.Context(), "POST", "/api/v1/config/validate", map[string]any{"yaml": in.YAML})
	if err != nil {
		s.problem(w, 503, "twag.down", err.Error())
		return
	}
	s.planAnswer(w, status, b)
}

// planAnswer passes the daemon's validation or apply plan on (a 422 carries valid=false in the plan's own shape).
func (s *Server) planAnswer(w http.ResponseWriter, status int, b []byte) {
	var probe map[string]any
	if (status == 200 || status == 422) && json.Unmarshal(b, &probe) == nil && probe["valid"] != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write(b)
		return
	}
	s.daemonErr(w, status, b)
}

func planID(baseHash, yamlText string) string { return sha([]byte(baseHash + "\n" + yamlText)) }

// twagConfigReview is POST /twag/config/review: validate the proposed file against the daemon, show what changes (a
// diff with the secrets masked), what applies live and what needs a restart, and give the plan_id to apply it with.
func (s *Server) twagConfigReview(w http.ResponseWriter, r *http.Request, _ *Owner) {
	var in configIn
	if !s.decode(w, r, &in) {
		return
	}
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	plan, ok := s.reviewYAML(w, r, in.YAML)
	if !ok {
		return
	}
	s.json(w, 200, plan)
}

// reviewYAML is the review of a proposed file (cfgMu held). On a failure it has answered and returns ok=false.
func (s *Server) reviewYAML(w http.ResponseWriter, r *http.Request, proposed string) (map[string]any, bool) {
	cur, status, b, err := s.getDaemonConfig(r.Context(), false)
	if err != nil {
		s.problem(w, 503, "twag.down", err.Error())
		return nil, false
	}
	if cur == nil {
		s.daemonErr(w, status, b)
		return nil, false
	}
	vs, vb, _, err := s.daemon(r.Context(), "POST", "/api/v1/config/validate", map[string]any{"yaml": proposed})
	if err != nil {
		s.problem(w, 503, "twag.down", err.Error())
		return nil, false
	}
	var plan map[string]any
	if (vs != 200 && vs != 422) || json.Unmarshal(vb, &plan) != nil {
		s.daemonErr(w, vs, vb)
		return nil, false
	}
	base := sha([]byte(cur.YAML))
	plan["base_hash"] = base
	plan["diff"], plan["changed"] = unifiedDiff(maskSecrets(cur.YAML), maskSecrets(proposed))
	plan["secrets_changed"] = secretsOf(cur.YAML) != secretsOf(proposed)
	if v, _ := plan["valid"].(bool); v {
		plan["plan_id"] = planID(base, proposed)
	}
	s.audit.Write(AuditEntry{Action: "twag.config.review", Result: fmt.Sprint(plan["valid"]), Remote: clientIP(r)})
	return plan, true
}

// twagConfigPut is PUT /twag/config: apply a reviewed file. plan_id must be the one the review gave for exactly this
// text over exactly the file that is installed now, so an edit nobody reviewed, or a file that changed since, is refused.
func (s *Server) twagConfigPut(w http.ResponseWriter, r *http.Request, _ *Owner) {
	var in configIn
	if !s.decode(w, r, &in) {
		return
	}
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	s.applyYAML(w, r, in)
}

// applyYAML applies a reviewed file (cfgMu held) and answers.
func (s *Server) applyYAML(w http.ResponseWriter, r *http.Request, in configIn) {
	cur, status, b, err := s.getDaemonConfig(r.Context(), false)
	if err != nil {
		s.problem(w, 503, "twag.down", err.Error())
		return
	}
	if cur == nil {
		s.daemonErr(w, status, b)
		return
	}
	if in.PlanID == "" || in.PlanID != planID(sha([]byte(cur.YAML)), in.YAML) {
		s.problem(w, 409, "config.not_reviewed", "this text was not reviewed against the file as it is now: POST /api/v1/twag/config/review with it and send the plan_id it returns (the file may have changed since)")
		return
	}
	ps, pb, _, err := s.daemon(r.Context(), "PUT", "/api/v1/config", map[string]any{"yaml": in.YAML, "dry_run": in.DryRun})
	if err != nil {
		s.problem(w, 503, "twag.down", err.Error())
		return
	}
	s.audit.Write(AuditEntry{Action: "twag.config.apply", Result: fmt.Sprint(ps), Remote: clientIP(r), Detail: map[string]any{"dry_run": in.DryRun, "plan": in.PlanID[:12]}})
	var plan map[string]any
	if ps != 200 || json.Unmarshal(pb, &plan) != nil {
		s.planAnswer(w, ps, pb)
		return
	}
	if rr, _ := plan["restart_required"].([]any); in.Restart && !in.DryRun && len(rr) > 0 {
		if j, err := s.jobs.Submit("twag.restart", "Restart the gateway daemon (a changed config needs it)", func(ctx context.Context, jc *JobCtx) error {
			return s.step(ctx, jc, "systemctl restart easyagw.service", Cmd{Name: "systemctl", Args: []string{"restart", "easyagw.service"}})
		}); err == nil {
			plan["restart_job_id"] = j.ID
		}
	}
	s.json(w, 200, plan)
}

var reSecretVal = regexp.MustCompile(`(secret:\s*)("[^"]*"|'[^']*'|[^,}\s]+)`)

// maskSecrets hides every value of a key named secret.
func maskSecrets(y string) string { return reSecretVal.ReplaceAllString(y, `${1}"<redacted>"`) }

// secretsOf is the concatenated secret values, for "did a secret change" without showing one.
func secretsOf(y string) string {
	var sb strings.Builder
	for _, m := range reSecretVal.FindAllStringSubmatch(y, -1) {
		sb.WriteString(m[2])
		sb.WriteByte(0)
	}
	return sha([]byte(sb.String()))
}

// ---- metrics

func (s *Server) daemonMetrics(w http.ResponseWriter, r *http.Request, _ *Owner) {
	status, b, _, err := s.daemon(r.Context(), "GET", "/metrics", nil)
	if err != nil {
		s.problem(w, 503, "twag.down", err.Error())
		return
	}
	if status != 200 {
		s.daemonErr(w, status, b)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(b)
}

// nodeMetrics is the host's node-exporter (loopback only), through this API.
func (s *Server) nodeMetrics(w http.ResponseWriter, r *http.Request, _ *Owner) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", s.cfg.NodeExporter, nil)
	resp, err := s.httpc.Do(req)
	if err != nil {
		s.problem(w, 503, "metrics.node", "the host's node-exporter does not answer (it is installed with the management API)")
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		s.problem(w, 503, "metrics.node", fmt.Sprintf("the node-exporter answered %d", resp.StatusCode))
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = io.Copy(w, io.LimitReader(resp.Body, 32<<20))
}
