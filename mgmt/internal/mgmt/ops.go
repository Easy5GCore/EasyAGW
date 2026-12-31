package mgmt

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// kitUnits are the systemd units this API shows, starts, stops and restarts.
var kitUnits = []string{"easyagw.service", "easyagw-api.service", "frr.service", "easyagw-fw.service"}

func contains(l []string, v string) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}

func (s *Server) listJobs(w http.ResponseWriter, r *http.Request, _ *Owner) {
	jobs := make([]any, 0)
	for _, j := range s.jobs.List() {
		jobs = append(jobs, j)
	}
	s.json(w, 200, map[string]any{"jobs": jobs})
}

func (s *Server) getJob(w http.ResponseWriter, r *http.Request, _ *Owner) {
	j, ok := s.jobs.Get(r.PathValue("id"))
	if !ok {
		s.problem(w, 404, "job.none", "no such job (the last 100 are kept)")
		return
	}
	s.json(w, 200, j)
}

// buildInfo reads a kit build record (current.info or prev/build.info): version=..., commit=...
func buildInfo(path string) map[string]string {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	return parseKV(string(b))
}

func parseKV(s string) map[string]string {
	m := map[string]string{}
	for _, l := range strings.Split(s, "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			m[k] = v
		}
	}
	return m
}

// kitRevision is the checkout's commit, whether it is modified, and what is installed (current, previous).
func (s *Server) kitRevision(ctx context.Context) map[string]any {
	out := map[string]any{"path": s.cfg.Kit}
	git := func(a ...string) string {
		o, err := s.sh(ctx, "git", append([]string{"-c", "safe.directory=" + s.cfg.Kit, "-C", s.cfg.Kit}, a...)...)
		if err != nil {
			return ""
		}
		return strings.TrimSpace(o)
	}
	out["commit"] = git("rev-parse", "HEAD")
	out["dirty"] = git("status", "--porcelain", "--untracked-files=no") != ""
	out["describe"] = git("describe", "--tags", "--always")
	cur := buildInfo(s.cfg.root(s.cfg.KitState) + "/current.info")
	prev := buildInfo(s.cfg.root(s.cfg.KitState) + "/prev/build.info")
	out["installed"] = cur
	out["previous"] = prev
	return out
}

func (s *Server) version(w http.ResponseWriter, r *http.Request, _ *Owner) {
	st, b, _, err := s.daemon(r.Context(), "GET", "/api/v1/status", nil)
	var daemonBuild any
	if err == nil && st == 200 {
		daemonBuild = jsonGet(b, "build")
	}
	s.json(w, 200, map[string]any{"api": Version, "kit": s.kitRevision(r.Context()), "daemon": daemonBuild})
}

type unitView struct {
	Name    string `json:"name"`
	Active  string `json:"active"`
	Sub     string `json:"sub"`
	Enabled string `json:"enabled"`
	PID     int    `json:"pid"`
	Since   string `json:"since,omitempty"`
}

func (s *Server) unitStates(ctx context.Context) []unitView {
	out := []unitView{}
	for _, u := range kitUnits {
		o, _ := s.sh(ctx, "systemctl", "show", u, "-p", "ActiveState,SubState,UnitFileState,MainPID,ActiveEnterTimestamp")
		kv := parseKV(o)
		pid, _ := strconv.Atoi(kv["MainPID"])
		out = append(out, unitView{Name: u, Active: kv["ActiveState"], Sub: kv["SubState"], Enabled: kv["UnitFileState"], PID: pid, Since: kv["ActiveEnterTimestamp"]})
	}
	return out
}

func (s *Server) services(w http.ResponseWriter, r *http.Request, _ *Owner) {
	s.json(w, 200, map[string]any{"units": s.unitStates(r.Context())})
}

var actions = map[string]bool{"start": true, "stop": true, "restart": true, "reload": true}

// unitAction is POST /services/{name}/{action}: start, stop, restart or reload one of the kit's units, as a job. The API's
// own unit is restarted detached, so the answer reaches the caller first; it is never stopped from here.
func (s *Server) unitAction(w http.ResponseWriter, r *http.Request, _ *Owner) {
	name, action := r.PathValue("name"), r.PathValue("action")
	if !contains(kitUnits, name) {
		s.problem(w, 404, "service.none", "not one of the kit's units (GET /api/v1/services lists them)")
		return
	}
	if !actions[action] {
		s.problem(w, 422, "service.action", "action is start, stop, restart or reload")
		return
	}
	if name == "easyagw-api.service" && action != "restart" {
		s.problem(w, 422, "service.self", "this API restarts itself (restart); it cannot be stopped or reloaded by itself")
		return
	}
	if action == "reload" && name != "easyagw.service" {
		s.problem(w, 422, "service.reload", "only the gateway daemon reloads (SIGHUP: the live config keys)")
		return
	}
	c := Cmd{Name: "systemctl", Args: []string{action, name}}
	if name == "easyagw-api.service" {
		c = Cmd{Name: "systemd-run", Args: []string{"--on-active=2", "--unit=easyagw-api-restart", "systemctl", "restart", name}}
	}
	j, err := s.jobs.Submit("service."+action, strings.ToUpper(action[:1])+action[1:]+" "+name, func(ctx context.Context, jc *JobCtx) error {
		return s.step(ctx, jc, action+" "+name, c)
	})
	if err != nil {
		s.problem(w, 429, "busy", err.Error())
		return
	}
	s.audit.Write(AuditEntry{Action: "service." + action, Target: name, Result: "queued", Remote: clientIP(r)})
	s.json(w, 202, map[string]any{"job_id": j.ID})
}

var sinceRe = regexp.MustCompile(`^([0-9]{1,6}[smhd]|[0-9]{4}-[0-9]{2}-[0-9]{2}( [0-9:]{5,8})?T?[0-9:.Z+-]*)$`)

// normSince turns "15m" into journalctl's "-15m".
func normSince(s string) string {
	if regexp.MustCompile(`^[0-9]+[smhd]$`).MatchString(s) {
		return "-" + s
	}
	return s
}

// logArgs checks the request's unit, lines and since, and returns journalctl's arguments.
func (s *Server) logArgs(w http.ResponseWriter, r *http.Request, stream bool) ([]string, bool) {
	q := r.URL.Query()
	lines := 200
	if v := q.Get("lines"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > 2000 || (n == 0 && !stream) {
			s.problem(w, 422, "logs.lines", "lines is 1 to 2000")
			return nil, false
		}
		lines = n
	}
	since := q.Get("since")
	if since != "" && !sinceRe.MatchString(since) {
		s.problem(w, 422, "logs.since", "since is a duration (15m, 2h, 1d) or a timestamp (2026-12-26T10:00:00Z)")
		return nil, false
	}
	u := q.Get("unit")
	if u == "" {
		u = "easyagw.service"
	}
	if !contains(kitUnits, u) {
		s.problem(w, 404, "logs.unit", "not one of the kit's units")
		return nil, false
	}
	args := []string{"-u", u, "-n", strconv.Itoa(lines), "--no-pager", "-o", "short-iso"}
	if since != "" {
		args = append(args, "--since", normSince(since))
	}
	return args, true
}

// logs is GET /logs?unit=&lines=&since=: the journal's tail as text.
func (s *Server) logs(w http.ResponseWriter, r *http.Request, _ *Owner) {
	args, ok := s.logArgs(w, r, false)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	res, _ := s.run.Run(ctx, Cmd{Name: "journalctl", Args: args})
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte(res.Output))
}

// flushWriter flushes after every write: a log line reaches the caller as it is written.
type flushWriter struct {
	w http.ResponseWriter
	f http.Flusher
}

func (fw flushWriter) Write(p []byte) (int, error) {
	n, err := fw.w.Write(p)
	fw.f.Flush()
	return n, err
}

// logStream is GET /logs/stream?unit=&lines=&since=: the journal followed (journalctl -f) until the caller hangs up.
func (s *Server) logStream(w http.ResponseWriter, r *http.Request, _ *Owner) {
	args, ok := s.logArgs(w, r, true)
	if !ok {
		return
	}
	f, ok := w.(http.Flusher)
	if !ok {
		s.problem(w, 500, "logs.stream", "the connection cannot stream")
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(200)
	f.Flush()
	_, _ = s.run.Run(r.Context(), Cmd{Name: "journalctl", Args: append(args, "-f"), Out: flushWriter{w, f}, NoCollect: true})
}

// status is GET /status: the node, the kit, the units, the HA state and the daemon's own status in one answer.
func (s *Server) status(w http.ResponseWriter, r *http.Request, o *Owner) {
	ctx := r.Context()
	site, siteErr := s.readSite()
	out := map[string]any{
		"node":     map[string]any{"letter": site["NODE_ID"], "name": site["NODE_NAME"], "management": site["MGMT_IP"], "installed": siteErr == nil},
		"kit":      s.kitRevision(ctx),
		"api":      Version,
		"paired":   site["NODE_ID"] != "",
		"units":    s.unitStates(ctx),
		"owner":    map[string]any{"manager_name": o.ManagerName, "manager_url": o.ManagerURL, "claimed_at": o.ClaimedAt},
		"floating": s.floatingState(ctx, site),
	}
	out["access"] = map[string]any{"default_mode": orStr(site["ACCESS_MODE"], "auth_only"), "radsec": site["RADSEC_ENABLED"] == "yes"}
	if st, b, _, err := s.daemon(ctx, "GET", "/api/v1/status", nil); err == nil && st == 200 {
		out["twag"] = jsonRaw(b)
		out["role"] = jsonGet(b, "role")
		if bm, ok := jsonGet(b, "build").(map[string]any); ok {
			out["version"] = bm["version"]
		}
		out["access"] = accessSummary(out["access"].(map[string]any), b)
	} else {
		out["twag_error"] = "the gateway daemon does not answer on this node"
		out["role"] = orStr(s.roleFile(), "unknown")
	}
	s.netMu.Lock()
	out["pending"] = s.pend.view(s.cfg.Now())
	s.netMu.Unlock()
	s.json(w, 200, out)
}

// accessSummary adds what the daemon says about the access modes to the node's access block: the active sessions by access
// mode and the tunnel terminator (enabled, count), taken from the daemon's status.
func accessSummary(acc map[string]any, daemonStatus []byte) map[string]any {
	var d struct {
		Sessions struct {
			ByAccessMode map[string]any `json:"active_by_access_mode"`
		} `json:"sessions"`
		Tunnels map[string]any `json:"tunnels"`
	}
	_ = json.Unmarshal(daemonStatus, &d)
	acc["active_by_access_mode"] = d.Sessions.ByAccessMode
	if d.Sessions.ByAccessMode == nil {
		acc["active_by_access_mode"] = map[string]any{}
	}
	if d.Tunnels != nil {
		acc["tunnels"] = d.Tunnels
	} else {
		acc["tunnels"] = map[string]any{"enabled": false, "count": 0}
	}
	return acc
}

// jsonRaw and jsonGet read the daemon's JSON without a struct for each answer.
func jsonRaw(b []byte) any {
	var v any
	if json.Unmarshal(b, &v) != nil {
		return nil
	}
	return v
}

func jsonGet(b []byte, key string) any {
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return nil
	}
	return m[key]
}
