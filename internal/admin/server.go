// Package admin is the EasyAGW management API: JSON over HTTP on loopback by
// default, authenticated with a bearer token read from a file, plus the
// Prometheus /metrics endpoint.
package admin

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vectorcore/twag/internal/buildinfo"
	"github.com/vectorcore/twag/internal/config"
	"github.com/vectorcore/twag/internal/diameter"
	"github.com/vectorcore/twag/internal/events"
	"github.com/vectorcore/twag/internal/gretunnel"
	"github.com/vectorcore/twag/internal/gtp"
	"github.com/vectorcore/twag/internal/metrics"
	"github.com/vectorcore/twag/internal/radius"
	"github.com/vectorcore/twag/internal/session"
)

const maxBody = 1 << 20

// ReleaseResult describes what an operator release did.
type ReleaseResult struct {
	SessionID string `json:"session_id"`
	IMSI      string `json:"imsi,omitempty"`
	MAC       string `json:"mac,omitempty"`
	S2aDelete string `json:"s2a_delete"`
	DM        string `json:"dm"`
}

// ErrNotFound is returned by Release when no session matches.
var ErrNotFound = errors.New("session not found")

// Listeners reports which listeners are bound.
type Listeners struct {
	RadiusAuth string `json:"radius_auth"`
	RadiusAcct string `json:"radius_acct"`
	AuthBound  bool   `json:"radius_auth_bound"`
	AcctBound  bool   `json:"radius_acct_bound"`
	DHCP       bool   `json:"dhcp"`
	ARPProxy   bool   `json:"arp_proxy"`
	// RadSec is the TLS listener address ("" when not enabled) and RadSecBound
	// whether it is bound.
	RadSec      string `json:"radsec,omitempty"`
	RadSecBound bool   `json:"radsec_bound,omitempty"`
}

// S2aInfo is the S2a peer view.
type S2aInfo struct {
	LocalIP  string `json:"local_ip"`
	PeerIP   string `json:"peer_ip"`
	Echo     string `json:"echo"`
	Failures int    `json:"consecutive_failures"`
	// LastSuccess is the time of the last echo response (RFC 3339), empty if none.
	LastSuccess string  `json:"last_echo_success,omitempty"`
	LatencyMS   float64 `json:"last_echo_latency_ms"`
}

// Deps are the daemon facilities the API reads and drives.
type Deps struct {
	Started   time.Time
	NodeName  string
	Realm     string
	TokenFile string

	Role         func() (role, source string, since time.Time)
	SetRole      func(role string) error
	Sessions     func() []session.Session
	APs          func() []radius.APRecord
	STa          func() diameter.STaStatus
	STaOrigin    string
	S2a          func() S2aInfo
	GTPInterface string
	GTPUp        func() bool
	Listeners    func() Listeners
	Release      func(ctx context.Context, imsi, mac string) (ReleaseResult, error)
	// NeedsS2a is false when every access mode is auth_only: the S2a echo and
	// gtp0 checks then do not decide the health.
	NeedsS2a func() bool
	// Tunnels lists the GRE tunnels; enabled is false when tunnel mode is off.
	Tunnels func() (enabled bool, tunnels []gretunnel.View)
	Config  *ConfigManager
	Events  *events.Ring
	Metrics *metrics.Registry
	Log     *slog.Logger
}

// Server is the admin HTTP server.
type Server struct {
	d    Deps
	tok  *tokenStore
	srv  *http.Server
	mux  *http.ServeMux
	addr string
	ln   net.Listener
}

// New builds the server; call Start to listen.
func New(listenAddr string, d Deps) *Server {
	if d.Events == nil {
		d.Events = events.Default
	}
	if d.Metrics == nil {
		d.Metrics = metrics.Default
	}
	s := &Server{d: d, tok: &tokenStore{path: d.TokenFile}, addr: listenAddr, mux: http.NewServeMux()}
	s.routes()
	s.srv = &http.Server{Handler: s.mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second}
	return s
}

// Handler is the root handler (used by tests).
func (s *Server) Handler() http.Handler { return s.mux }

// Start binds the listener and serves in the background.
func (s *Server) Start() error {
	if _, err := s.tok.get(); err != nil {
		return fmt.Errorf("admin token: %w", err)
	}
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return fmt.Errorf("admin listen %s: %w", s.addr, err)
	}
	s.ln = ln
	go func() {
		if err := s.srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) && s.d.Log != nil {
			s.d.Log.Error("admin server stopped", "error", err)
		}
	}()
	if s.d.Log != nil {
		s.d.Log.Info("admin API listening", "addr", ln.Addr().String())
	}
	return nil
}

// Addr returns the bound address (after Start).
func (s *Server) Addr() string {
	if s.ln == nil {
		return s.addr
	}
	return s.ln.Addr().String()
}

// Stop shuts the server down.
func (s *Server) Stop(ctx context.Context) error { return s.srv.Shutdown(ctx) }

func (s *Server) routes() {
	// Unauthenticated: minimal liveness for the local HA hook.
	s.mux.HandleFunc("GET /api/v1/health", s.handleHealth)
	auth := func(h http.HandlerFunc) http.HandlerFunc { return s.requireToken(h) }
	s.mux.HandleFunc("GET /api/v1/status", auth(s.handleStatus))
	s.mux.HandleFunc("GET /api/v1/sessions", auth(s.handleSessions))
	s.mux.HandleFunc("GET /api/v1/aps", auth(s.handleAPs))
	s.mux.HandleFunc("GET /api/v1/tunnels", auth(s.handleTunnels))
	s.mux.HandleFunc("GET /api/v1/events", auth(s.handleEvents))
	s.mux.HandleFunc("POST /api/v1/sessions/{imsi}/release", auth(s.handleRelease))
	s.mux.HandleFunc("POST /api/v1/sessions/{mac}/disconnect", auth(s.handleDisconnect))
	s.mux.HandleFunc("GET /api/v1/config", auth(s.handleConfigGet))
	s.mux.HandleFunc("POST /api/v1/config/validate", auth(s.handleConfigValidate))
	s.mux.HandleFunc("PUT /api/v1/config", auth(s.handleConfigPut))
	s.mux.HandleFunc("GET /api/v1/passpoint", auth(s.handlePasspoint))
	s.mux.HandleFunc("GET /api/v1/ha", auth(s.handleHAGet))
	s.mux.HandleFunc("POST /api/v1/ha/role", auth(s.handleHASet))
	s.mux.HandleFunc("GET /metrics", auth(s.handleMetrics))
}

// ---- helpers ----

type apiError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]apiError{"error": {Code: code, Message: msg}})
}

func decodeBody(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil && !errors.Is(err, io.EOF) {
		writeErr(w, http.StatusBadRequest, "bad_request", "invalid JSON body: "+err.Error())
		return false
	}
	return true
}

// ---- auth ----

type tokenStore struct {
	path string
	mu   sync.Mutex
	mod  time.Time
	tok  string
}

func (t *tokenStore) get() (string, error) {
	st, err := os.Stat(t.path)
	if err != nil {
		return "", err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.tok != "" && st.ModTime().Equal(t.mod) {
		return t.tok, nil
	}
	b, err := os.ReadFile(t.path)
	if err != nil {
		return "", err
	}
	tok := strings.TrimSpace(strings.SplitN(string(b), "\n", 2)[0])
	if tok == "" {
		return "", errors.New("token file is empty")
	}
	t.tok, t.mod = tok, st.ModTime()
	return tok, nil
}

func (s *Server) requireToken(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		want, err := s.tok.get()
		if err != nil {
			writeErr(w, http.StatusServiceUnavailable, "token_unavailable", "admin token cannot be read")
			return
		}
		h := r.Header.Get("Authorization")
		got := strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
		if !strings.HasPrefix(h, "Bearer ") || subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="easyagw"`)
			writeErr(w, http.StatusUnauthorized, "unauthorized", "missing or invalid bearer token")
			return
		}
		next(w, r)
	}
}

// ---- handlers ----

func (s *Server) role() (string, string, time.Time) {
	if s.d.Role == nil {
		return config.RoleActive, "initial", s.d.Started
	}
	return s.d.Role()
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	role, _, _ := s.role()
	checks := map[string]bool{}
	ok := true
	if s.d.STa != nil {
		checks["sta"] = s.d.STa().State == "open"
	}
	s2a := s.d.NeedsS2a == nil || s.d.NeedsS2a()
	if s.d.S2a != nil && s2a {
		checks["s2a_echo"] = s.d.S2a().Echo != string(gtp.PeerHealthUnhealthy)
	}
	if s.d.GTPUp != nil && s2a {
		checks["gtp0"] = s.d.GTPUp()
	}
	if s.d.Listeners != nil && role == config.RoleActive {
		l := s.d.Listeners()
		checks["radius_listener"] = l.AuthBound
		if l.RadSec != "" {
			checks["radsec_listener"] = l.RadSecBound
		}
	}
	names := make([]string, 0, len(checks))
	for k, v := range checks {
		if !v {
			ok = false
		}
		names = append(names, k)
	}
	sort.Strings(names)
	status := http.StatusOK
	if !ok {
		status = http.StatusServiceUnavailable
	}
	writeJSON(w, status, map[string]any{"ok": ok, "role": role, "version": buildinfo.Version, "checks": checks})
}

func (s *Server) handleStatus(w http.ResponseWriter, _ *http.Request) {
	role, src, since := s.role()
	sessions := []session.Session(nil)
	if s.d.Sessions != nil {
		sessions = s.d.Sessions()
	}
	byState, byMode, byAccess := map[string]int{}, map[string]int{}, map[string]int{}
	for _, x := range sessions {
		byState[string(x.State)]++
		if x.State == session.Active {
			byMode[x.WiFiMode]++
			byAccess[accessModeOf(x)]++
		}
	}
	out := map[string]any{
		"build":          buildinfo.Get(),
		"node":           map[string]string{"name": s.d.NodeName, "realm": s.d.Realm},
		"role":           role,
		"role_source":    src,
		"role_since":     since.UTC().Format(time.RFC3339),
		"uptime_seconds": int(time.Since(s.d.Started).Seconds()),
		"sessions":       map[string]any{"total": len(sessions), "by_state": byState, "active_by_wifi_mode": byMode, "active_by_access_mode": byAccess},
	}
	if s.d.Tunnels != nil {
		en, ts := s.d.Tunnels()
		out["tunnels"] = map[string]any{"enabled": en, "count": len(ts)}
	}
	if s.d.STa != nil {
		st := s.d.STa()
		out["sta"] = map[string]any{"origin_host": s.d.STaOrigin, "peer_addr": st.PeerAddr, "state": st.State, "cer_complete": st.CERComplete,
			"last_error": st.LastError, "watchdog_failures": st.WatchdogFailures, "reconnect_attempts": st.ReconnectAttempts}
	}
	if s.d.S2a != nil {
		out["s2a"] = s.d.S2a()
	}
	if s.d.GTPUp != nil {
		out["gtp0"] = map[string]any{"name": s.d.GTPInterface, "up": s.d.GTPUp()}
	}
	if s.d.Listeners != nil {
		out["listeners"] = s.d.Listeners()
	}
	if s.d.APs != nil {
		out["aps"] = len(s.d.APs())
	}
	if s.d.Config != nil {
		out["config"] = map[string]any{"path": s.d.Config.Path(), "restart_required": s.d.Config.PendingRestart()}
	}
	writeJSON(w, http.StatusOK, out)
}

// SessionView is the API representation of a session.
type SessionView struct {
	ID               string   `json:"id"`
	IMSI             string   `json:"imsi,omitempty"`
	MSISDN           string   `json:"msisdn,omitempty"`
	MAC              string   `json:"mac,omitempty"`
	IP               string   `json:"ip,omitempty"`
	State            string   `json:"state"`
	SSID             string   `json:"ssid,omitempty"`
	Called           string   `json:"called_station_id,omitempty"`
	WiFiMode         string   `json:"wifi_mode,omitempty"`
	AccessMode       string   `json:"access_mode"`
	MSKSent          bool     `json:"msk_sent,omitempty"`
	AccountingActive bool     `json:"accounting_active,omitempty"`
	LastAccounting   string   `json:"last_accounting,omitempty"`
	AP               string   `json:"ap,omitempty"`
	NASIP            string   `json:"nas_ip,omitempty"`
	APN              string   `json:"apn,omitempty"`
	AgeSeconds       int64    `json:"age_seconds"`
	InOctets         uint64   `json:"bytes_in,omitempty"`
	OutOctets        uint64   `json:"bytes_out,omitempty"`
	PCSCF            []string `json:"pcscf,omitempty"`
	PCODNS           []string `json:"pco_dns,omitempty"`
	// DNS is what DHCP hands the phone; DNSSource is "pco" (the PGW's answer) or "static" (access.dns).
	DNS       []string `json:"dns,omitempty"`
	DNSSource string   `json:"dns_source,omitempty"`
	CreatedAt string   `json:"created_at"`
}

// accessModeOf is the session's access mode; sessions made before the modes
// existed are vlan sessions.
func accessModeOf(x session.Session) string {
	if x.AccessMode == "" {
		return config.AccessModeVLAN
	}
	return x.AccessMode
}

func lastAcct(x session.Session) string {
	if x.LastAccountingAt.IsZero() {
		return ""
	}
	return x.LastAccountingAt.UTC().Format(time.RFC3339)
}

func viewOf(x session.Session, now time.Time) SessionView {
	ip := ""
	if x.SubscriberIP != nil {
		ip = x.SubscriberIP.String()
	}
	ssid := x.SSID
	if ssid == "" {
		ssid = config.SSIDFromCalledStationID(x.CalledStationID)
	}
	return SessionView{ID: x.ID, IMSI: x.IMSI, MSISDN: x.MSISDN, MAC: x.MACAddress, IP: ip, State: string(x.State), SSID: ssid,
		Called: x.CalledStationID, WiFiMode: x.WiFiMode, AccessMode: accessModeOf(x), MSKSent: x.MSKSent, AccountingActive: x.AccountingActive, LastAccounting: lastAcct(x), AP: x.NASIdentifier, NASIP: x.NASIP, APN: x.APN,
		AgeSeconds: int64(now.Sub(x.CreatedAt).Seconds()), InOctets: x.AcctInputOctets, OutOctets: x.AcctOutputOctets,
		PCSCF: x.PCSCF, PCODNS: x.PCODNS, DNS: x.DNS, DNSSource: x.DNSSource, CreatedAt: x.CreatedAt.UTC().Format(time.RFC3339)}
}

func (s *Server) handleSessions(w http.ResponseWriter, r *http.Request) {
	var list []session.Session
	if s.d.Sessions != nil {
		list = s.d.Sessions()
	}
	q := r.URL.Query()
	now := time.Now()
	out := make([]SessionView, 0, len(list))
	for _, x := range list {
		v := viewOf(x, now)
		if f := q.Get("imsi"); f != "" && v.IMSI != f {
			continue
		}
		if f := q.Get("state"); f != "" && v.State != f {
			continue
		}
		if f := q.Get("ssid"); f != "" && v.SSID != f {
			continue
		}
		if f := q.Get("access_mode"); f != "" && v.AccessMode != f {
			continue
		}
		if f := q.Get("mac"); f != "" && !sameMAC(v.MAC, f) {
			continue
		}
		if f := q.Get("msisdn"); f != "" && v.MSISDN != f {
			continue
		}
		if f := q.Get("apn"); f != "" && v.APN != f {
			continue
		}
		if f := q.Get("ap"); f != "" && v.AP != f && v.NASIP != f {
			continue
		}
		if f := strings.ToLower(q.Get("q")); f != "" && !strings.Contains(strings.ToLower(strings.Join([]string{v.IMSI, v.MSISDN, v.MAC, v.IP, v.SSID, v.AP, v.NASIP}, " ")), f) {
			continue
		}
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt < out[j].CreatedAt })
	total := len(out)
	offset, limit := 0, 0
	for k, dst := range map[string]*int{"offset": &offset, "limit": &limit} {
		if v := q.Get(k); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 || (k == "limit" && (n < 1 || n > 10000)) {
				writeErr(w, http.StatusBadRequest, "bad_request", k+" must be a number (limit 1..10000)")
				return
			}
			*dst = n
		}
	}
	if offset > len(out) {
		offset = len(out)
	}
	out = out[offset:]
	if limit > 0 && limit < len(out) {
		out = out[:limit]
	}
	// count = what is in this page; total = what matched before paging
	writeJSON(w, http.StatusOK, map[string]any{"count": len(out), "total": total, "offset": offset, "sessions": out})
}

func (s *Server) handleTunnels(w http.ResponseWriter, _ *http.Request) {
	enabled, ts := false, []gretunnel.View{}
	if s.d.Tunnels != nil {
		var list []gretunnel.View
		enabled, list = s.d.Tunnels()
		if list != nil {
			ts = list
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"enabled": enabled, "count": len(ts), "tunnels": ts})
}

type apView struct {
	SourceIP      string `json:"source_ip"`
	Name          string `json:"name,omitempty"`
	NASIP         string `json:"nas_ip,omitempty"`
	NASIdentifier string `json:"nas_identifier,omitempty"`
	SSID          string `json:"ssid,omitempty"`
	BSSID         string `json:"bssid,omitempty"`
	FirstSeen     string `json:"first_seen"`
	LastSeen      string `json:"last_seen"`
	AuthRequests  uint64 `json:"auth_requests"`
	AcctRequests  uint64 `json:"accounting_requests"`
	AuthOK        uint64 `json:"auth_ok"`
	AuthFail      uint64 `json:"auth_fail"`
	Challenges    uint64 `json:"auth_challenges"`
	Sessions      int    `json:"sessions"`
	// DM is the result of the Disconnect / CoA requests sent to this AP (absent when none was sent).
	DM *radius.DMResult `json:"dm,omitempty"`
}

func (s *Server) handleAPs(w http.ResponseWriter, _ *http.Request) {
	var recs []radius.APRecord
	if s.d.APs != nil {
		recs = s.d.APs()
	}
	counts := map[string]int{}
	if s.d.Sessions != nil {
		for _, x := range s.d.Sessions() {
			if x.State == session.Active {
				counts[x.NASIP]++
			}
		}
	}
	var clients []config.RadiusClient
	if s.d.Config != nil {
		clients = s.d.Config.Current().Radius.Clients
	}
	rc := config.RadiusConfig{Clients: clients}
	out := make([]apView, 0, len(recs))
	for _, a := range recs {
		name := ""
		if ip := net.ParseIP(a.SourceIP); ip != nil {
			name = rc.ClientNameFor(ip)
		}
		out = append(out, apView{SourceIP: a.SourceIP, Name: name, NASIP: a.NASIP, NASIdentifier: a.NASIdentifier, SSID: a.SSID, BSSID: a.BSSID,
			FirstSeen: a.FirstSeen.UTC().Format(time.RFC3339), LastSeen: a.LastSeen.UTC().Format(time.RFC3339),
			AuthRequests: a.AuthRequestCount, AcctRequests: a.AccountingRequestCount, AuthOK: a.AuthAccepts, AuthFail: a.AuthRejects,
			Challenges: a.AuthChallenges, Sessions: counts[firstNonEmpty(a.NASIP, a.SourceIP)], DM: dmOf(a)})
	}
	writeJSON(w, http.StatusOK, map[string]any{"count": len(out), "aps": out})
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if v, ok := q["after"]; ok {
		// the history feed (the ePDG's shape): oldest first, cursor in next
		var after uint64
		if v[0] != "" {
			n, err := strconv.ParseUint(v[0], 10, 63)
			if err != nil {
				writeErr(w, http.StatusBadRequest, "bad_request", "after must be a number")
				return
			}
			after = n
		}
		limit := 1000
		if l := q.Get("limit"); l != "" {
			n, err := strconv.Atoi(l)
			if err != nil || n < 1 || n > 10000 {
				writeErr(w, http.StatusBadRequest, "bad_request", "limit must be 1..10000")
				return
			}
			limit = n
		}
		writeJSON(w, http.StatusOK, s.d.Events.Since(after, limit))
		return
	}
	limit := 100
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 10000 {
			writeErr(w, http.StatusBadRequest, "bad_request", "limit must be 1..10000")
			return
		}
		limit = n
	}
	var since uint64
	if v := q.Get("since_id"); v != "" {
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "bad_request", "since_id must be a number")
			return
		}
		since = n
	}
	list := s.d.Events.Query(since, q.Get("type"), limit)
	writeJSON(w, http.StatusOK, map[string]any{"count": len(list), "events": list})
}

func (s *Server) doRelease(w http.ResponseWriter, r *http.Request, imsi, mac string) {
	if s.d.Release == nil {
		writeErr(w, http.StatusNotImplemented, "not_implemented", "release is not available")
		return
	}
	res, err := s.d.Release(r.Context(), imsi, mac)
	if errors.Is(err, ErrNotFound) {
		writeErr(w, http.StatusNotFound, "not_found", "no session for "+firstNonEmpty(imsi, mac))
		return
	}
	s.d.Events.Add(events.Event{Type: events.TypeAdmin, Result: map[bool]string{true: "ok", false: "error"}[err == nil], IMSI: res.IMSI, MAC: res.MAC, Detail: "release " + res.S2aDelete + " dm=" + res.DM})
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": apiError{Code: "release_failed", Message: err.Error()}, "result": res})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleRelease(w http.ResponseWriter, r *http.Request) {
	imsi := r.PathValue("imsi")
	if len(imsi) < 5 || len(imsi) > 16 || strings.Trim(imsi, "0123456789") != "" {
		writeErr(w, http.StatusBadRequest, "bad_request", "imsi must be 5-16 digits")
		return
	}
	s.doRelease(w, r, imsi, "")
}

func (s *Server) handleDisconnect(w http.ResponseWriter, r *http.Request) {
	hw, err := net.ParseMAC(strings.ReplaceAll(r.PathValue("mac"), "-", ":"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "invalid MAC address")
		return
	}
	s.doRelease(w, r, "", hw.String())
}

type configBody struct {
	YAML   string `json:"yaml"`
	DryRun bool   `json:"dry_run"`
}

func (s *Server) handleConfigGet(w http.ResponseWriter, r *http.Request) {
	if s.d.Config == nil {
		writeErr(w, http.StatusNotImplemented, "not_implemented", "config management is not available")
		return
	}
	raw, err := s.d.Config.Raw()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "read_failed", err.Error())
		return
	}
	doc := string(raw)
	if r.URL.Query().Get("redact") == "1" {
		doc = redactSecrets(doc)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"path": s.d.Config.Path(), "yaml": doc, "redacted": r.URL.Query().Get("redact") == "1",
		"live_key_prefixes": config.LiveKeyPrefixes, "restart_required": s.d.Config.PendingRestart(),
	})
}

func (s *Server) handleConfigValidate(w http.ResponseWriter, r *http.Request) {
	if s.d.Config == nil {
		writeErr(w, http.StatusNotImplemented, "not_implemented", "config management is not available")
		return
	}
	var b configBody
	if !decodeBody(w, r, &b) {
		return
	}
	p := s.d.Config.Validate([]byte(b.YAML))
	status := http.StatusOK
	if !p.Valid {
		status = http.StatusUnprocessableEntity
	}
	writeJSON(w, status, p)
}

func (s *Server) handleConfigPut(w http.ResponseWriter, r *http.Request) {
	if s.d.Config == nil {
		writeErr(w, http.StatusNotImplemented, "not_implemented", "config management is not available")
		return
	}
	var b configBody
	if !decodeBody(w, r, &b) {
		return
	}
	if b.DryRun {
		p := s.d.Config.Validate([]byte(b.YAML))
		status := http.StatusOK
		if !p.Valid {
			status = http.StatusUnprocessableEntity
		}
		writeJSON(w, status, p)
		return
	}
	p, err := s.d.Config.Apply([]byte(b.YAML))
	if err != nil {
		metrics.ConfigReloadTotal.Inc("api", "error")
		status := http.StatusInternalServerError
		if !p.Valid {
			status = http.StatusUnprocessableEntity
		}
		writeJSON(w, status, p)
		return
	}
	metrics.ConfigReloadTotal.Inc("api", "ok")
	s.d.Events.Add(events.Event{Type: events.TypeConfig, Result: "ok", Detail: fmt.Sprintf("applied: live=%d restart_required=%d", len(p.Live), len(p.RestartRequired))})
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) handleHAGet(w http.ResponseWriter, _ *http.Request) {
	role, src, since := s.role()
	writeJSON(w, http.StatusOK, map[string]any{"role": role, "source": src, "since": since.UTC().Format(time.RFC3339)})
}

func (s *Server) handleHASet(w http.ResponseWriter, r *http.Request) {
	if s.d.SetRole == nil {
		writeErr(w, http.StatusNotImplemented, "not_implemented", "role change is not available")
		return
	}
	var b struct {
		Role string `json:"role"`
	}
	if !decodeBody(w, r, &b) {
		return
	}
	if b.Role != config.RoleActive && b.Role != config.RoleStandby {
		writeErr(w, http.StatusBadRequest, "bad_request", "role must be active or standby")
		return
	}
	if err := s.d.SetRole(b.Role); err != nil {
		writeErr(w, http.StatusInternalServerError, "set_role_failed", err.Error())
		return
	}
	s.handleHAGet(w, r)
}

func (s *Server) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_ = s.d.Metrics.WriteText(w)
}

// redactSecrets masks values of keys named secret in a YAML document.
func redactSecrets(doc string) string {
	lines := strings.Split(doc, "\n")
	for i, l := range lines {
		t := strings.TrimLeft(l, " \t-")
		if strings.HasPrefix(t, "secret:") {
			lines[i] = l[:len(l)-len(t)] + `secret: "********"`
			continue
		}
		// flow style: {name: x, source: y, secret: z}
		if idx := strings.Index(l, "secret:"); idx > 0 && strings.Contains(l, "{") {
			end := strings.IndexAny(l[idx:], ",}")
			if end < 0 {
				end = len(l) - idx
			}
			lines[i] = l[:idx] + `secret: "********"` + l[idx+end:]
		}
	}
	return strings.Join(lines, "\n")
}

// sameMAC compares two MAC strings whatever their separators and case.
func sameMAC(a, b string) bool {
	norm := func(s string) string {
		return strings.ToLower(strings.NewReplacer(":", "", "-", "", ".", "").Replace(s))
	}
	return norm(a) != "" && norm(a) == norm(b)
}

func dmOf(a radius.APRecord) *radius.DMResult {
	for _, ip := range []string{a.NASIP, a.SourceIP} {
		if ip == "" {
			continue
		}
		if r, ok := radius.DMStats.Get(ip); ok {
			return &r
		}
	}
	return nil
}

// handlePasspoint answers the inputs of EasyManager's Passpoint profile generator: the realm and PLMN from the
// config, the EAP methods and the operator data from the passpoint section. The gateway does not enforce any of it.
func (s *Server) handlePasspoint(w http.ResponseWriter, _ *http.Request) {
	if s.d.Config == nil {
		writeErr(w, http.StatusNotImplemented, "not_implemented", "the config manager is not running")
		return
	}
	writeJSON(w, http.StatusOK, config.BuildPasspoint(s.d.Config.Current()))
}
