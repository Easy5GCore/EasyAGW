package mgmt

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"sync"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/oscfg"
	"github.com/Easy5GCore/EasyCore-HA/ownerclaim"
)

// Server is the management API.
type Server struct {
	cfg     Config
	run     Runner
	jobs    *Jobs
	audit   *Audit
	log     *slog.Logger
	claimMu sync.Mutex
	rlMu    sync.Mutex
	rl      map[string]bucket
	netMu   sync.Mutex
	pend    *pendingNet
	// probe replaces the TLS handshake with the peer (tests).
	probe func(ctx context.Context, addr string) (string, error)
	// httpc talks to the daemon's admin API (tests may replace its transport).
	httpc *http.Client
	// cfgMu serialises the daemon's config reads and writes through this API.
	cfgMu sync.Mutex
	// pair is the state of the HA pairing (hapairing.go).
	pair *haPairing
	// sessMu guards sess; sess are live web logins (auth.go), keyed by the
	// session token's hash. authMu guards the accounts file.
	sessMu sync.Mutex
	sess   map[string]authSession
	authMu sync.Mutex
}

// New makes a server. run nil runs commands on the host.
func New(cfg Config, run Runner, log *slog.Logger) *Server {
	cfg = cfg.Defaults()
	if run == nil {
		run = ExecRunner{}
	}
	if log == nil {
		log = slog.Default()
	}
	a := NewAudit(cfg.AuditLog, cfg.Now)
	s := &Server{cfg: cfg, run: run, audit: a, log: log, rl: map[string]bucket{}, httpc: &http.Client{Timeout: 30 * time.Second}}
	s.pair = newHAPairing(s)
	s.jobs = NewJobs(cfg.Now, a, filepath.Join(cfg.State, "jobs"))
	s.sess = map[string]authSession{}
	if err := s.seedAdmin(); err != nil {
		log.Warn("auth: could not seed the default administrator", "err", err)
	}
	return s
}

// Handler is the API.
func (s *Server) Handler() http.Handler {
	m := http.NewServeMux()
	own := func(f func(http.ResponseWriter, *http.Request, *Owner)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if o := s.authOwner(w, r); o != nil {
				f(w, r, o)
			}
		}
	}
	// open: the claim, and the owner record's public part
	m.HandleFunc("GET /api/v1/health", s.health)
	m.HandleFunc("POST "+Spec.PathHello, s.hello)
	m.HandleFunc("POST "+Spec.PathClaim, s.claim)
	m.HandleFunc("GET /api/v1/owner", s.getOwner)
	m.HandleFunc("POST /api/v1/owner/code", s.postCode)
	m.HandleFunc("PUT /api/v1/owner", s.putOwner)
	m.HandleFunc("POST /api/v1/owner/rotate", s.rotate)
	m.HandleFunc("POST /api/v1/owner/release", s.release)
	m.HandleFunc("GET /api/v1/owner/nodes", s.ownerNodes)
	m.HandleFunc("POST /api/v1/owner/pins/ack", own(s.pinAck))

	// admin accounts: a person's username-and-password login to this node's
	// own web UI (auth.go), beside the owner token. The handlers authenticate
	// themselves (a session bearer or the owner token), so they are not wrapped
	// in own(); login is public and rate-limited.
	m.HandleFunc("POST /api/v1/auth/login", s.authLogin)
	m.HandleFunc("POST /api/v1/auth/logout", s.authLogout)
	m.HandleFunc("GET /api/v1/auth/me", s.authMe)
	m.HandleFunc("POST /api/v1/auth/password", s.authPassword)
	m.HandleFunc("GET /api/v1/users", s.listUsers)
	m.HandleFunc("POST /api/v1/users", s.createUser)
	m.HandleFunc("PATCH /api/v1/users/{name}", s.patchUser)
	m.HandleFunc("DELETE /api/v1/users/{name}", s.deleteUser)

	// the node
	m.HandleFunc("GET /api/v1/status", own(s.status))
	m.HandleFunc("GET /api/v1/version", own(s.version))
	m.HandleFunc("GET /api/v1/jobs", own(s.listJobs))
	m.HandleFunc("GET /api/v1/jobs/{id}", own(s.getJob))

	// site settings: the envelope of the ePDG's API
	m.HandleFunc("GET /api/v1/settings", own(s.getSettings))
	m.HandleFunc("PUT /api/v1/settings", own(s.putSettings))
	m.HandleFunc("POST /api/v1/settings/apply", own(s.applySettings))
	m.HandleFunc("POST /api/v1/settings/confirm", own(s.confirmNetwork))
	m.HandleFunc("POST /api/v1/settings/revert", own(s.revertNetwork))
	m.HandleFunc("POST /api/v1/settings/kept/{path...}", own(s.resolveKept))

	// files, services, logs
	m.HandleFunc("GET /api/v1/files", own(s.listFiles))
	m.HandleFunc("GET /api/v1/files/{path...}", own(s.getFile))
	m.HandleFunc("PUT /api/v1/files/{path...}", own(s.putFile))
	m.HandleFunc("GET /api/v1/services", own(s.services))
	m.HandleFunc("POST /api/v1/services/{name}/{action}", own(s.unitAction))
	m.HandleFunc("GET /api/v1/logs", own(s.logs))
	m.HandleFunc("GET /api/v1/logs/stream", own(s.logStream))

	// backups, upgrade
	m.HandleFunc("POST /api/v1/backups/full", own(s.backup))
	m.HandleFunc("POST /api/v1/restore", own(s.restore))
	m.HandleFunc("POST /api/v1/backups/inspect", own(s.backupInspect))
	m.HandleFunc("GET /api/v1/backups", own(s.backupList))
	m.HandleFunc("GET /api/v1/backups/{name}", own(s.backupGet))
	m.HandleFunc("DELETE /api/v1/backups/{name}", own(s.backupDelete))
	m.HandleFunc("GET /api/v1/upgrade", own(s.upgradeState))
	m.HandleFunc("POST /api/v1/upgrade", own(s.upgrade))
	m.HandleFunc("POST /api/v1/upgrade/rollback", own(s.rollback))

	// the API's own certificate
	m.HandleFunc("GET /api/v1/tls", own(s.tlsGet))
	m.HandleFunc("POST /api/v1/tls/stage", own(s.tlsStagePost))
	m.HandleFunc("DELETE /api/v1/tls/stage", own(s.tlsStageDelete))
	m.HandleFunc("POST /api/v1/tls/activate", own(s.tlsActivate))

	// RadSec certificates (RADIUS over TLS)
	m.HandleFunc("GET /api/v1/radsec", own(s.radsecGet))
	m.HandleFunc("POST /api/v1/radsec/stage", own(s.radsecStage))
	m.HandleFunc("DELETE /api/v1/radsec/stage", own(s.radsecDiscard))
	m.HandleFunc("POST /api/v1/radsec/activate", own(s.radsecActivate))

	// metrics
	m.HandleFunc("GET /api/v1/metrics", own(s.daemonMetrics))
	m.HandleFunc("GET /api/v1/metrics/node", own(s.nodeMetrics))
	m.HandleFunc("GET /api/v1/metrics/summary", own(s.metricsSummary))
	m.HandleFunc("GET /api/v1/twag/metrics", own(s.daemonMetrics)) // the daemon's Prometheus text, under the gateway's own prefix

	// the daemon (the gateway): its admin API through this one
	m.HandleFunc("GET /api/v1/twag/status", own(s.twagStatus))
	m.HandleFunc("GET /api/v1/twag/sessions", own(s.twagSessions))
	m.HandleFunc("GET /api/v1/twag/tunnels", own(s.twagTunnels))
	m.HandleFunc("GET /api/v1/twag/aps", own(s.twagAPs))
	m.HandleFunc("GET /api/v1/twag/events", own(s.twagEvents))
	m.HandleFunc("POST /api/v1/twag/sessions/{key}/release", own(s.twagRelease))
	m.HandleFunc("POST /api/v1/twag/sessions/{key}/disconnect", own(s.twagDisconnect))
	m.HandleFunc("POST /api/v1/twag/restart", own(s.twagRestart))
	m.HandleFunc("GET /api/v1/twag/config", own(s.twagConfigGet))
	m.HandleFunc("POST /api/v1/twag/config/validate", own(s.twagConfigValidate))
	m.HandleFunc("POST /api/v1/twag/config/review", own(s.twagConfigReview))
	m.HandleFunc("PUT /api/v1/twag/config", own(s.twagConfigPut))
	m.HandleFunc("GET /api/v1/twag/live", own(s.twagLiveGet))
	m.HandleFunc("POST /api/v1/twag/live/plan", own(s.twagLivePlan))
	m.HandleFunc("PUT /api/v1/twag/live", own(s.twagLivePut))
	m.HandleFunc("GET /api/v1/twag/passpoint", own(s.twagPasspointGet))
	m.HandleFunc("PUT /api/v1/twag/passpoint", own(s.twagPasspointPut))

	// HA hooks (what the pair controller and EasyManager need from this node)
	m.HandleFunc("GET /api/v1/ha", own(s.haStatus))
	m.HandleFunc("GET /api/v1/ha/status", own(s.haStatus))
	m.HandleFunc("POST /api/v1/ha/switchover", own(s.haSwitchover))
	m.HandleFunc("POST /api/v1/ha/leave", own(s.haLeave))
	m.HandleFunc("GET /api/v1/ha/health", own(s.haHealth))
	m.HandleFunc("POST /api/v1/ha/role", own(s.haSetRole))
	m.HandleFunc("GET /api/v1/ha/role", s.haRole) // public: the peer's "ha leave" precheck reads it (no secret)
	m.HandleFunc("GET /api/v1/ha/cluster", own(s.haCluster))

	// the cluster source (clustersource.go): where to read the core's cluster model for the diagram
	m.HandleFunc("GET /api/v1/cluster/source", own(s.clusterSourceView))
	m.HandleFunc("PUT /api/v1/cluster/source", own(s.clusterSourcePut))
	m.HandleFunc("DELETE /api/v1/cluster/source", own(s.clusterSourceDelete))

	// the join-code pairing (hapairing.go): the operator's side, with the owner token
	m.HandleFunc("GET /api/v1/ha/pairing", own(s.haPairingGet))
	m.HandleFunc("POST /api/v1/ha/pairing/offer", own(s.haOfferCreate))
	m.HandleFunc("DELETE /api/v1/ha/pairing/offer", own(s.haOfferCancel))
	m.HandleFunc("POST /api/v1/ha/pairing/session", own(s.haSessionStart))
	m.HandleFunc("POST /api/v1/ha/pairing/session/confirm", own(s.haSessionConfirm))
	m.HandleFunc("POST /api/v1/ha/pairing/session/retry", own(s.haSessionRetry))
	m.HandleFunc("DELETE /api/v1/ha/pairing/session", own(s.haSessionCancel))
	m.HandleFunc("GET /api/v1/ha/pairing/peer-certificate", own(s.haPeerCert))
	// node to node, no owner token: each message proves the one-use join code (internal/hajoin). The progress holds
	// no secret, and the other node reads it without a token while it follows the join.
	m.HandleFunc("POST /api/v1/ha/pairing/peer/hello", s.haPeerHello)
	m.HandleFunc("POST /api/v1/ha/pairing/peer/bundle", s.haPeerBundle)
	m.HandleFunc("POST /api/v1/ha/pairing/peer/retry", s.haPeerRetry)
	m.HandleFunc("GET /api/v1/ha/pairing/progress", s.haJoinProgress)
	// the web UI (static.go): everything that is not the API
	m.Handle("GET /", s.staticHandler())
	return s.recoverer(m)
}

func (s *Server) recoverer(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if e := recover(); e != nil {
				s.log.Error("panic", "err", e)
				s.problem(w, 500, "internal", "internal error")
			}
		}()
		h.ServeHTTP(w, r)
	})
}

// health is open: the node's own answer, with no state of the gateway (GET /ha/health has that, with the token).
func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	s.json(w, 200, map[string]any{"ok": true, "product": Spec.Product, "version": Version})
}

// Serve listens on cfg.Listen with the API certificate until ctx ends.
func (s *Server) Serve(ctx context.Context) error {
	// The pair is read from disk at each handshake that follows a change (an activation), so a new key is served without a restart.
	holder := &certHolder{crt: s.cfg.certFile(), key: s.cfg.keyFile()}
	if _, err := holder.get(nil); err != nil {
		return fmt.Errorf("the API certificate (deploy/api.sh install makes it): %w", err)
	}
	tlsCfg := &tls.Config{GetCertificate: holder.get, MinVersion: tls.VersionTLS12}
	s.resumePending()
	s.takePreseed()
	go s.serveLocal(ctx)
	go s.watchHARedeploy(ctx) // service a pairing session's converge request
	go s.serveRole(ctx)       // the public read-only role on :7846, for the cluster diagram

	ln, err := oscfg.ListenFreebind(ctx, s.cfg.Listen)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute, TLSConfig: tlsCfg}
	go func() {
		<-ctx.Done()
		c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(c)
	}()
	s.log.Info("easyagw-api listening", "addr", s.cfg.Listen, "version", Version)
	if err := srv.Serve(tls.NewListener(ln, tlsCfg)); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// ---- answers

func (s *Server) json(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(emptyLists(v))
}

// problem is an error answer (the shape the other Easy products use: detail and code).
func (s *Server) problem(w http.ResponseWriter, status int, code, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"title": http.StatusText(status), "status": status, "code": code, "detail": detail})
}

func (s *Server) fail(w http.ResponseWriter, err error) {
	s.log.Error("request failed", "err", err)
	s.problem(w, 500, "internal", err.Error())
}

func (s *Server) protoErr(w http.ResponseWriter, err error) {
	var pe *ownerclaim.Error
	if errors.As(err, &pe) {
		e := Spec.Err(pe)
		s.problem(w, e.Status, e.Code, e.Msg)
		return
	}
	s.problem(w, 400, "owner.bad", err.Error())
}

func (s *Server) decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	if err := dec.Decode(v); err != nil {
		s.problem(w, 400, "body", "the request body is not valid JSON: "+err.Error())
		return false
	}
	return true
}

func (s *Server) sh(ctx context.Context, name string, args ...string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	r, err := s.run.Run(cctx, Cmd{Name: name, Args: args})
	return r.Output, err
}
