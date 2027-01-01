package mgmt

// The join-code pairing of two gateway nodes, the canonical one of the core, IMS and DNS nodes (ported from EasyIMS
// internal/agent/hapairing.go; the engine is internal/hapair, the node-to-node protocol internal/hajoin). The state
// is kept under /etc/easyagw/ha/pairing (root only), so a pairing survives a restart and can be resumed.
//
// Joining side (node b, a fresh install): an offer with a one-time code; node a's hello and sealed bundle arrive on
// the peer endpoints, the bundle is opened here, written 0600 and the join runs on it.
//
// Making side (node a): a session greets node b over HTTPS pinned to its confirmed fingerprint, runs the pre-checks
// and the dry run, and on the confirmation runs adopt (or replace), makes the bundle, sends it sealed with the code's
// key and follows the join on node b.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Easy5GCore/EasyAGW/mgmt/internal/hajoin"
	"github.com/Easy5GCore/EasyAGW/mgmt/internal/hapair"
	"github.com/Easy5GCore/EasyCore-HA/hanode"
)

// Extra steps of the making side after adopt (or replace).
const (
	stepBundle = "Make the pair bundle (in memory)"
	stepSend   = "Send the bundle to the joining node (sealed with the join code, pinned to its certificate)"
	stepJoin   = "The joining node joins as the standby"
)

// haPairing is the pairing state in memory: which background runs go. The function fields are the host (tests
// replace them).
type haPairing struct {
	mu      sync.Mutex
	dir     string // offer.json, bundle.yaml, join.json, session.json
	session bool   // a session goroutine runs
	join    bool   // a join runs
	leaving bool   // a leave or dissolve runs (haleave.go)

	now         func() time.Time
	env         func(out io.Writer, dry bool) *hapair.Env
	leave       func(ctx context.Context, e *hapair.Env, in hapair.LeaveInput) error
	dissolve    func(ctx context.Context, e *hapair.Env) error
	keygen      func(ctx context.Context, e *hapair.Env) (string, error)
	adopt       func(ctx context.Context, e *hapair.Env, in hapair.AdoptInput) error
	replace     func(ctx context.Context, e *hapair.Env, in hapair.ReplaceInput) error
	bundle      func(ctx context.Context, e *hapair.Env, out string) error
	joinNode    func(ctx context.Context, e *hapair.Env, b hapair.Bundle) error
	peerClient  func(base, fingerprint, code string) (*hajoin.Client, error)
	checkTarget func(a netip.Addr) error
	probe       func(ctx context.Context, t netip.AddrPort, timeout time.Duration) (hajoin.CertSummary, error)
	links       func() []hostLink
	// joinPoll is how often node a reads node b's progress; joinWait how long it follows the join at most.
	joinPoll, joinWait time.Duration
}

func newHAPairing(s *Server) *haPairing {
	return &haPairing{
		dir:      s.cfg.root(filepath.Join(filepath.Dir(hanode.Path), "ha", "pairing")),
		now:      time.Now,
		env:      newHAEnv,
		leave:    func(ctx context.Context, e *hapair.Env, in hapair.LeaveInput) error { return e.Leave(ctx, in) },
		dissolve: func(ctx context.Context, e *hapair.Env) error { return e.Dissolve(ctx) },
		keygen:   func(ctx context.Context, e *hapair.Env) (string, error) { return e.Keygen(ctx) },
		adopt:    func(ctx context.Context, e *hapair.Env, in hapair.AdoptInput) error { return e.Adopt(ctx, in) },
		replace: func(ctx context.Context, e *hapair.Env, in hapair.ReplaceInput) error {
			return e.ReplacePeer(ctx, in)
		},
		bundle: func(ctx context.Context, e *hapair.Env, out string) error { return e.MakeBundle(ctx, out) },
		joinNode: func(ctx context.Context, e *hapair.Env, b hapair.Bundle) error {
			return e.Join(ctx, hapair.JoinInput{Bundle: b})
		},
		peerClient: func(base, fingerprint, code string) (*hajoin.Client, error) {
			hc, err := hajoin.PinnedClient(fingerprint, 20*time.Second)
			if err != nil {
				return nil, err
			}
			snd, err := hajoin.NewSender(Spec.Product, code, fingerprint)
			if err != nil {
				return nil, err
			}
			return &hajoin.Client{Base: base, HTTP: hc, Sender: snd}, nil
		},
		checkTarget: s.haCheckTarget,
		probe:       hajoin.ProbeCertificate,
		links:       hostLinks,
		joinPoll:    2 * time.Second,
		joinWait:    time.Hour,
	}
}

// selfRestart holds back the engine's `systemctl restart easyagw-api.service`: the pairing runs inside this process,
// so restarting at once would kill it halfway. restartIfHeld does it when the run has ended and its result is saved.
type selfRestart struct {
	hapair.Runner
	held *atomic.Bool
}

func (r selfRestart) Run(ctx context.Context, name string, args ...string) (string, error) {
	if name == "systemctl" && len(args) == 2 && args[0] == "restart" && args[1] == hapair.APIUnit {
		r.held.Store(true)
		return "", nil
	}
	return r.Runner.Run(ctx, name, args...)
}

// runEnv is the environment of a real (not dry) run, with the restart of this API held back.
func (p *haPairing) runEnv(out io.Writer, held *atomic.Bool) *hapair.Env {
	e := p.env(out, false)
	e.Run = selfRestart{Runner: e.Run, held: held}
	return e
}

func (s *Server) restartIfHeld(held *atomic.Bool) {
	if !held.Load() {
		return
	}
	if _, err := s.sh(context.Background(), "systemctl", "restart", "--no-block", hapair.APIUnit); err != nil {
		s.log.Warn("ha pairing: restarting the API", "err", err)
	}
}

// ------------------------------------------------------------------ state files

func (p *haPairing) path(name string) string { return filepath.Join(p.dir, name) }

func (p *haPairing) load(name string, v any) (bool, error) {
	b, err := os.ReadFile(p.path(name))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, json.Unmarshal(b, v)
}

// write writes a state file 0600 in the 0700 pairing directory.
func (p *haPairing) write(name string, b []byte) error {
	if err := os.MkdirAll(p.dir, 0o700); err != nil {
		return err
	}
	return writeFile(p.path(name), b, 0o600)
}

func (p *haPairing) save(name string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return p.write(name, append(b, '\n'))
}

func (s *Server) pairRemove(name string) {
	if err := os.Remove(s.pair.path(name)); err != nil && !errors.Is(err, os.ErrNotExist) {
		s.log.Warn("ha pairing: removing "+name, "err", err)
	}
}

// ------------------------------------------------------------------ host

// hostLink is one of the host's interfaces with its IPv4 addresses.
type hostLink struct {
	Name      string
	Addresses []string
}

func hostLinks() []hostLink {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	out := []hostLink{}
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 {
			continue
		}
		l := hostLink{Name: i.Name}
		as, _ := i.Addrs()
		for _, a := range as {
			if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() {
				l.Addresses = append(l.Addresses, p.Addr().String())
			}
		}
		out = append(out, l)
	}
	return out
}

func linkNames(ls []hostLink) []string {
	out := make([]string, 0, len(ls))
	for _, l := range ls {
		out = append(out, l.Name)
	}
	return out
}

// linkOf is the interface that carries a ("" none).
func linkOf(ls []hostLink, a string) string {
	for _, l := range ls {
		if slices.Contains(l.Addresses, a) {
			return l.Name
		}
	}
	return ""
}

// haCheckTarget refuses an address a pairing must never connect to: this host's own, loopback and the like, and the
// gateway's floating address.
func (s *Server) haCheckTarget(a netip.Addr) error {
	var local []netip.Prefix
	if as, err := net.InterfaceAddrs(); err == nil {
		for _, x := range as {
			if p, err := netip.ParsePrefix(x.String()); err == nil {
				local = append(local, p)
			}
		}
	}
	var floating []netip.Addr
	add := func(f string) {
		if p, err := netip.ParsePrefix(f); err == nil {
			floating = append(floating, p.Addr())
		} else if x, err := netip.ParseAddr(f); err == nil {
			floating = append(floating, x)
		}
	}
	if st, _, err := s.haControl().ReadStatus(); err == nil {
		for _, f := range st.Routing.Floating {
			add(f)
		}
	}
	site, _ := s.readSite()
	add(site["TWAG_IP"])
	return hajoin.CheckTarget(a, local, floating)
}

// peerPort is the management API's port: both nodes of a pair serve on the same one.
func (s *Server) peerPort() uint16 {
	if _, p, err := net.SplitHostPort(s.cfg.Listen); err == nil {
		if n, err := strconv.ParseUint(p, 10, 16); err == nil && n > 0 {
			return uint16(n)
		}
	}
	return hapair.DefaultWebPort
}

// peerTarget reads and checks the other node's address: an IP address that is not refused, on the API's port.
func (s *Server) peerTarget(address string) (netip.AddrPort, error) {
	a, err := hajoin.ParseTarget(address)
	if err != nil {
		return netip.AddrPort{}, err
	}
	if err := s.pair.checkTarget(a); err != nil {
		return netip.AddrPort{}, err
	}
	return netip.AddrPortFrom(a, s.peerPort()), nil
}

// hostname is the site's NODE_NAME, else the host's name.
func hostname(site map[string]string) string {
	h, _ := os.Hostname()
	return orStr(site["NODE_NAME"], h)
}

// ------------------------------------------------------------------ what the operator reads

// haCheck is one pre-check of a session.
type haCheck struct {
	Name    string `json:"name"`
	OK      bool   `json:"ok"`
	Warning bool   `json:"warning"`
	Detail  string `json:"detail"`
}

// haSessionView is a session as the API answers it.
type haSessionView struct {
	Phase       string    `json:"phase"` // checked, running, failed, done
	Stage       string    `json:"stage"`
	PeerAddress string    `json:"peer_address"`
	Checks      []haCheck `json:"checks"`
	Error       string    `json:"error"`
}

// haOfferView is the answer of a new offer: the one time the code is shown.
type haOfferView struct {
	ID          string    `json:"id"`
	State       string    `json:"state"`
	Code        string    `json:"code"`
	Fingerprint string    `json:"fingerprint"`
	Expires     time.Time `json:"expires"`
}

// sessionFile is the session as kept on disk (0600: it holds the code until the session ends).
type sessionFile struct {
	View        haSessionView `json:"view"`
	Mode        string        `json:"mode"`
	Code        string        `json:"code,omitempty"`
	Base        string        `json:"base"`
	Fingerprint string        `json:"fingerprint"`
	Updated     time.Time     `json:"updated"`
	// what adopt and the bundle need
	Own      hapair.Identity  `json:"own"`
	Peer     hapair.Identity  `json:"peer"`
	Upstream netip.Addr       `json:"upstream"`
	Local    *hajoin.Progress `json:"local,omitempty"`
}

func (f *sessionFile) view(running bool) haSessionView {
	v := f.View
	if v.Phase == "running" && !running {
		v.Phase, v.Error = "failed", "interrupted: the API restarted while the pairing ran; retry it"
	}
	return v
}

func (p *haPairing) sessionFile() (*sessionFile, error) {
	var f sessionFile
	ok, err := p.load("session.json", &f)
	if err != nil || !ok {
		return nil, err
	}
	return &f, nil
}

// endedSince: a finished session whose pair a dissolve or a leave on this node has ended since; it no longer shows.
func (s *Server) endedSince(f *sessionFile) bool {
	if f.View.Phase != "done" {
		return false
	}
	as, err := hapair.ListArchives(s.cfg.HostRoot)
	if err != nil {
		return false
	}
	for _, a := range as {
		if (a.Kind == "dissolve" || a.Kind == "leave") && a.At.After(f.Updated) {
			return true
		}
	}
	return false
}

func (s *Server) haPairingGet(w http.ResponseWriter, _ *http.Request, _ *Owner) {
	s.pair.mu.Lock()
	defer s.pair.mu.Unlock()
	out := struct {
		Session *haSessionView `json:"session,omitempty"`
	}{}
	f, err := s.pair.sessionFile()
	if err != nil {
		s.fail(w, err)
		return
	}
	if f != nil && !s.endedSince(f) {
		v := f.view(s.pair.session)
		out.Session = &v
	}
	s.json(w, 200, out)
}

// ------------------------------------------------------------------ offer (joining side)

// offerFile is the offer as kept on disk (0600: it holds the code).
type offerFile struct {
	hajoin.Offer
	Management   string `json:"management"`
	WireGuardKey string `json:"wireguard_public_key"`
	Hostname     string `json:"hostname"`
}

func (p *haPairing) offer() (*offerFile, error) {
	var o offerFile
	ok, err := p.load("offer.json", &o)
	if err != nil || !ok {
		return nil, err
	}
	return &o, nil
}

// joinProgress is the join's progress; a "running" join that no goroutine runs was interrupted.
func (p *haPairing) joinProgress() *hajoin.Progress {
	var jp hajoin.Progress
	if ok, err := p.load("join.json", &jp); err != nil || !ok {
		return nil
	}
	if jp.State == hajoin.StateRunning && !p.join {
		jp.State, jp.Error = hajoin.StateFailed, "interrupted: the API restarted while the join ran; retry it from node a"
	}
	return &jp
}

func (s *Server) haOfferCreate(w http.ResponseWriter, r *http.Request, _ *Owner) {
	p := s.pair
	p.mu.Lock()
	defer p.mu.Unlock()
	if s.haControl().Paired() {
		s.problem(w, 409, "ha.paired", "this node is already part of a pair: it cannot join another")
		return
	}
	if p.join || p.leaving {
		s.problem(w, 409, "ha.busy", "a join or leave is running on this node")
		return
	}
	fp, err := s.certFingerprint()
	if err != nil {
		s.fail(w, err)
		return
	}
	pub, err := p.keygen(r.Context(), p.env(io.Discard, false))
	if err != nil {
		s.fail(w, fmt.Errorf("this node's WireGuard key: %w", err))
		return
	}
	o, err := hajoin.NewOffer(Spec.Product, fp, p.now())
	if err != nil {
		s.fail(w, err)
		return
	}
	site, _ := s.readSite()
	f := &offerFile{Offer: *o, Management: site["MGMT_IP"], WireGuardKey: pub, Hostname: hostname(site)}
	if err := p.save("offer.json", f); err != nil {
		s.fail(w, err)
		return
	}
	s.pairRemove("join.json")
	s.pairRemove("bundle.yaml")
	s.audit.Write(AuditEntry{Action: "ha.pairing.offer", Target: f.ID, Result: "ok", Remote: clientIP(r)})
	s.json(w, 200, haOfferView{ID: f.ID, State: f.State(p.now()), Code: f.Code, Fingerprint: f.Fingerprint, Expires: f.Expires})
}

func (s *Server) haOfferCancel(w http.ResponseWriter, r *http.Request, _ *Owner) {
	s.pair.mu.Lock()
	defer s.pair.mu.Unlock()
	if s.pair.join {
		s.problem(w, 409, "ha.busy", "the join is running: it cannot be cancelled here")
		return
	}
	s.pairRemove("offer.json")
	s.pairRemove("bundle.yaml")
	s.audit.Write(AuditEntry{Action: "ha.pairing.offer.cancel", Result: "ok", Remote: clientIP(r)})
	w.WriteHeader(http.StatusNoContent)
}

// ------------------------------------------------------------------ peer endpoints (code-authenticated)

// peerErr answers a peer message's error with the protocol's status.
func (s *Server) peerErr(w http.ResponseWriter, err error) {
	s.problem(w, hajoin.Status(err), "ha.pairing.peer", err.Error())
}

func (s *Server) peerDecode(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(v); err != nil {
		s.peerErr(w, hajoin.ErrMalformed)
		return false
	}
	return true
}

// openOffer reads the offer (s.pair.mu held), answering "no offer" itself.
func (s *Server) openOffer(w http.ResponseWriter) *offerFile {
	o, err := s.pair.offer()
	if err != nil || o == nil {
		s.peerErr(w, hajoin.ErrNoOffer)
		return nil
	}
	return o
}

func (s *Server) haPeerHello(w http.ResponseWriter, r *http.Request) {
	var h hajoin.Hello
	if !s.peerDecode(w, r, &h) {
		return
	}
	p := s.pair
	p.mu.Lock()
	defer p.mu.Unlock()
	o := s.openOffer(w)
	if o == nil {
		return
	}
	self := hajoin.NodeInfo{Product: Spec.Product, Version: Version, Hostname: o.Hostname, Management: o.Management,
		Interfaces: linkNames(p.links()), WireGuardKey: o.WireGuardKey}
	rep, err := o.AcceptHello(h, self, p.now())
	// saved whatever the result: failures and nonces count
	if serr := p.save("offer.json", o); serr != nil {
		s.fail(w, serr)
		return
	}
	if err != nil {
		s.log.Warn("ha pairing: hello refused", "from", clientIP(r), "err", err, "failures", o.Failures)
		s.peerErr(w, err)
		return
	}
	s.log.Info("ha pairing: node a proved the join code", "from", h.From.Management, "host", h.From.Hostname)
	s.json(w, 200, rep)
}

func (s *Server) haPeerBundle(w http.ResponseWriter, r *http.Request) {
	var m hajoin.BundleMsg
	if !s.peerDecode(w, r, &m) {
		return
	}
	p := s.pair
	p.mu.Lock()
	defer p.mu.Unlock()
	o := s.openOffer(w)
	if o == nil {
		return
	}
	plain, rep, err := o.AcceptBundle(m, p.now())
	if err == nil {
		if err = s.checkBundle(o, plain); err != nil {
			// The code stays usable: node a can send a good bundle.
			o.Accepted = time.Time{}
		}
	}
	clear(plain)
	if serr := p.save("offer.json", o); serr != nil {
		s.fail(w, serr)
		return
	}
	if err != nil {
		s.log.Warn("ha pairing: bundle refused", "from", clientIP(r), "err", err, "failures", o.Failures)
		s.peerErr(w, err)
		return
	}
	s.audit.Write(AuditEntry{Action: "ha.pairing.bundle", Target: o.ID, Result: "ok", Remote: clientIP(r)})
	s.startJoin()
	s.json(w, 200, rep)
}

// checkBundle writes the opened bundle (0600) and checks it is for this node; on a failure nothing stays.
func (s *Server) checkBundle(o *offerFile, plain []byte) error {
	if err := s.pair.write("bundle.yaml", plain); err != nil {
		return err
	}
	b, err := hapair.LoadBundle(s.pair.path("bundle.yaml"))
	if err == nil && b.B.WireGuardKey != o.WireGuardKey {
		err = errors.New("the bundle is for another node (WireGuard key): make it again with this node's key")
	}
	if err != nil {
		s.pairRemove("bundle.yaml")
		return fmt.Errorf("%w: %v", hajoin.ErrMalformed, err)
	}
	return nil
}

// startJoin runs the join on the stored bundle in the background (s.pair.mu held).
func (s *Server) startJoin() {
	p := s.pair
	if p.join {
		return
	}
	p.join = true
	rec := hajoin.NewRecorder("join", hapair.JoinSteps, false, p.now)
	rec.OnChange = func(pr hajoin.Progress) {
		p.mu.Lock()
		defer p.mu.Unlock()
		// a change reported late must not replace the saved end of the join
		if !p.join {
			return
		}
		if err := p.save("join.json", pr); err != nil {
			s.log.Warn("ha pairing: saving the join progress", "err", err)
		}
	}
	_ = p.save("join.json", rec.Snapshot())
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Minute)
		defer cancel()
		var held atomic.Bool
		err := func() error {
			b, err := hapair.LoadBundle(p.path("bundle.yaml"))
			if err != nil {
				return err
			}
			return p.joinNode(ctx, p.runEnv(rec, &held), b)
		}()
		pr := rec.Finish(err)
		p.mu.Lock()
		p.join = false
		_ = p.save("join.json", pr)
		if err != nil {
			s.audit.Write(AuditEntry{Action: "ha.pairing.join", Result: "failed", Detail: map[string]any{"error": err.Error()}})
			s.log.Error("ha pairing: the join failed; node a can retry it", "err", err)
		} else {
			// Done: the bundle and the code go.
			s.pairRemove("bundle.yaml")
			s.pairRemove("offer.json")
			s.audit.Write(AuditEntry{Action: "ha.pairing.join", Result: "ok"})
		}
		p.mu.Unlock()
		s.restartIfHeld(&held)
	}()
}

func (s *Server) haPeerRetry(w http.ResponseWriter, r *http.Request) {
	var rt hajoin.Retry
	if !s.peerDecode(w, r, &rt) {
		return
	}
	p := s.pair
	p.mu.Lock()
	defer p.mu.Unlock()
	o := s.openOffer(w)
	if o == nil {
		return
	}
	err := o.AcceptRetry(rt, p.now())
	if serr := p.save("offer.json", o); serr != nil {
		s.fail(w, serr)
		return
	}
	if err != nil {
		s.peerErr(w, err)
		return
	}
	if !p.join {
		if _, err := os.Stat(p.path("bundle.yaml")); err != nil {
			s.peerErr(w, fmt.Errorf("%w: this node holds no bundle (the join finished)", hajoin.ErrUsed))
			return
		}
		s.log.Info("ha pairing: node a asked to retry the join")
		s.startJoin()
	}
	s.json(w, 200, struct{}{})
}

// haJoinProgress is public: node a reads it without a token, and it holds no secret.
func (s *Server) haJoinProgress(w http.ResponseWriter, _ *http.Request) {
	s.pair.mu.Lock()
	defer s.pair.mu.Unlock()
	jp := s.pair.joinProgress()
	if jp == nil {
		jp = &hajoin.Progress{Kind: "join", State: hajoin.StateIdle, Steps: []hajoin.Step{}}
	}
	s.json(w, 200, jp)
}

// haPeerCert is the bounded certificate probe: a checked IP address, the API's port, a TLS handshake only.
func (s *Server) haPeerCert(w http.ResponseWriter, r *http.Request, _ *Owner) {
	t, err := s.peerTarget(r.URL.Query().Get("address"))
	if err != nil {
		s.problem(w, 400, "ha.pairing.target", err.Error())
		return
	}
	cs, err := s.pair.probe(r.Context(), t, hajoin.ProbeTimeout)
	if err != nil {
		s.problem(w, 502, "ha.pairing.probe", t.String()+": "+err.Error())
		return
	}
	s.json(w, 200, map[string]any{"target": t.String(), "fingerprint": cs.Fingerprint, "subject": cs.Subject})
}

// ------------------------------------------------------------------ session (making side)

// haIdentity is one node as the session request names it (other fields, such as the WireGuard key, come from the
// node itself).
type haIdentity struct {
	ID         string `json:"id"`
	Hostname   string `json:"hostname"`
	Management string `json:"management"`
	Transit    string `json:"transit"`
	Loopback   string `json:"loopback"`
	Link       string `json:"link"`
}

type haPairRequest struct {
	Mode        string     `json:"mode"` // pair or replace
	PeerAddress string     `json:"peer_address"`
	Fingerprint string     `json:"fingerprint"`
	Code        string     `json:"code"`
	UpstreamRID string     `json:"upstream_rid"`
	Own         haIdentity `json:"own"`
	Peer        haIdentity `json:"peer"`
}

// problemErr is an error with its HTTP status.
type problemErr struct {
	status int
	err    error
}

func sessionSteps(mode string) []string {
	steps := hapair.AdoptSteps
	if mode == "replace" {
		steps = hapair.ReplaceSteps
	}
	return append(slices.Clone(steps), stepBundle, stepSend, stepJoin)
}

func (s *Server) haSessionStart(w http.ResponseWriter, r *http.Request, _ *Owner) {
	var req haPairRequest
	if !s.decode(w, r, &req) {
		return
	}
	p := s.pair
	p.mu.Lock()
	running := p.session
	p.mu.Unlock()
	if running {
		s.problem(w, 409, "ha.busy", "a pairing is running")
		return
	}
	f, perr := s.newSession(r.Context(), req)
	if perr != nil {
		s.problem(w, perr.status, "ha.pairing.session", perr.err.Error())
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.session || p.leaving {
		s.problem(w, 409, "ha.busy", "a pairing or leave is running")
		return
	}
	if err := p.save("session.json", f); err != nil {
		s.fail(w, err)
		return
	}
	s.audit.Write(AuditEntry{Action: "ha.pairing.session", Target: f.View.PeerAddress, Result: "ok", Remote: clientIP(r), Detail: map[string]any{"mode": f.Mode}})
	s.json(w, 200, f.view(false))
}

// newSession greets the joining node and runs the pre-checks and the dry run. It changes nothing.
func (s *Server) newSession(ctx context.Context, req haPairRequest) (*sessionFile, *problemErr) {
	p := s.pair
	bad := func(status int, err error) (*sessionFile, *problemErr) { return nil, &problemErr{status, err} }
	if req.Mode == "" {
		req.Mode = "pair"
	}
	if req.Mode != "pair" && req.Mode != "replace" {
		return bad(400, errors.New("mode: pair or replace"))
	}
	if _, err := hajoin.NormCode(req.Code); err != nil {
		return bad(400, fmt.Errorf("join code: %w", err))
	}
	fp, err := hajoin.NormFingerprint(req.Fingerprint)
	if err != nil {
		return bad(400, fmt.Errorf("fingerprint: %w", err))
	}
	target, err := s.peerTarget(req.PeerAddress)
	if err != nil {
		return bad(400, err)
	}
	base := hajoin.TargetBase(target.Addr(), target.Port())
	n, err := hanode.LoadOrNil(s.cfg.root(hanode.Path))
	if err != nil {
		return bad(500, err)
	}
	site, _ := s.readSite()
	links := p.links()
	f := &sessionFile{Code: req.Code, Base: base, Mode: req.Mode, Fingerprint: fp, Updated: p.now().UTC(),
		View: haSessionView{Phase: "checked", PeerAddress: req.PeerAddress, Checks: []haCheck{}}}
	v := &f.View
	check := func(name string, ok bool, detail string) {
		v.Checks = append(v.Checks, haCheck{Name: name, OK: ok, Detail: detail})
	}
	warn := func(name string, ok bool, detail string) {
		v.Checks = append(v.Checks, haCheck{Name: name, OK: ok, Warning: !ok, Detail: detail})
	}

	switch req.Mode {
	case "pair":
		if n != nil {
			return bad(409, errors.New("this node is already part of a pair"))
		}
		var errs []string
		addr := func(what, v string) netip.Addr {
			a, err := netip.ParseAddr(strings.TrimSpace(v))
			if err != nil || !a.Is4() {
				errs = append(errs, what+": an IPv4 address is required")
			}
			return a
		}
		// this node's own values: the request's, else the site file's
		o := req.Own
		f.Own = hapair.Identity{ID: hanode.A, Hostname: orStr(o.Hostname, hostname(site)),
			Management: addr("own.management", orStr(o.Management, site["MGMT_IP"])),
			Transit:    addr("own.transit", orStr(o.Transit, site["TRANSIT_IP"])),
			Loopback:   addr("own.loopback", orStr(o.Loopback, site["NODE_LOOPBACK"])),
			Link:       addr("own.link", o.Link)}
		f.Peer = hapair.Identity{ID: hanode.B, Hostname: req.Peer.Hostname,
			Management: addr("peer.management", req.Peer.Management), Transit: addr("peer.transit", req.Peer.Transit),
			Loopback: addr("peer.loopback", req.Peer.Loopback), Link: addr("peer.link", req.Peer.Link)}
		f.Upstream = addr("upstream_rid", req.UpstreamRID)
		if len(errs) > 0 {
			return bad(400, errors.New(strings.Join(errs, "; ")))
		}
	case "replace":
		if n == nil {
			return bad(409, errors.New("this node is not part of a pair: make a pair instead"))
		}
		f.Own, f.Peer = hapair.Identities(*n, "")
		f.Upstream = n.UpstreamRID
	}

	c, err := p.peerClient(base, fp, req.Code)
	if err != nil {
		return bad(400, err)
	}
	rep, err := c.Hello(ctx, hajoin.NodeInfo{Product: Spec.Product, Version: Version, Hostname: f.Own.Hostname, Management: f.Own.Management.String()})
	if err != nil {
		return bad(502, fmt.Errorf("the joining node %s: %w", base, err))
	}
	check("The joining node has the confirmed certificate and the join code", true, rep.Node.Hostname+" at "+base)
	check("Same product and version", rep.Node.Product == Spec.Product && rep.Node.Version == Version,
		fmt.Sprintf("this node %s %s, the joining node %s %s", Spec.Product, Version, rep.Node.Product, rep.Node.Version))
	if _, err := hapair.ParseWireGuardKey(rep.Node.WireGuardKey); err != nil {
		check("The joining node's WireGuard key", false, err.Error())
	} else {
		check("The joining node's WireGuard key", true, rep.Node.WireGuardKey)
	}
	transitIf := linkOf(links, f.Own.Transit.String())
	check("This node carries its transit address", transitIf != "", f.Own.Transit.String()+" on "+orStr(transitIf, "-"))
	if transitIf != "" {
		check("The joining node has the transit interface", slices.Contains(rep.Node.Interfaces, transitIf),
			fmt.Sprintf("%s (the pair uses the same interface names on both nodes; the joining node has %s)", transitIf, strings.Join(rep.Node.Interfaces, ", ")))
	}
	warn("The joining node's management address", rep.Node.Management == "" || rep.Node.Management == f.Peer.Management.String(),
		fmt.Sprintf("its site file says %q; the pair records %s", rep.Node.Management, f.Peer.Management))
	f.Peer.WireGuardKey, f.Peer.Hostname = rep.Node.WireGuardKey, rep.Node.Hostname

	// The dry run: exactly the steps the confirmation runs.
	rec := hajoin.NewRecorder(req.Mode, sessionSteps(req.Mode), true, p.now)
	env := p.env(rec, true)
	if req.Mode == "pair" {
		err = p.adopt(ctx, env, f.adoptInput())
	} else {
		err = p.replace(ctx, env, f.replaceInput())
	}
	plan := rec.Finish(err)
	f.Local = &plan
	detail := ""
	if err != nil {
		detail = err.Error()
	}
	check("Dry run of every step", err == nil, detail)
	return f, nil
}

func (f *sessionFile) adoptInput() hapair.AdoptInput {
	return hapair.AdoptInput{Own: f.Own, Peer: f.Peer, Upstream: f.Upstream}
}

func (f *sessionFile) replaceInput() hapair.ReplaceInput {
	return hapair.ReplaceInput{PeerWireGuardKey: f.Peer.WireGuardKey, PeerHostname: f.Peer.Hostname}
}

// blocking reports the first failed check that is not a warning.
func blocking(cs []haCheck) string {
	for _, c := range cs {
		if !c.OK && !c.Warning {
			return c.Name + ": " + c.Detail
		}
	}
	return ""
}

func (s *Server) haSessionConfirm(w http.ResponseWriter, r *http.Request, _ *Owner) {
	s.resumeSession(w, r, "checked", "ha.pairing.confirm")
}

func (s *Server) haSessionRetry(w http.ResponseWriter, r *http.Request, _ *Owner) {
	s.resumeSession(w, r, "failed", "ha.pairing.retry")
}

// resumeSession starts the session's goroutine from the phase want.
func (s *Server) resumeSession(w http.ResponseWriter, r *http.Request, want, action string) {
	p := s.pair
	p.mu.Lock()
	defer p.mu.Unlock()
	conflict := func(msg string) { s.problem(w, 409, "ha.pairing.session", msg) }
	if p.session {
		conflict("the pairing is running")
		return
	}
	f, err := p.sessionFile()
	if err != nil || f == nil {
		s.problem(w, 404, "ha.pairing.none", "no pairing session: start one")
		return
	}
	v := f.view(false)
	if v.Phase != want {
		conflict(fmt.Sprintf("the session is %s, not %s", v.Phase, want))
		return
	}
	if b := blocking(v.Checks); b != "" {
		conflict("a pre-check failed: " + b)
		return
	}
	if f.Code == "" {
		conflict("the session no longer holds the join code: start a new one")
		return
	}
	if v.Stage == "" {
		v.Stage = "adopt"
		if f.Mode == "replace" {
			v.Stage = "replace"
		}
		f.Local = nil // the dry run's plan
	}
	v.Phase, v.Error = "running", ""
	f.View, f.Updated = v, p.now().UTC()
	if err := p.save("session.json", f); err != nil {
		s.fail(w, err)
		return
	}
	p.session = true
	s.audit.Write(AuditEntry{Action: action, Target: v.PeerAddress, Result: "ok", Remote: clientIP(r)})
	s.json(w, 200, v)
	go s.runSession(f)
}

func (s *Server) haSessionCancel(w http.ResponseWriter, r *http.Request, _ *Owner) {
	s.pair.mu.Lock()
	defer s.pair.mu.Unlock()
	if s.pair.session {
		s.problem(w, 409, "ha.busy", "the pairing is running: wait until it ends or fails")
		return
	}
	s.pairRemove("session.json")
	s.audit.Write(AuditEntry{Action: "ha.pairing.cancel", Result: "ok", Remote: clientIP(r)})
	w.WriteHeader(http.StatusNoContent)
}

// runSession runs the session from its stage to the end.
func (s *Server) runSession(f *sessionFile) {
	p := s.pair
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
	defer cancel()
	var held atomic.Bool
	defer s.restartIfHeld(&held)
	rec := hajoin.NewRecorder(f.Mode, sessionSteps(f.Mode), false, p.now)
	allowRetry := f.View.Stage == "join"
	if f.Local != nil && f.View.Stage != "adopt" && f.View.Stage != "replace" {
		// Resumed past adopt (or replace): keep the steps that do not run again (bundle and send always run again,
		// with the join).
		again := map[string]bool{stepBundle: true, stepSend: true, stepJoin: true}
		if f.View.Stage == "join" {
			again = map[string]bool{stepJoin: true}
		}
		for _, st := range f.Local.Steps {
			if st.State == "done" && !again[st.Name] {
				_, _ = fmt.Fprintf(rec, "Step +: %s\n", st.Name)
				for _, n := range st.Notes {
					_, _ = fmt.Fprintf(rec, "  - %s\n", n)
				}
			}
		}
	}
	// end saves the session's outcome (p.mu taken here).
	end := func(phase, stage string, err error) {
		pr := rec.Finish(err)
		p.mu.Lock()
		defer p.mu.Unlock()
		f.Local = &pr
		f.View.Phase, f.View.Stage, f.Updated = phase, stage, p.now().UTC()
		entry := AuditEntry{Action: "ha.pairing", Target: f.View.PeerAddress, Result: "ok"}
		if err != nil {
			f.View.Error = err.Error()
			entry.Result, entry.Detail = "failed", map[string]any{"stage": stage, "error": err.Error()}
			s.log.Error("ha pairing: failed", "stage", stage, "err", err)
		} else {
			f.Code = "" // the code has served
		}
		if serr := p.save("session.json", f); serr != nil {
			s.log.Warn("ha pairing: saving the session", "err", serr)
		}
		p.session = false
		s.audit.Write(entry)
	}
	enter := func(stage string) {
		lp := rec.Snapshot()
		p.mu.Lock()
		defer p.mu.Unlock()
		f.Local, f.View.Stage, f.Updated = &lp, stage, p.now().UTC()
		if err := p.save("session.json", f); err != nil {
			s.log.Warn("ha pairing: saving the session", "err", err)
		}
	}
	c, err := p.peerClient(f.Base, f.Fingerprint, f.Code)
	if err != nil {
		end("failed", f.View.Stage, err)
		return
	}
	stage := f.View.Stage
	var bundle []byte
	defer func() { clear(bundle) }()
	for stage != "done" {
		enter(stage)
		var err error
		next := "done"
		switch stage {
		case "adopt":
			next, err = "bundle", p.adopt(ctx, p.runEnv(rec, &held), f.adoptInput())
		case "replace":
			next, err = "bundle", p.replace(ctx, p.runEnv(rec, &held), f.replaceInput())
		case "bundle":
			_, _ = fmt.Fprintf(rec, "Step +: %s\n", stepBundle)
			next = "send"
			if bundle, err = p.makeBundle(ctx); err == nil {
				_, _ = fmt.Fprintf(rec, "  - made the bundle for node %s (%d bytes; secrets inside, not shown)\n", f.Peer.ID, len(bundle))
			}
		case "send":
			if bundle == nil {
				stage = "bundle"
				continue
			}
			_, _ = fmt.Fprintf(rec, "Step +: %s\n", stepSend)
			next, err = "join", sendBundle(ctx, c, f, bundle)
			clear(bundle)
			bundle = nil
			if err == nil {
				_, _ = fmt.Fprintf(rec, "  - the joining node accepted the bundle and started its join\n")
			}
		case "join":
			_, _ = fmt.Fprintf(rec, "Step +: %s\n", stepJoin)
			err = s.followJoin(ctx, c, rec, allowRetry)
		default:
			err = fmt.Errorf("unknown stage %q", stage)
		}
		if err != nil {
			_, _ = fmt.Fprintf(rec, "  FAILED: %v\n", err)
			end("failed", stage, err)
			return
		}
		stage = next
	}
	end("done", "", nil)
}

// makeBundle makes the bundle through a temporary 0600 file under the pairing directory and returns its content; the
// file is removed.
func (p *haPairing) makeBundle(ctx context.Context) ([]byte, error) {
	if err := os.MkdirAll(p.dir, 0o700); err != nil {
		return nil, err
	}
	tmp := p.path("bundle-out.yaml")
	defer func() { _ = os.Remove(tmp) }()
	if err := p.bundle(ctx, p.env(io.Discard, false), tmp); err != nil {
		return nil, err
	}
	return os.ReadFile(tmp)
}

// sendBundle greets the joining node for a fresh server nonce and sends the sealed bundle. A node that already
// accepted it (the answer was lost) counts as sent.
func sendBundle(ctx context.Context, c *hajoin.Client, f *sessionFile, bundle []byte) error {
	rep, err := c.Hello(ctx, hajoin.NodeInfo{Product: Spec.Product, Version: Version, Hostname: f.Own.Hostname, Management: f.Own.Management.String()})
	var pe *hajoin.PeerError
	if errors.As(err, &pe) && pe.Status == http.StatusConflict {
		return nil // used: the bundle got there
	}
	if err != nil {
		return err
	}
	if rep.Node.WireGuardKey != f.Peer.WireGuardKey {
		return errors.New("the joining node's WireGuard key changed since the pre-checks: start again")
	}
	_, err = c.SendBundle(ctx, rep.ServerNonce, bundle)
	return err
}

// followJoin reads the joining node's progress until its join is done. Its API may restart during the join: read
// errors are tolerated for a while. A failed join is retried once per resume.
func (s *Server) followJoin(ctx context.Context, c *hajoin.Client, rec *hajoin.Recorder, allowRetry bool) error {
	p := s.pair
	retried := !allowRetry
	deadline := p.now().Add(p.joinWait)
	lastOK := p.now()
	for {
		pr, err := c.Progress(ctx)
		if err == nil {
			lastOK = p.now()
			switch pr.State {
			case hajoin.StateDone:
				_, _ = fmt.Fprintf(rec, "  - the joining node is the standby now\n")
				return nil
			case hajoin.StateFailed:
				if retried {
					return fmt.Errorf("the joining node's join failed: %s", pr.Error)
				}
				retried = true
				if err := c.Retry(ctx); err != nil {
					return fmt.Errorf("asking the joining node to retry its join: %w", err)
				}
				_, _ = fmt.Fprintf(rec, "  - asked the joining node to run its join again\n")
			}
		} else if errors.Is(err, hajoin.ErrFingerprint) {
			return err
		} else if p.now().Sub(lastOK) > 5*time.Minute {
			return fmt.Errorf("the joining node has not answered for 5 minutes: %w", err)
		}
		if p.now().After(deadline) {
			return errors.New("the join did not finish within an hour")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(p.joinPoll):
		}
	}
}
