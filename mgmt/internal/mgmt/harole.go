package mgmt

// The public read-only role, GET /ha/role on plain HTTP (default the node's
// management address, TCP 7846). It is the same shape the ePDG's easycore-ha
// serves (EasyCore-HA cmd/easycore-ha/role.go), so the packet core and
// EasyManager poll this gateway pair for their cluster diagram exactly as they
// poll the ePDG. It carries nothing secret (no keys, no MACs) and changes
// nothing, so it needs no owner token; it is a different thing from the
// authenticated management role (GET /api/v1/ha/role, haRole), which the
// peer's "ha leave" reads over the management path.
//
// How a reader paints a node is the reader's business: a standby's idle TWAG
// data plane is healthy HA, not a fault, so a reader keys a node's fault on its
// role, not on this node's health alone (see EasyManager's agwmodel).

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/ha"
	"github.com/Easy5GCore/EasyCore-HA/hanode"

	"github.com/Easy5GCore/EasyAGW/mgmt/internal/hanet"
)

// rolePort is the default TCP port of the public read-only role (heartbeats
// use UDP 7843, the file sync TCP 7844/7845), shared with the other products.
const rolePort = 7846

// roleHeard is how recent a heartbeat must be for its path to count as up.
const roleHeard = 5 * time.Second

// roleNode is one node of the pair as the role reports it.
type roleNode struct {
	Node       string `json:"node"`
	Hostname   string `json:"hostname"`
	Role       string `json:"role"`
	Management string `json:"management"`
	Transit    string `json:"transit"`
	Loopback   string `json:"loopback"`
	Link       string `json:"link"`
}

// rolePeer is the peer as this node sees it.
type rolePeer struct {
	roleNode
	Lost          bool    `json:"lost"`
	SilentSeconds float64 `json:"silent_seconds"`
}

// roleHealth is the pair's own links as this node hears its peer.
type roleHealth struct {
	LinkUp      bool       `json:"link_up"`      // the pair link (WireGuard ha0) carries heartbeats
	HeartbeatUp bool       `json:"heartbeat_up"` // the peer is heard on either path
	LastPulse   *time.Time `json:"last_pulse,omitempty"`
}

// roleInfo is GET /ha/role: who this node is, its role and the pair's floating
// set, for the cluster view of the other appliances.
type roleInfo struct {
	Product     string    `json:"product"`
	Version     string    `json:"version"`
	Paired      bool      `json:"paired"`
	Term        uint64    `json:"term"`
	Maintenance bool      `json:"maintenance"`
	Healthy     bool      `json:"healthy"`
	Detail      string    `json:"detail,omitempty"`
	Eligible    bool      `json:"eligible"`
	NotEligible string    `json:"not_eligible,omitempty"`
	Alerts      int       `json:"alerts"`
	Floating    []string  `json:"floating"`
	Updated     time.Time `json:"updated"`
	roleNode
	Peer   rolePeer   `json:"peer"`
	Health roleHealth `json:"health"`
}

// laterTime is the more recent of two times.
func laterTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// roleOf builds the answer from the controller's status (the paired, fresh case).
func roleOf(st ha.Status, node hanode.Node, floating []string, now time.Time) roleInfo {
	silent := 0.0
	heard := func(t time.Time) bool { return !t.IsZero() && now.Sub(t) < roleHeard }
	health := roleHealth{LinkUp: heard(st.Peer.SeenLink), HeartbeatUp: !st.Peer.Lost && heard(laterTime(st.Peer.SeenLink, st.Peer.SeenMgmt))}
	if seen := laterTime(st.Peer.SeenLink, st.Peer.SeenMgmt); !seen.IsZero() {
		silent = now.Sub(seen).Round(100 * time.Millisecond).Seconds()
		at := seen.UTC()
		health.LastPulse = &at
	}
	if floating == nil {
		floating = []string{}
	}
	return roleInfo{
		Product: "agw", Version: Version, Paired: true, Term: st.Term, Maintenance: st.Maintenance,
		Healthy: st.Health.OK, Detail: st.Health.Detail, Eligible: st.Eligible, NotEligible: st.NotEligible, Alerts: len(st.Alerts), Floating: floating, Updated: st.Updated,
		roleNode: roleNode{Node: string(node.ID), Hostname: node.Hostname, Role: string(st.Role),
			Management: addrText(node.Management), Transit: addrText(node.Transit), Loopback: addrText(node.Loopback), Link: addrText(node.Link)},
		Peer: rolePeer{roleNode: roleNode{Node: string(node.Peer.ID), Hostname: node.Peer.Hostname, Role: string(st.Peer.Role),
			Management: addrText(node.Peer.Management), Transit: addrText(node.Peer.Transit), Loopback: addrText(node.Peer.Loopback), Link: addrText(node.Peer.Link)},
			Lost: st.Peer.Lost, SilentSeconds: silent},
		Health: health,
	}
}

// buildRole is the current answer: the paired/fresh status when the controller
// answers; a single (unpaired) node otherwise, and a paired node whose
// controller is silent reported paired with no role so a half-made pair shows.
func (s *Server) buildRole(ctx context.Context) roleInfo {
	c := s.haControl()
	site, _ := s.readSite()
	floating := []string{}
	if ip := site["TWAG_IP"]; ip != "" {
		floating = []string{ip}
	}
	now := time.Now()
	if !c.Paired() {
		host, _ := os.Hostname()
		return roleInfo{Product: "agw", Version: Version, Paired: false, Healthy: true, Floating: floating, Updated: now.UTC(),
			roleNode: roleNode{Hostname: host, Role: "active", Management: s.listenHost()}}
	}
	node, _ := hanode.Load(s.cfg.root(hanode.Path))
	st, stale, err := c.Status(ctx)
	if err != nil || stale {
		ri := roleInfo{Product: "agw", Version: Version, Paired: true, Floating: floating, Updated: now.UTC(),
			roleNode: roleNode{Node: string(node.ID), Hostname: node.Hostname,
				Management: addrText(node.Management), Transit: addrText(node.Transit), Loopback: addrText(node.Loopback), Link: addrText(node.Link)},
			Peer: rolePeer{roleNode: roleNode{Node: string(node.Peer.ID), Hostname: node.Peer.Hostname,
				Management: addrText(node.Peer.Management), Transit: addrText(node.Peer.Transit), Loopback: addrText(node.Peer.Loopback), Link: addrText(node.Peer.Link)}}}
		ri.Detail = "the HA controller does not answer on this node"
		if err != nil {
			ri.Detail = err.Error()
		}
		return ri
	}
	return roleOf(st, node, floating, now)
}

// listenHost is the host part of the management listen address, for the
// single-node role's own management field (the pair fills it from node.yaml).
func (s *Server) listenHost() string {
	if h, _, err := net.SplitHostPort(s.cfg.Listen); err == nil {
		return h
	}
	return ""
}

// roleListenAddr is where the public role answers: the configured value, or the
// node's management address on rolePort; "" when turned off or unknown.
func (s *Server) roleListenAddr() string {
	rl := ""
	if cfg, err := hanet.LoadConfig(s.cfg.root(hanet.DefaultConfigPath)); err == nil {
		rl = cfg.RoleListen
	}
	switch rl {
	case "off":
		return ""
	case "":
		if n, err := hanode.Load(s.cfg.root(hanode.Path)); err == nil && n.Management.IsValid() {
			return net.JoinHostPort(n.Management.String(), strconv.Itoa(rolePort))
		}
		if h := s.listenHost(); h != "" {
			return net.JoinHostPort(h, strconv.Itoa(rolePort))
		}
		return ""
	default:
		return rl
	}
}

// roleHandler answers GET /ha/role (and HEAD); anything else is 405.
func (s *Server) roleHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/ha/role", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(s.buildRole(r.Context()))
	})
	return mux
}

// serveRole runs the public role server until ctx ends. A failure to listen is
// logged, never fatal: the pair works without it, and the management address
// may not be up yet at boot, so it retries.
func (s *Server) serveRole(ctx context.Context) {
	listen := s.roleListenAddr()
	if listen == "" {
		return
	}
	srv := &http.Server{Addr: listen, Handler: s.roleHandler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	s.log.Info("serving the public role", "listen", listen, "path", "/ha/role")
	for ctx.Err() == nil {
		err := srv.ListenAndServe()
		if errors.Is(err, http.ErrServerClosed) || ctx.Err() != nil {
			return
		}
		s.log.Warn("the public role cannot listen; retrying", "listen", listen, "err", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(10 * time.Second):
		}
	}
}
