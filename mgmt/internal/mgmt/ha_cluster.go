package mgmt

// GET /api/v1/ha/cluster: the whole stack's cluster model, so the gateway's
// own web UI draws the same live diagram the core, EasyIMS, EasyDNS and
// EasyManager draw. The core builds the authoritative model (it already lists
// this gateway's pair, from the nodes' public role); this gateway reads it
// over the stored core source (clustersource.go / coresource) and overlays
// its own pair from its HA controller, fresher than the core's poll. With no
// source set, or the core unreachable, it serves its own pair and the rest
// Not Known.

import (
	"context"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/hanode"

	"github.com/Easy5GCore/EasyAGW/mgmt/internal/cluster"
	"github.com/Easy5GCore/EasyAGW/mgmt/internal/coresource"
)

// the core model is cached briefly: the web polls /ha/cluster every few
// seconds and the gateway should not read the core on every poll.
const coreCacheFor = 3 * time.Second

var (
	coreCacheMu  sync.Mutex
	coreCacheAt  time.Time
	coreCacheVal *cluster.Model
)

func (s *Server) invalidateCoreCache() {
	coreCacheMu.Lock()
	coreCacheVal = nil
	coreCacheMu.Unlock()
}

func (s *Server) coreModel(ctx context.Context, cfg coresource.Config) (*cluster.Model, error) {
	coreCacheMu.Lock()
	if coreCacheVal != nil && time.Since(coreCacheAt) < coreCacheFor {
		m := coreCacheVal
		coreCacheMu.Unlock()
		return m, nil
	}
	coreCacheMu.Unlock()
	m, err := coresource.Fetch(ctx, cfg)
	if err != nil {
		return nil, err
	}
	coreCacheMu.Lock()
	coreCacheVal, coreCacheAt = m, time.Now()
	coreCacheMu.Unlock()
	return m, nil
}

// buildLocalAGW is this gateway pair as its own HA controller sees it.
func (s *Server) buildLocalAGW(ctx context.Context) cluster.Local {
	c := s.haControl()
	site, _ := s.readSite()
	present, _ := s.floatingState(ctx, site)["present"].(bool)
	l := cluster.Local{Now: time.Now(), Floating: site["TWAG_IP"], FloatingPresent: present, Self: "a"}
	if !c.Paired() {
		host, _ := os.Hostname()
		l.Nodes = []cluster.LocalNode{{ID: "a", Hostname: host, Version: Version}}
		return l
	}
	l.Paired = true
	if n, err := hanode.Load(s.cfg.root(hanode.Path)); err == nil {
		l.Self = string(n.ID)
		l.Nodes = []cluster.LocalNode{
			{ID: string(n.ID), Hostname: n.Hostname, Management: addrText(n.Management), Transit: addrText(n.Transit), Loopback: addrText(n.Loopback), Link: addrText(n.Link), Version: Version},
			{ID: string(n.Peer.ID), Hostname: n.Peer.Hostname, Management: addrText(n.Peer.Management), Transit: addrText(n.Peer.Transit), Loopback: addrText(n.Peer.Loopback), Link: addrText(n.Peer.Link)},
		}
	}
	if st, stale, err := c.Status(ctx); err == nil && !stale {
		l.SelfRole = string(st.Role)
		l.PeerRole = string(st.Peer.Role)
		l.PeerLost = st.Peer.Lost
		l.PeerSeenLink = st.Peer.SeenLink
		l.PeerSeenMgmt = st.Peer.SeenMgmt
	}
	return l
}

// haCluster is GET /api/v1/ha/cluster.
func (s *Server) haCluster(w http.ResponseWriter, r *http.Request, _ *Owner) {
	now := time.Now()
	local := s.buildLocalAGW(r.Context()).Pair()
	var model *cluster.Model
	if cfg := s.readClusterSource().config(); cfg.Ready() {
		if m, err := s.coreModel(r.Context(), cfg); err == nil {
			model = cluster.Merge(m, local)
		} else {
			model = cluster.Fallback(local, "the core could not be read ("+err.Error()+")", now)
		}
	} else {
		model = cluster.Fallback(local, "no core is set as the cluster source", now)
	}
	annotateSwitch(model)
	s.json(w, 200, model)
}

// annotateSwitch sets each pair's Switch from this gateway's point of view:
// it can switch its own pair (POST /ha/switchover), no other. The core or
// EasyManager switches the rest.
func annotateSwitch(m *cluster.Model) {
	for i := range m.Pairs {
		p := &m.Pairs[i]
		if p.Kind != cluster.KindAGW {
			p.Switch = cluster.NoSwitch("Switch This Pair From The Core Or EasyManager")
			continue
		}
		switch {
		case !p.Paired:
			p.Switch = cluster.NoSwitch(cluster.SwitchSingle)
		default:
			p.Switch = cluster.CanSwitch()
		}
	}
}
