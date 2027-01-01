package cluster

import "time"

// LocalNode is one node of this EasyAGW pair, as its own HA identity gives it.
type LocalNode struct {
	ID         string
	Hostname   string
	Management string
	Transit    string // host part only
	Loopback   string // its BGP loopback /32
	Link       string // its address inside the pair link (ha0)
	Version    string
}

// Local is what this node knows about its own Wi-Fi gateway pair: its HA
// controller's status, its HA identity and its floating RADIUS address.
type Local struct {
	Now    time.Time
	Paired bool
	// Self is this node's id (a on a single node).
	Self  string
	Nodes []LocalNode
	// SelfRole and PeerRole are the roles the controller reports ("" is
	// unknown); PeerLost: neither heartbeat path hears the peer.
	SelfRole, PeerRole string
	PeerLost           bool
	// PeerSeenLink and PeerSeenMgmt are when the peer was last heard on each
	// path (zero: never).
	PeerSeenLink, PeerSeenMgmt time.Time
	// Floating is the gateway's floating RADIUS address (TWAG_IP);
	// FloatingPresent says it is on twag0 here now.
	Floating        string
	FloatingPresent bool
	// Degraded and Reason are a problem this node already knows of.
	Degraded bool
	Reason   string
	// AGW is the gateway's service (sessions, access modes, STa, S2a), when
	// this node can report it; nil leaves the diagram showing Not Known.
	AGW *AGWState
}

func localOther(id string) string {
	if id == "a" {
		return "b"
	}
	return "a"
}

// Pair builds the agw entry of the model from this node's own data: the same
// meaning as the core's view of EasyAGW (source "local").
func (l Local) Pair() Pair {
	now := l.Now.UTC()
	p := Pair{Kind: KindAGW, Product: Products[KindAGW], Paired: l.Paired, Source: "local", At: &now, AGW: l.AGW}
	for _, n := range l.Nodes {
		if n.ID == "a" {
			p.Name = n.Hostname
		}
	}
	if p.Name == "" && len(l.Nodes) > 0 {
		p.Name = l.Nodes[0].Hostname
	}
	peer := localOther(l.Self)
	heard := l.PeerSeenLink
	if l.PeerSeenMgmt.After(heard) {
		heard = l.PeerSeenMgmt
	}
	var lastHeard *time.Time
	if !heard.IsZero() {
		h := heard.UTC()
		lastHeard = &h
	}
	switch {
	case !l.Paired:
		p.Active = "a"
	case l.SelfRole == "active":
		p.Active = l.Self
	case l.PeerRole == "active" && !l.PeerLost:
		p.Active = peer
	}
	for _, n := range l.Nodes {
		cn := Node{ID: n.ID, Hostname: n.Hostname, Management: n.Management, Transit: n.Transit,
			Loopback: n.Loopback, Link: n.Link, Version: n.Version, Role: "unknown"}
		switch {
		case !l.Paired:
			cn.Role, cn.Answering = "single", Bool(true)
		case n.ID == l.Self:
			cn.Answering = Bool(true)
			if l.SelfRole != "" {
				cn.Role = l.SelfRole
			}
		default:
			cn.Answering = Bool(!l.PeerLost)
			cn.LastHeard = lastHeard
			if l.PeerLost {
				cn.Detail = "no heartbeat from this node on either path"
			} else if l.PeerRole != "" {
				cn.Role = l.PeerRole
			}
		}
		p.Nodes = append(p.Nodes, cn)
	}
	if l.Floating != "" {
		p.Floating = append(p.Floating, Address{Address: l.Floating, Purpose: "agw", Holder: p.Active})
	}
	if l.Paired {
		p.Health = &Health{HeartbeatUp: Bool(!l.PeerLost), LastPulse: lastHeard}
	}
	reason := ""
	if l.Degraded {
		p.Degraded, reason = true, l.Reason
	}
	switch {
	case l.Paired && l.PeerLost:
		p.State = "degraded"
		reason = joinReason(reason, "the other node does not answer")
	case l.Paired && p.Active == "":
		p.State = "degraded"
		reason = joinReason(reason, "no node is active")
	case p.Degraded:
		p.State = "degraded"
		if reason == "" {
			reason = "the pair reports itself degraded"
		}
	default:
		p.State = "ok"
	}
	p.Reason = reason
	p.Normalize()
	return p
}

func joinReason(a, b string) string {
	if a == "" {
		return b
	}
	return a + "; " + b
}
