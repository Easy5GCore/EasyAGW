package cluster

import (
	"testing"
	"time"
)

func localAGW() Pair {
	return Pair{Kind: KindAGW, Product: "EasyAGW", Paired: true, Active: "a", State: "ok", Source: "local",
		Nodes: []Node{{ID: "a", Role: "active"}, {ID: "b", Role: "standby"}}}
}

func TestMergeReplacesAgwKeepsOrder(t *testing.T) {
	core := &Model{SchemaID: Schema, Reporter: "a", Pairs: []Pair{
		{Kind: KindCore, State: "ok"},
		{Kind: KindIMS, State: "ok"},
		{Kind: KindEPDG, State: "absent"},
		{Kind: KindDNS, State: "ok"},
		{Kind: KindAGW, State: "unknown", Source: "poll"}, // the core's poll view
	}}
	m := Merge(core, localAGW())
	if got := len(m.Pairs); got != 5 {
		t.Fatalf("want 5 pairs, got %d", got)
	}
	order := []string{KindCore, KindIMS, KindEPDG, KindDNS, KindAGW}
	for i, k := range order {
		if m.Pairs[i].Kind != k {
			t.Fatalf("pair %d: want %s, got %s", i, k, m.Pairs[i].Kind)
		}
	}
	agw := m.Pairs[4]
	if agw.Source != "local" || agw.State != "ok" || agw.Active != "a" {
		t.Fatalf("agw pair not overlaid with local: %+v", agw)
	}
	if m.Reporter != "a" || m.SchemaID != Schema {
		t.Fatalf("core header not preserved: %+v", m)
	}
	// the core model must be unchanged
	if core.Pairs[4].Source != "poll" {
		t.Fatalf("Merge mutated the core model")
	}
}

func TestMergeAppendsAgwWhenCoreLacksIt(t *testing.T) {
	core := &Model{SchemaID: Schema, Pairs: []Pair{
		{Kind: KindCore}, {Kind: KindIMS}, {Kind: KindEPDG}, {Kind: KindDNS},
	}}
	m := Merge(core, localAGW())
	if len(m.Pairs) != 5 || m.Pairs[4].Kind != KindAGW || m.Pairs[4].Source != "local" {
		t.Fatalf("agw not appended: %+v", m.Pairs)
	}
}

func TestFallbackFourUnknownThenLocalAgw(t *testing.T) {
	m := Fallback(localAGW(), "the core could not be read", time.Now())
	if len(m.Pairs) != 5 {
		t.Fatalf("want 5 pairs, got %d", len(m.Pairs))
	}
	for i, k := range []string{KindCore, KindIMS, KindEPDG, KindDNS} {
		if m.Pairs[i].Kind != k || m.Pairs[i].State != "unknown" {
			t.Fatalf("pair %d: want %s unknown, got %s %s", i, k, m.Pairs[i].Kind, m.Pairs[i].State)
		}
	}
	if m.Pairs[4].Kind != KindAGW || m.Pairs[4].Source != "local" {
		t.Fatalf("agw pair not local in fallback: %+v", m.Pairs[4])
	}
}

func TestLocalPairSingleNode(t *testing.T) {
	l := Local{Now: time.Now(), Paired: false, Self: "a", Floating: "10.0.60.30",
		Nodes: []LocalNode{{ID: "a", Hostname: "agw-a"}}}
	p := l.Pair()
	if p.Kind != KindAGW || p.State != "ok" || p.Active != "a" {
		t.Fatalf("single-node pair wrong: %+v", p)
	}
	if len(p.Nodes) != 1 || p.Nodes[0].Role != "single" {
		t.Fatalf("single node role wrong: %+v", p.Nodes)
	}
	if len(p.Floating) != 1 || p.Floating[0].Purpose != "agw" || p.Floating[0].Address != "10.0.60.30" {
		t.Fatalf("floating wrong: %+v", p.Floating)
	}
}

func TestLocalPairPeerLostDegraded(t *testing.T) {
	l := Local{Now: time.Now(), Paired: true, Self: "a", SelfRole: "active", PeerLost: true, Floating: "10.0.60.30",
		Nodes: []LocalNode{{ID: "a", Hostname: "agw-a"}, {ID: "b", Hostname: "agw-b"}}}
	p := l.Pair()
	if p.State != "degraded" || p.Active != "a" {
		t.Fatalf("peer-lost pair should be degraded/active a: %+v", p)
	}
	if p.Reason == "" {
		t.Fatalf("degraded pair should carry a reason")
	}
}
