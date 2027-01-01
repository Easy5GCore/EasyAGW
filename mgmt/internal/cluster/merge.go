package cluster

import "time"

// Products are the product names of every pair kind.
var Products = map[string]string{
	KindCore: "EasyOpen5GS",
	KindIMS:  "EasyIMS",
	KindEPDG: "EasyCore-ePDG",
	KindDNS:  "EasyDNS",
	KindAGW:  "EasyAGW",
}

// Unknown is the entry of a pair this gateway could not read: state unknown,
// nothing to list, and the reason in words.
func Unknown(kind, reason string) Pair {
	p := Absent(kind, Products[kind])
	p.State, p.Reason = "unknown", reason
	return p
}

// Fallback is the model when the core's is not available: this gateway's own
// agw pair in place and the four others unknown, with the reason. The agw
// pair follows the four, the order the core uses.
func Fallback(local Pair, reason string, now time.Time) *Model {
	m := &Model{SchemaID: Schema, At: now.UTC(), Pairs: []Pair{}}
	for _, k := range Kinds { // core, ims, epdg, dns
		m.Pairs = append(m.Pairs, Unknown(k, reason))
	}
	m.Pairs = append(m.Pairs, local) // agw only when the stack has one: this one does
	return m.normalized()
}

// Merge is the core's model with its agw pair replaced by local (matched by
// kind, appended when the core's model has none, e.g. an older core). The
// core's schema, time, reporter, BGP and manager stay; the input is not
// changed.
func Merge(core *Model, local Pair) *Model {
	m := &Model{SchemaID: core.SchemaID, At: core.At, Reporter: core.Reporter, Pairs: []Pair{}, BGP: append([]BGPSession{}, core.BGP...), Manager: core.Manager}
	if m.SchemaID == "" {
		m.SchemaID = Schema
	}
	seen := false
	for _, p := range core.Pairs {
		if p.Kind == KindAGW {
			m.Pairs = append(m.Pairs, local)
			seen = true
			continue
		}
		m.Pairs = append(m.Pairs, p)
	}
	if !seen {
		m.Pairs = append(m.Pairs, local)
	}
	return m.normalized()
}

// normalized gives every pair its empty lists (never null) and returns m.
func (m *Model) normalized() *Model {
	if m.Pairs == nil {
		m.Pairs = []Pair{}
	}
	m.NormalizeBGP()
	for i := range m.Pairs {
		m.Pairs[i].Normalize()
	}
	return m
}
