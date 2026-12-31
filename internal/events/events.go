// Package events keeps a bounded in-memory ring of auth / attach / detach /
// recovery events for the admin API.
package events

import (
	"sync"
	"time"
)

// Default is the process-wide ring (capacity 1000).
var Default = NewRing(1000)

// Event types.
const (
	TypeAuth     = "auth"
	TypeAttach   = "attach"
	TypeDetach   = "detach"
	TypeRecovery = "recovery"
	TypeAdmin    = "admin"
	TypeHA       = "ha"
	TypeConfig   = "config"
)

// Event is one entry. Empty fields are omitted in JSON.
type Event struct {
	ID     uint64    `json:"id"`
	Time   time.Time `json:"time"`
	Type   string    `json:"type"`
	Result string    `json:"result,omitempty"`
	Cause  string    `json:"cause,omitempty"`
	IMSI   string    `json:"imsi,omitempty"`
	MSISDN string    `json:"msisdn,omitempty"`
	MAC    string    `json:"mac,omitempty"`
	IP     string    `json:"ip,omitempty"`
	SSID   string    `json:"ssid,omitempty"`
	AP     string    `json:"ap,omitempty"`
	APN    string    `json:"apn,omitempty"`
	Detail string    `json:"detail,omitempty"`
}

// Ring is a fixed-capacity, concurrency-safe event buffer.
type Ring struct {
	mu   sync.Mutex
	buf  []Event
	next uint64
	cap  int
}

// NewRing returns a ring holding at most capacity events.
func NewRing(capacity int) *Ring {
	if capacity < 1 {
		capacity = 1
	}
	return &Ring{cap: capacity}
}

// Add stamps the event (ID, Time) and stores it, dropping the oldest when full.
func (r *Ring) Add(e Event) Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.next++
	e.ID = r.next
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	if len(r.buf) == r.cap {
		copy(r.buf, r.buf[1:])
		r.buf = r.buf[:r.cap-1]
	}
	r.buf = append(r.buf, e)
	return e
}

// Query returns events newest first. sinceID > 0 returns only events with a
// greater ID; typ filters by type when non-empty; limit <= 0 means all.
func (r *Ring) Query(sinceID uint64, typ string, limit int) []Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Event, 0, len(r.buf))
	for i := len(r.buf) - 1; i >= 0; i-- {
		e := r.buf[i]
		if e.ID <= sinceID || (typ != "" && e.Type != typ) {
			continue
		}
		out = append(out, e)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out
}

// Len is the number of buffered events.
func (r *Ring) Len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.buf)
}
