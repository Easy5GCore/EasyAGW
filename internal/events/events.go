// Package events keeps a bounded in-memory ring of auth / attach / detach /
// recovery events for the admin API.
package events

import (
	"crypto/rand"
	"encoding/hex"
	"sync"
	"time"
)

// Default is the process-wide ring (capacity 10000).
var Default = NewRing(10000)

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
	boot string
}

// NewRing returns a ring holding at most capacity events.
func NewRing(capacity int) *Ring {
	if capacity < 1 {
		capacity = 1
	}
	var b [8]byte
	_, _ = rand.Read(b[:])
	return &Ring{cap: capacity, boot: hex.EncodeToString(b[:])}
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

// FeedEvent is an event in the history feed: the event with the ePDG feed's
// field names added (seq = id, at = time), so one poller reads both.
type FeedEvent struct {
	Seq uint64    `json:"seq"`
	At  time.Time `json:"at"`
	Event
}

// Page is one answer of the history feed (the ePDG's GET /events shape).
type Page struct {
	// BootID is new at every process start; the ids restart at 1 with it, so a
	// poller that sees a new boot_id starts again from after=0.
	BootID string `json:"boot_id"`
	// Next is the cursor to pass as after= in the next call (= after when nothing is new).
	Next uint64 `json:"next"`
	// Lost counts the events the ring overwrote before the poller read them.
	Lost   uint64      `json:"lost,omitempty"`
	Events []FeedEvent `json:"events"`
}

// Since returns up to limit events with an id greater than after, oldest
// first. A poller that fell behind the ring gets lost and continues from the
// oldest event kept.
func (r *Ring) Since(after uint64, limit int) Page {
	r.mu.Lock()
	defer r.mu.Unlock()
	p := Page{BootID: r.boot, Next: after, Events: []FeedEvent{}}
	if after > r.next {
		// a cursor from a longer-lived process: nothing to give, restart it
		p.Next = r.next
		return p
	}
	if limit <= 0 {
		limit = 1000
	}
	if len(r.buf) > 0 && after+1 < r.buf[0].ID {
		p.Lost = r.buf[0].ID - 1 - after
	}
	for _, e := range r.buf {
		if e.ID <= after {
			continue
		}
		p.Events = append(p.Events, FeedEvent{Seq: e.ID, At: e.Time, Event: e})
		p.Next = e.ID
		if len(p.Events) >= limit {
			break
		}
	}
	return p
}
