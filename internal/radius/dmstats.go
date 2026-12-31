package radius

import (
	"sync"
	"time"
)

// DMResult counts the Disconnect / CoA requests sent to one NAS, by outcome,
// and remembers the last one.
type DMResult struct {
	Ack       uint64    `json:"ack"`
	Nak       uint64    `json:"nak"`
	Timeout   uint64    `json:"timeout"`
	Error     uint64    `json:"error"`
	LastKind  string    `json:"last_kind,omitempty"`
	LastState string    `json:"last_result,omitempty"`
	LastAt    time.Time `json:"last_at,omitempty"`
}

// DMStats is the process-wide record of dynamic authorization results per NAS IP.
var DMStats = &dmStats{by: map[string]*DMResult{}}

type dmStats struct {
	mu sync.Mutex
	by map[string]*DMResult
}

// Record notes one request result (ack, nak, timeout, error) for the NAS.
func (d *dmStats) Record(nasIP, kind, result string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	r := d.by[nasIP]
	if r == nil {
		r = &DMResult{}
		d.by[nasIP] = r
	}
	switch result {
	case "ack":
		r.Ack++
	case "nak":
		r.Nak++
	case "timeout":
		r.Timeout++
	default:
		r.Error++
	}
	r.LastKind, r.LastState, r.LastAt = kind, result, time.Now().UTC()
}

// Get is a copy of the NAS's record; ok is false when none was sent.
func (d *dmStats) Get(nasIP string) (DMResult, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	r := d.by[nasIP]
	if r == nil {
		return DMResult{}, false
	}
	return *r, true
}
