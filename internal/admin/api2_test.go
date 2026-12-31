package admin

import (
	"time"

	"github.com/vectorcore/twag/internal/session"
	"testing"

	"github.com/vectorcore/twag/internal/events"
	"github.com/vectorcore/twag/internal/radius"
)

func TestSessionsFiltersAndPaging(t *testing.T) {
	f := newFixture(t)
	for _, q := range []string{"mac=AA-BB-CC-DD-EE-01", "msisdn=15550001", "apn=ims", "ap=ap-lobby", "ap=192.0.2.10", "q=5550001", "q=hotspot"} {
		m := f.get("/api/v1/sessions?" + q)
		if m["total"].(float64) != 1 || m["count"].(float64) != 1 {
			t.Errorf("%s: %v", q, m)
		}
	}
	for _, q := range []string{"mac=aa:bb:cc:dd:ee:99", "apn=internet", "ap=other", "q=zzz"} {
		if m := f.get("/api/v1/sessions?" + q); m["total"].(float64) != 0 {
			t.Errorf("%s matched: %v", q, m)
		}
	}
	m := f.get("/api/v1/sessions?offset=1&limit=5")
	if m["total"].(float64) != 1 || m["count"].(float64) != 0 || m["offset"].(float64) != 1 {
		t.Errorf("paging: %v", m)
	}
	for _, q := range []string{"limit=0", "limit=x", "offset=-1"} {
		if rr := f.do("GET", "/api/v1/sessions?"+q, "", "tok-123"); rr.Code != 400 {
			t.Errorf("%s = %d", q, rr.Code)
		}
	}
}

func TestEventsFeed(t *testing.T) {
	f := newFixture(t)
	m := f.get("/api/v1/events?after=0&limit=1")
	evs := m["events"].([]any)
	if len(evs) != 1 || m["next"].(float64) != 1 || m["boot_id"] == "" {
		t.Fatalf("first page: %v", m)
	}
	e := evs[0].(map[string]any)
	if e["seq"].(float64) != 1 || e["type"] != "auth" || e["at"] == nil || e["id"].(float64) != 1 {
		t.Fatalf("event: %v", e)
	}
	m = f.get("/api/v1/events?after=1")
	if len(m["events"].([]any)) != 1 || m["next"].(float64) != 2 {
		t.Fatalf("second page: %v", m)
	}
	m = f.get("/api/v1/events?after=2")
	if len(m["events"].([]any)) != 0 || m["next"].(float64) != 2 {
		t.Fatalf("caught up: %v", m)
	}
	if rr := f.do("GET", "/api/v1/events?after=x", "", "tok-123"); rr.Code != 400 {
		t.Fatalf("bad cursor = %d", rr.Code)
	}
	// the old shape stays
	if m := f.get("/api/v1/events?since_id=0"); m["count"].(float64) != 2 {
		t.Fatalf("legacy: %v", m)
	}
}

func TestRingSinceReportsLostAndBoot(t *testing.T) {
	r := events.NewRing(3)
	for i := 0; i < 5; i++ {
		r.Add(events.Event{Type: events.TypeAuth})
	}
	p := r.Since(0, 10)
	if p.Lost != 2 || len(p.Events) != 3 || p.Events[0].Seq != 3 || p.Next != 5 {
		t.Fatalf("%+v", p)
	}
	if q := events.NewRing(3).Since(0, 1); q.BootID == "" || q.BootID == r.Since(0, 1).BootID {
		t.Fatal("boot ids must differ per ring")
	}
	if p := r.Since(99, 10); len(p.Events) != 0 || p.Next != 5 {
		t.Fatalf("future cursor: %+v", p)
	}
}

func TestAPsCarryDMResultsAndPasspoint(t *testing.T) {
	f := newFixture(t)
	radius.DMStats.Record("192.0.2.10", "disconnect", "ack")
	radius.DMStats.Record("192.0.2.10", "disconnect", "timeout")
	m := f.get("/api/v1/aps")
	ap := m["aps"].([]any)[0].(map[string]any)
	dm := ap["dm"].(map[string]any)
	if dm["ack"].(float64) != 1 || dm["timeout"].(float64) != 1 || dm["last_result"] != "timeout" {
		t.Fatalf("dm = %v", dm)
	}
	p := f.get("/api/v1/passpoint")
	if p["enforced"] != false || p["realm"] != "epc.example" || p["nai_realms"] == nil {
		t.Fatalf("passpoint = %v", p)
	}
}

func TestSessionViewCarriesDNSSource(t *testing.T) {
	v := viewOf(sessionWithDNS(), timeNow())
	if v.DNSSource != "pco" || len(v.DNS) != 1 {
		t.Fatalf("%+v", v)
	}
}

func sessionWithDNS() session.Session {
	return session.Session{ID: "x", DNS: []string{"10.20.0.7"}, DNSSource: "pco"}
}

func timeNow() time.Time { return time.Now() }
