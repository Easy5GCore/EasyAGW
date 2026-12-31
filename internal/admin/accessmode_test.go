package admin

import (
	"net"
	"testing"
	"time"

	"github.com/vectorcore/twag/internal/gretunnel"
	"github.com/vectorcore/twag/internal/session"
)

func TestTunnelsEndpoint(t *testing.T) {
	f := newFixture(t)
	if rr := f.do("GET", "/api/v1/tunnels", "", ""); rr.Code != 401 {
		t.Fatalf("no token: %d", rr.Code)
	}
	m := f.get("/api/v1/tunnels")
	if m["enabled"] != false || m["count"].(float64) != 0 {
		t.Fatalf("tunnel mode off: %v", m)
	}
	f.srv.d.Tunnels = func() (bool, []gretunnel.View) {
		return true, []gretunnel.View{{Remote: "198.51.100.7", Interface: "gre-c6336407", FirstSeen: "2026-12-31T12:00:00Z", LastSeen: "2026-12-31T12:01:00Z",
			RxPackets: 5, TxPackets: 6, RxBytes: 500, TxBytes: 600, Keepalives: 2, Sessions: 3}}
	}
	m = f.get("/api/v1/tunnels")
	list := m["tunnels"].([]any)
	if m["enabled"] != true || len(list) != 1 {
		t.Fatalf("%v", m)
	}
	tun := list[0].(map[string]any)
	for k, want := range map[string]any{"ap_address": "198.51.100.7", "interface": "gre-c6336407", "rx_packets": 5.0, "tx_bytes": 600.0, "sessions": 3.0, "keepalives": 2.0} {
		if tun[k] != want {
			t.Errorf("%s = %v, want %v", k, tun[k], want)
		}
	}
	for _, k := range []string{"first_seen", "last_seen", "idle_seconds"} {
		if _, ok := tun[k]; !ok {
			t.Errorf("field %s missing", k)
		}
	}
	st := f.get("/api/v1/status")["tunnels"].(map[string]any)
	if st["enabled"] != true || st["count"].(float64) != 1 {
		t.Fatalf("status tunnels %v", st)
	}
}

func TestSessionsShowAccessModeAndAuthOnlyFields(t *testing.T) {
	f := newFixture(t)
	now := time.Now()
	f.srv.d.Sessions = func() []session.Session {
		return []session.Session{
			{ID: "a", IMSI: "001010000000001", MACAddress: "aa:bb:cc:dd:ee:01", State: session.Active, AccessMode: "auth_only", MSKSent: true,
				AccountingActive: true, LastAccountingAt: now, SubscriberIP: net.ParseIP("203.0.113.9"), NASIdentifier: "ap-1", CreatedAt: now, CalledStationID: "AA-BB-CC-00-00-01:Guest"},
			{ID: "b", IMSI: "001010000000002", State: session.Active, WiFiMode: "internet_via_epdg", CreatedAt: now}, // old record: no access mode
		}
	}
	m := f.get("/api/v1/sessions")
	by := map[string]map[string]any{}
	for _, x := range m["sessions"].([]any) {
		s := x.(map[string]any)
		by[s["id"].(string)] = s
	}
	a, b := by["a"], by["b"]
	if a["access_mode"] != "auth_only" || a["msk_sent"] != true || a["accounting_active"] != true || a["ssid"] != "Guest" || a["last_accounting"] == "" {
		t.Fatalf("auth_only session %v", a)
	}
	if b["access_mode"] != "vlan" {
		t.Fatalf("a session without a mode is a vlan session: %v", b)
	}
	if got := f.get("/api/v1/sessions?access_mode=auth_only")["count"].(float64); got != 1 {
		t.Fatalf("filter returned %v", got)
	}
	by2 := f.get("/api/v1/status")["sessions"].(map[string]any)["active_by_access_mode"].(map[string]any)
	if by2["auth_only"] != 1.0 || by2["vlan"] != 1.0 {
		t.Fatalf("active_by_access_mode %v", by2)
	}
}

func TestAuthOnlyHealthIgnoresS2aAndGTP(t *testing.T) {
	f := newFixture(t)
	f.srv.d.S2a = func() S2aInfo { return S2aInfo{Echo: "unhealthy"} }
	f.srv.d.GTPUp = func() bool { return false }
	if rr := f.do("GET", "/api/v1/health", "", ""); rr.Code != 503 {
		t.Fatalf("S2a unhealthy with S2a in use: %d", rr.Code)
	}
	f.srv.d.NeedsS2a = func() bool { return false }
	if rr := f.do("GET", "/api/v1/health", "", ""); rr.Code != 200 {
		t.Fatalf("an auth_only gateway must be healthy without S2a: %d %s", rr.Code, rr.Body)
	}
	f.srv.d.Listeners = func() Listeners { return Listeners{AuthBound: true, RadSec: "0.0.0.0:2083", RadSecBound: false} }
	if rr := f.do("GET", "/api/v1/health", "", ""); rr.Code != 503 {
		t.Fatalf("an enabled but unbound RadSec listener must fail the health: %d", rr.Code)
	}
}
