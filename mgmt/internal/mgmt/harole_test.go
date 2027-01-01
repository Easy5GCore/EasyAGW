package mgmt

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/ha"
	"github.com/Easy5GCore/EasyCore-HA/hanode"
)

// roleOf builds the ePDG-shaped role from the controller status, product "agw".
func TestRoleOfShape(t *testing.T) {
	now := time.Now()
	st := ha.Status{
		Role: ha.RoleActive, Term: 7, Updated: now,
		Health: ha.Health{OK: true},
		Peer:   ha.PeerView{Role: ha.RoleStandby, SeenLink: now.Add(-time.Second), SeenMgmt: now.Add(-time.Second)},
	}
	node := hanode.Node{ID: "a", Hostname: "agw-a", Management: netip.MustParseAddr("172.16.0.235")}
	node.Peer.ID = "b"
	node.Peer.Hostname = "agw-b"

	ri := roleOf(st, node, []string{"10.0.60.30"}, now)
	if ri.Product != "agw" || !ri.Paired {
		t.Fatalf("product/paired: %+v", ri)
	}
	if ri.Role != "active" || ri.Peer.Role != "standby" {
		t.Fatalf("roles: self=%q peer=%q", ri.Role, ri.Peer.Role)
	}
	if ri.Term != 7 || !ri.Healthy {
		t.Fatalf("term/healthy: %+v", ri)
	}
	if !ri.Health.LinkUp || !ri.Health.HeartbeatUp {
		t.Fatalf("health links: %+v", ri.Health)
	}
	if len(ri.Floating) != 1 || ri.Floating[0] != "10.0.60.30" {
		t.Fatalf("floating: %v", ri.Floating)
	}
	if ri.Management != "172.16.0.235" || ri.Node != "a" {
		t.Fatalf("self node: %+v", ri.roleNode)
	}
}

// The public role answers GET (JSON, product "agw") and refuses other methods.
// A node with no pair identity reports paired:false, not a fault.
func TestRoleHandlerServesAndRejects(t *testing.T) {
	e := newEnv(t)
	ts := httptest.NewServer(e.s.roleHandler())
	t.Cleanup(ts.Close)

	resp, err := http.Get(ts.URL + "/ha/role")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("GET /ha/role: %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Fatalf("content-type: %q", ct)
	}
	var ri roleInfo
	if err := json.NewDecoder(resp.Body).Decode(&ri); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if ri.Product != "agw" {
		t.Fatalf("product: %q", ri.Product)
	}
	if ri.Paired {
		t.Fatalf("a node with no identity should report paired:false, got %+v", ri)
	}

	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/ha/role", nil)
	pr, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Body.Close()
	if pr.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST /ha/role: want 405, got %d", pr.StatusCode)
	}
}
