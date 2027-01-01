package mgmt

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/goccy/go-yaml"

	"github.com/Easy5GCore/EasyAGW/mgmt/internal/hapair"
	"github.com/Easy5GCore/EasyCore-HA/ha"
	"github.com/Easy5GCore/EasyCore-HA/hanode"
)

func hostRoot(e *env) {
	e.s.cfg.HostRoot = filepath.Join(e.dir, "host")
	e.s.pair.dir = e.s.cfg.root("/etc/easyagw/ha/pairing")
}

func wgPublic(t *testing.T) string {
	t.Helper()
	k, err := hapair.NewWireGuardKey()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := hapair.WireGuardPublic(k)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

// The whole pairing between two APIs, as EasyManager drives it: real TLS pin and join-code messages; the engine's
// host commands are replaced.
func TestHAPairingEndToEnd(t *testing.T) {
	a, b := newEnv(t), newEnv(t)
	hostRoot(a)
	hostRoot(b)
	ta, tb := a.claim(t), b.claim(t)
	keyB, keyA := wgPublic(t), wgPublic(t)

	b.s.pair.keygen = func(context.Context, *hapair.Env) (string, error) { return keyB, nil }
	b.s.pair.links = func() []hostLink { return []hostLink{{Name: "ens20"}} }
	joined := make(chan hapair.Bundle, 1)
	b.s.pair.joinNode = func(ctx context.Context, e *hapair.Env, bn hapair.Bundle) error {
		fmt.Fprintf(e.Out, "Step 1/1: %s\n", hapair.JoinSteps[0])
		if _, err := e.Run.Run(ctx, "systemctl", "restart", hapair.APIUnit); err != nil {
			return err
		}
		joined <- bn
		return nil
	}

	_, port, _ := net.SplitHostPort(b.s.cfg.Listen)
	a.s.cfg.Listen = "127.0.0.1:" + port
	a.s.pair.checkTarget = func(netip.Addr) error { return nil }
	a.s.pair.joinPoll = 10 * time.Millisecond
	a.s.pair.links = func() []hostLink { return []hostLink{{Name: "ens20", Addresses: []string{"192.0.2.11"}}} }
	var dry, real int
	a.s.pair.adopt = func(_ context.Context, e *hapair.Env, in hapair.AdoptInput) error {
		if e.DryRun {
			dry++
		} else {
			real++
		}
		fmt.Fprintf(e.Out, "Step 1/1: %s\n", hapair.AdoptSteps[0])
		return nil
	}
	own := haIdentity{ID: "a", Hostname: "agw-a", Management: "192.0.2.101", Transit: "192.0.2.11", Loopback: "203.0.113.11", Link: "10.255.0.1"}
	peer := haIdentity{ID: "b", Hostname: "agw-b", Management: "127.0.0.1", Transit: "192.0.2.12", Loopback: "203.0.113.12", Link: "10.255.0.2"}
	a.s.pair.bundle = func(_ context.Context, _ *hapair.Env, out string) error {
		id := func(n hanode.ID, v haIdentity, key string) hapair.Identity {
			ad := netip.MustParseAddr
			return hapair.Identity{ID: n, Hostname: v.Hostname, Management: ad(v.Management), Transit: ad(v.Transit), Loopback: ad(v.Loopback), Link: ad(v.Link), WireGuardKey: key}
		}
		y, err := yaml.Marshal(hapair.Bundle{Version: hapair.BundleVersion, Product: "easyagw", Created: time.Now(),
			A: id(hanode.A, own, keyA), B: id(hanode.B, peer, keyB), TransitInterface: "ens20", TransitPrefixLen: 24,
			UpstreamRID: netip.MustParseAddr("192.0.2.1"), Floating: []netip.Addr{netip.MustParseAddr("203.0.113.10")},
			PairKey: strings.Repeat("ab", ha.KeySize), KEK: strings.Repeat("cd", 32)})
		if err != nil {
			return err
		}
		return os.WriteFile(out, y, 0o600)
	}

	// the operator's routes need the token; the peer's do not, and answer by the protocol
	if c, _ := b.do(t, "POST", "/api/v1/ha/pairing/offer", "", nil); c != 401 {
		t.Fatalf("offer without a token: %d", c)
	}
	if c, _ := b.do(t, "GET", "/api/v1/ha/pairing/peer-certificate?address=192.0.2.1", "", nil); c != 401 {
		t.Fatalf("probe without a token: %d", c)
	}
	if c, r := b.do(t, "POST", "/api/v1/ha/pairing/peer/hello", "", map[string]any{}); c != 404 {
		t.Fatalf("hello without an offer: %d %s", c, r)
	}

	c, r := b.do(t, "POST", "/api/v1/ha/pairing/offer", tb, nil)
	var o haOfferView
	if c != 200 || json.Unmarshal(r, &o) != nil || o.Code == "" || o.Fingerprint == "" {
		t.Fatalf("offer: %d %s", c, r)
	}
	req := haPairRequest{Mode: "pair", PeerAddress: "127.0.0.1", Fingerprint: o.Fingerprint, Code: o.Code, UpstreamRID: "192.0.2.1", Own: own, Peer: peer}
	c, r = a.do(t, "POST", "/api/v1/ha/pairing/session", ta, req)
	var v haSessionView
	if c != 200 || json.Unmarshal(r, &v) != nil || v.Phase != "checked" || blocking(v.Checks) != "" {
		t.Fatalf("session: %d %s", c, r)
	}
	if real != 0 || dry != 1 {
		t.Fatalf("the session changed something: dry %d, real %d", dry, real)
	}
	if c, r = a.do(t, "POST", "/api/v1/ha/pairing/session/retry", ta, nil); c != 409 {
		t.Fatalf("retry of a checked session: %d %s", c, r)
	}
	if c, r = a.do(t, "POST", "/api/v1/ha/pairing/session/confirm", ta, nil); c != 200 || jsonField(t, r, "phase") != "running" {
		t.Fatalf("confirm: %d %s", c, r)
	}
	select {
	case bn := <-joined:
		if bn.B.WireGuardKey != keyB {
			t.Fatal("wrong bundle")
		}
	case <-time.After(10 * time.Second):
		_, r = a.do(t, "GET", "/api/v1/ha/pairing", ta, nil)
		t.Fatalf("no join: %s", r)
	}
	var got struct{ Session haSessionView }
	for i := 0; i < 500 && got.Session.Phase != "done"; i++ {
		time.Sleep(10 * time.Millisecond)
		_, r = a.do(t, "GET", "/api/v1/ha/pairing", ta, nil)
		_ = json.Unmarshal(r, &got)
		if got.Session.Phase == "failed" {
			t.Fatalf("failed: %s", r)
		}
	}
	if got.Session.Phase != "done" || real != 1 {
		t.Fatalf("session: %s (adopt ran %d times)", r, real)
	}
	if c, r = b.do(t, "GET", "/api/v1/ha/pairing/progress", "", nil); c != 200 || jsonField(t, r, "state") != "done" {
		t.Fatalf("progress: %d %s", c, r)
	}
	// the code and the secrets are gone
	for _, f := range []string{"offer.json", "bundle.yaml"} {
		if _, err := os.Stat(b.s.pair.path(f)); !os.IsNotExist(err) {
			t.Fatalf("%s is still there", f)
		}
	}
	sf, err := a.s.pair.sessionFile()
	if err != nil || sf.Code != "" {
		t.Fatalf("the code stayed in the session: %v", err)
	}
	for _, x := range []*env{a, b} {
		log, _ := os.ReadFile(x.s.cfg.AuditLog)
		if strings.Contains(string(log), o.Code) {
			t.Fatal("the code is in the audit log")
		}
	}
	// the engine's restart of this API was held back and done after the join
	restarted := false
	for i := 0; i < 200 && !restarted; i++ {
		b.run.mu.Lock()
		for _, cmd := range b.run.calls {
			restarted = restarted || (cmd.Name == "systemctl" && strings.Join(cmd.Args, " ") == "restart --no-block easyagw-api.service")
		}
		b.run.mu.Unlock()
		time.Sleep(5 * time.Millisecond)
	}
	if !restarted {
		t.Fatal("the held restart was not done")
	}
}

func TestHAStatusPaired(t *testing.T) {
	e := newEnv(t)
	hostRoot(e)
	tok := e.claim(t)
	if c, r := e.do(t, "GET", "/api/v1/ha/status", tok, nil); c != 200 || strings.TrimSpace(string(r)) != `{"paired":false}` {
		t.Fatalf("single: %d %s", c, r)
	}
	if c, _ := e.do(t, "POST", "/api/v1/ha/switchover", tok, nil); c != 409 {
		t.Fatalf("switchover of a single node: %d", c)
	}
	ad := netip.MustParseAddr
	n := hanode.Node{ID: hanode.A, Hostname: "agw-a", Management: ad("192.0.2.101"), Transit: ad("192.0.2.11"), Loopback: ad("203.0.113.11"), Link: ad("10.255.0.1"),
		UpstreamRID: ad("192.0.2.1"), Peer: hanode.Peer{ID: hanode.B, Hostname: "agw-b", Management: ad("192.0.2.102"), Transit: ad("192.0.2.12"),
			Loopback: ad("203.0.113.12"), Link: ad("10.255.0.2"), WireGuardKey: wgPublic(t)}}
	y, _ := yaml.Marshal(n)
	st, _ := json.Marshal(ha.Status{Node: "a", Role: ha.RoleActive, Updated: time.Now(),
		Peer: ha.PeerView{Node: "b", Role: ha.RoleStandby, Management: "192.0.2.102", Eligible: true}})
	for p, data := range map[string][]byte{hanode.Path: y, ha.StatusFile: st} {
		if err := writeFile(e.s.cfg.root(p), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	c, r := e.do(t, "GET", "/api/v1/ha", tok, nil)
	var out haStatusAnswer
	if c != 200 || json.Unmarshal(r, &out) != nil || !out.Paired || out.Stale || out.Role != "active" || out.Status.Role != "active" ||
		!out.Status.Peer.Eligible || out.Status.Peer.Role != "standby" || out.Peer.Management != "192.0.2.102" {
		t.Fatalf("paired: %d %s", c, r)
	}
	// the target is active already: nothing is handed over
	if c, r = e.do(t, "POST", "/api/v1/ha/switchover", tok, map[string]any{"target": "a"}); c != 200 || !strings.Contains(string(r), "active already") {
		t.Fatalf("already: %d %s", c, r)
	}
	// no controller socket
	if c, r = e.do(t, "POST", "/api/v1/ha/switchover", tok, map[string]any{"target": "b"}); c != 503 {
		t.Fatalf("no controller: %d %s", c, r)
	}
	if c, _ = e.do(t, "POST", "/api/v1/ha/pairing/offer", tok, nil); c != 409 {
		t.Fatalf("offer on a paired node: %d", c)
	}
}
