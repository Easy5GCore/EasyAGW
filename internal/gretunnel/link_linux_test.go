package gretunnel

import (
	"fmt"
	"net"
	"os"
	"runtime"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// inNetns runs fn on a locked thread in a fresh network namespace, so the test
// never touches the host's interfaces. It skips when that is not possible
// (not root, no CAP_SYS_ADMIN, or the kernel lacks gretap/bridge).
func inNetns(t *testing.T, fn func(c *check)) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	c := &check{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread() // never unlocked: the thread ends with the goroutine, taking the namespace with it
		if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
			c.skip = fmt.Sprintf("cannot create a network namespace: %v", err)
			return
		}
		fn(c)
	}()
	<-done
	if c.skip != "" {
		t.Skip(c.skip)
	}
	if c.fail != "" {
		t.Fatal(c.fail)
	}
}

// check collects a failure or a skip from the namespace goroutine; testing.T
// must not be used from there.
type check struct{ skip, fail string }

func (c *check) Skipf(f string, a ...any)  { c.skip = fmt.Sprintf(f, a...); runtime.Goexit() }
func (c *check) Fatalf(f string, a ...any) { c.fail = fmt.Sprintf(f, a...); runtime.Goexit() }
func (c *check) Fatal(a ...any)            { c.fail = fmt.Sprint(a...); runtime.Goexit() }

func TestNetlinkLinkCreatesGretapOnTheBridgeInAnIsolatedNamespace(t *testing.T) {
	inNetns(t, func(t *check) {
		if err := EnsureBridge("br-agw", BridgeMAC("node-a")); err != nil {
			t.Skipf("no bridge support here: %v", err)
		}
		lo, _ := netlink.LinkByName("lo")
		_ = netlink.LinkSetUp(lo)
		if err := netlink.AddrAdd(lo, &netlink.Addr{IPNet: &net.IPNet{IP: net.ParseIP("192.0.2.1"), Mask: net.CIDRMask(32, 32)}}); err != nil {
			t.Fatal(err)
		}
		br, _ := netlink.LinkByName("br-agw")
		if got := br.Attrs().HardwareAddr.String(); got != BridgeMAC("node-a").String() {
			t.Fatalf("bridge MAC %s", got)
		}
		nl := &NetlinkLink{Bridge: "br-agw"}
		spec := Spec{Name: DeviceName(net.ParseIP("198.51.100.7")), Local: net.ParseIP("192.0.2.1"), Remote: net.ParseIP("198.51.100.7"), MTU: 1462, Isolated: true}
		port, err := nl.Add(spec)
		if err != nil {
			t.Skipf("gretap not available here: %v", err)
		}
		l, err := netlink.LinkByName(port)
		if err != nil || l.Type() != "gretap" || l.Attrs().MasterIndex != br.Attrs().Index || l.Attrs().MTU != 1462 {
			t.Fatalf("port %v err %v", l, err)
		}
		if _, err := nl.Stats(spec); err != nil {
			t.Fatal(err)
		}
		if _, err := nl.FDB(); err != nil {
			t.Fatal(err)
		}
		// a stale device of an earlier run is removed, a second Add is idempotent
		if _, err := nl.Add(spec); err != nil {
			t.Fatalf("second Add: %v", err)
		}
		if n, err := RemoveStale(); err != nil || n != 1 {
			t.Fatalf("RemoveStale = %d, %v", n, err)
		}
		if err := nl.Remove(spec); err != nil {
			t.Fatalf("Remove of a missing device: %v", err)
		}
		// with an inner VLAN the port is the vlan device
		spec2 := spec
		spec2.InnerVLAN = 120
		port2, err := nl.Add(spec2)
		if err != nil {
			t.Fatal(err)
		}
		l2, _ := netlink.LinkByName(port2)
		if l2.Type() != "vlan" || l2.Attrs().MasterIndex != br.Attrs().Index {
			t.Fatalf("vlan port %v", l2)
		}
		if err := nl.Remove(spec2); err != nil {
			t.Fatal(err)
		}
		if _, err := netlink.LinkByName(port2); err == nil {
			t.Fatal("vlan device left after Remove")
		}
	})
}

func TestRawSocketLearnsATunnelFromARealGREPacket(t *testing.T) {
	inNetns(t, func(t *check) {
		lo, _ := netlink.LinkByName("lo")
		_ = netlink.LinkSetUp(lo)
		raw, err := ListenRaw(net.ParseIP("127.0.0.1"), nilLogger())
		if err != nil {
			t.Skipf("no raw socket: %v", err)
		}
		defer raw.Close()
		link := &fakeLink{}
		m := NewManager(Options{Local: net.ParseIP("127.0.0.1"), AllowedSources: subnets(t, "127.0.0.0/8"), IdleTimeout: 0, ReflectKeepalive: true}, link, raw, nilLogger())
		raw.Serve(m)
		c, err := net.DialIP("ip4:47", &net.IPAddr{IP: net.ParseIP("127.0.0.2")}, &net.IPAddr{IP: net.ParseIP("127.0.0.1")})
		if err != nil {
			t.Skipf("cannot send GRE: %v", err)
		}
		defer c.Close()
		if _, err := c.Write(teb(-1)); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 100 && m.Count() == 0; i++ {
			sleepMS(20)
		}
		if m.Count() != 1 || len(link.added) != 1 || !link.added[0].Remote.Equal(net.ParseIP("127.0.0.2")) {
			t.Fatalf("table %d, created %+v", m.Count(), link.added)
		}
	})
}
