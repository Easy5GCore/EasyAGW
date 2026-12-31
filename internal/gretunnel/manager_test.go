package gretunnel

import (
	"errors"
	"log/slog"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/vectorcore/twag/internal/metrics"
)

type fakeLink struct {
	mu      sync.Mutex
	added   []Spec
	removed []string
	addErr  error
	fdb     map[string]string
	stats   Stats
}

func (l *fakeLink) Add(s Spec) (string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.addErr != nil {
		return "", l.addErr
	}
	l.added = append(l.added, s)
	if s.InnerVLAN > 0 {
		return s.Name + ".v", nil
	}
	return s.Name, nil
}
func (l *fakeLink) Remove(s Spec) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.removed = append(l.removed, s.Name)
	return nil
}
func (l *fakeLink) Stats(Spec) (Stats, error)       { return l.stats, nil }
func (l *fakeLink) FDB() (map[string]string, error) { return l.fdb, nil }

type fakeSender struct {
	mu   sync.Mutex
	sent [][]byte
	dst  []net.IP
}

func (s *fakeSender) SendTo(gre []byte, dst net.IP) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sent = append(s.sent, append([]byte(nil), gre...))
	s.dst = append(s.dst, dst)
	return nil
}

type fataler interface{ Fatal(...any) }

func subnets(t fataler, cidrs ...string) []*net.IPNet {
	var out []*net.IPNet
	for _, c := range cidrs {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, n)
	}
	return out
}

func newTestManager(t *testing.T, mod func(*Options)) (*Manager, *fakeLink, *fakeSender, *time.Time) {
	t.Helper()
	opts := Options{Local: net.ParseIP("192.0.2.1"), AllowedSources: subnets(t, "198.51.100.0/24"), IdleTimeout: time.Minute,
		MTU: 1462, Isolated: true, ReflectKeepalive: true}
	if mod != nil {
		mod(&opts)
	}
	link, send := &fakeLink{}, &fakeSender{}
	m := NewManager(opts, link, send, slog.New(slog.DiscardHandler))
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	m.now = func() time.Time { return now }
	return m, link, send, &now
}

func teb(vlan int) []byte {
	return Encapsulate(ProtoTEB, nil, nil, Frame{Dst: macA, Src: macB, VLAN: vlan, EtherType: 0x0800, Payload: ipv4Payload()}.Marshal())
}

func TestTunnelIsLearnedFromTheFirstPacketOfAnAllowedAP(t *testing.T) {
	m, link, _, _ := newTestManager(t, nil)
	ap := net.ParseIP("198.51.100.7")
	if got := m.HandlePacket(ap, teb(-1)); got != OutcomeLearned {
		t.Fatalf("first packet: %s", got)
	}
	if len(link.added) != 1 {
		t.Fatalf("%d tunnels created", len(link.added))
	}
	s := link.added[0]
	if !s.Remote.Equal(ap) || !s.Local.Equal(net.ParseIP("192.0.2.1")) || s.Name != "gre-c6336407" || s.MTU != 1462 || !s.Isolated || s.InnerVLAN != 0 {
		t.Fatalf("spec %+v", s)
	}
	if got := m.HandlePacket(ap, teb(-1)); got != OutcomeKnown {
		t.Fatalf("second packet: %s", got)
	}
	if len(link.added) != 1 || m.Count() != 1 {
		t.Fatalf("created %d tunnels, table %d: a known AP must not create another", len(link.added), m.Count())
	}
}

func TestPacketsFromOutsideTheAllowListAreRefused(t *testing.T) {
	m, link, _, _ := newTestManager(t, nil)
	before := metrics.Default.Value("easyagw_tunnel_events_total", OutcomeSource)
	if got := m.HandlePacket(net.ParseIP("203.0.113.9"), teb(-1)); got != OutcomeSource {
		t.Fatalf("outcome %s", got)
	}
	if len(link.added) != 0 || m.Count() != 0 {
		t.Fatal("a tunnel was created for a source outside tunnel.allowed_source_subnets")
	}
	if metrics.Default.Value("easyagw_tunnel_events_total", OutcomeSource) != before+1 {
		t.Fatal("rejected_source not counted")
	}
}

func TestOnlyEthernetFramesLearnATunnel(t *testing.T) {
	m, link, _, _ := newTestManager(t, nil)
	ap := net.ParseIP("198.51.100.7")
	for name, pkt := range map[string][]byte{
		"ip payload":      Encapsulate(ProtoIPv4, nil, nil, ipv4Payload()), // not addressed to the AP: not a keepalive
		"garbage":         {1, 2},
		"truncated frame": Encapsulate(ProtoTEB, nil, nil, []byte{1, 2, 3}),
	} {
		if got := m.HandlePacket(ap, pkt); got != OutcomeFrame {
			t.Errorf("%s: %s", name, got)
		}
	}
	if len(link.added) != 0 {
		t.Fatal("tunnel learned from a non-Ethernet packet")
	}
	if got := m.HandlePacket(net.ParseIP("2001:db8::1"), teb(-1)); got != OutcomeFrame {
		t.Fatalf("ipv6 source: %s", got)
	}
}

func TestInnerVLANIsEnforcedAtLearning(t *testing.T) {
	m, link, _, _ := newTestManager(t, func(o *Options) { o.InnerVLAN = 120 })
	ap := net.ParseIP("198.51.100.7")
	if got := m.HandlePacket(ap, teb(-1)); got != OutcomeFrame {
		t.Fatalf("untagged frame with inner_vlan 120: %s", got)
	}
	if got := m.HandlePacket(ap, teb(30)); got != OutcomeFrame {
		t.Fatalf("wrong tag: %s", got)
	}
	if got := m.HandlePacket(ap, teb(120)); got != OutcomeLearned {
		t.Fatalf("right tag: %s", got)
	}
	if link.added[0].InnerVLAN != 120 {
		t.Fatalf("spec %+v", link.added[0])
	}
	// and the other way: untagged expected, tagged arrives
	m2, _, _, _ := newTestManager(t, nil)
	if got := m2.HandlePacket(ap, teb(120)); got != OutcomeFrame {
		t.Fatalf("tagged frame with inner_vlan 0: %s", got)
	}
}

func TestGREKeyIsRequiredWhenConfigured(t *testing.T) {
	m, link, _, _ := newTestManager(t, func(o *Options) { o.Key = 4242 })
	ap := net.ParseIP("198.51.100.7")
	if got := m.HandlePacket(ap, teb(-1)); got != OutcomeFrame {
		t.Fatalf("keyless packet: %s", got)
	}
	wrong, right := uint32(1), uint32(4242)
	f := Frame{Dst: macA, Src: macB, VLAN: -1, EtherType: 0x0800, Payload: ipv4Payload()}.Marshal()
	if got := m.HandlePacket(ap, Encapsulate(ProtoTEB, &wrong, nil, f)); got != OutcomeFrame {
		t.Fatalf("wrong key: %s", got)
	}
	if got := m.HandlePacket(ap, Encapsulate(ProtoTEB, &right, nil, f)); got != OutcomeLearned {
		t.Fatalf("right key: %s", got)
	}
	if link.added[0].Key != 4242 {
		t.Fatalf("spec %+v", link.added[0])
	}
}

func TestKeepaliveIsReflectedToTheAP(t *testing.T) {
	m, link, send, _ := newTestManager(t, nil)
	ap := net.ParseIP("198.51.100.7")
	inner := ipv4Payload()
	copy(inner[16:20], ap.To4())
	ka := Encapsulate(ProtoIPv4, nil, nil, inner)
	if got := m.HandlePacket(ap, ka); got != OutcomeLearned { // an AP may start with its keepalive
		t.Fatalf("first keepalive: %s", got)
	}
	if got := m.HandlePacket(ap, ka); got != OutcomeReflected {
		t.Fatalf("second keepalive: %s", got)
	}
	if len(link.added) != 1 || len(send.sent) != 2 { // the learning one is answered too
		t.Fatalf("tunnels %d, reflections %d", len(link.added), len(send.sent))
	}
	if string(send.sent[1]) != string(ka) || !send.dst[1].Equal(ap) {
		t.Fatal("the keepalive must go back unchanged to the AP that sent it")
	}
	if v := m.Snapshot(nil); v[0].Keepalives != 1 {
		t.Fatalf("keepalives %d", v[0].Keepalives)
	}
}

func TestKeepaliveReflectionCanBeTurnedOff(t *testing.T) {
	m, _, send, _ := newTestManager(t, func(o *Options) { o.ReflectKeepalive = false })
	ap := net.ParseIP("198.51.100.7")
	inner := ipv4Payload()
	copy(inner[16:20], ap.To4())
	ka := Encapsulate(ProtoIPv4, nil, nil, inner)
	m.HandlePacket(ap, ka)
	m.HandlePacket(ap, ka)
	if len(send.sent) != 0 {
		t.Fatal("reflected with reflect_keepalive off")
	}
}

func TestIdleTunnelsAreRemoved(t *testing.T) {
	m, link, _, now := newTestManager(t, nil)
	a, b := net.ParseIP("198.51.100.7"), net.ParseIP("198.51.100.8")
	m.HandlePacket(a, teb(-1))
	m.HandlePacket(b, teb(-1))
	*now = now.Add(45 * time.Second)
	m.HandlePacket(b, teb(-1)) // b is busy
	*now = now.Add(30 * time.Second)
	if removed := m.Sweep(); len(removed) != 1 || removed[0] != "198.51.100.7" {
		t.Fatalf("removed %v, want only the idle 198.51.100.7", removed)
	}
	if len(link.removed) != 1 || m.Count() != 1 {
		t.Fatalf("link removed %v, table %d", link.removed, m.Count())
	}
	// the idle AP comes back: learned again
	if got := m.HandlePacket(a, teb(-1)); got != OutcomeLearned {
		t.Fatalf("after removal: %s", got)
	}
}

func TestReloadedAllowListRemovesTunnelsOfDisallowedAPs(t *testing.T) {
	m, _, _, _ := newTestManager(t, nil)
	m.HandlePacket(net.ParseIP("198.51.100.7"), teb(-1))
	m.Reload(subnets(t, "203.0.113.0/24"), time.Minute)
	if removed := m.Sweep(); len(removed) != 1 {
		t.Fatalf("removed %v", removed)
	}
	if got := m.HandlePacket(net.ParseIP("198.51.100.7"), teb(-1)); got != OutcomeSource {
		t.Fatalf("after reload: %s", got)
	}
}

func TestLinkFailureIsReportedAndRetried(t *testing.T) {
	m, link, _, _ := newTestManager(t, nil)
	ap := net.ParseIP("198.51.100.7")
	link.addErr = errors.New("operation not permitted")
	if got := m.HandlePacket(ap, teb(-1)); got != OutcomeError || m.Count() != 0 {
		t.Fatalf("%s, table %d", got, m.Count())
	}
	link.addErr = nil
	if got := m.HandlePacket(ap, teb(-1)); got != OutcomeLearned {
		t.Fatalf("retry: %s", got)
	}
}

func TestSnapshotCountsSessionsPerTunnelFromTheBridgeFDB(t *testing.T) {
	m, link, _, _ := newTestManager(t, nil)
	m.HandlePacket(net.ParseIP("198.51.100.7"), teb(-1))
	m.HandlePacket(net.ParseIP("198.51.100.8"), teb(-1))
	link.fdb = map[string]string{"aa:bb:cc:dd:ee:01": "gre-c6336407", "aa:bb:cc:dd:ee:02": "gre-c6336407", "aa:bb:cc:dd:ee:03": "gre-c6336408"}
	link.stats = Stats{RxPackets: 10, TxPackets: 20, RxBytes: 1000, TxBytes: 2000}
	v := m.Snapshot([]string{"AA-BB-CC-DD-EE-01", "aa:bb:cc:dd:ee:02", "aa:bb:cc:dd:ee:03", "aa:bb:cc:dd:ee:99"})
	if len(v) != 2 || v[0].Remote != "198.51.100.7" || v[0].Sessions != 2 || v[1].Sessions != 1 {
		t.Fatalf("view %+v", v)
	}
	if v[0].RxPackets != 10 || v[0].TxBytes != 2000 || v[0].Interface != "gre-c6336407" {
		t.Fatalf("counters %+v", v[0])
	}
}

func TestCloseRemovesAllTunnels(t *testing.T) {
	m, link, _, _ := newTestManager(t, nil)
	m.HandlePacket(net.ParseIP("198.51.100.7"), teb(-1))
	m.HandlePacket(net.ParseIP("198.51.100.8"), teb(-1))
	if err := m.Close(); err != nil || len(link.removed) != 2 || m.Count() != 0 {
		t.Fatalf("err=%v removed=%v table=%d", err, link.removed, m.Count())
	}
}
