package gretunnel

import (
	"errors"
	"fmt"
	"hash/fnv"
	"log/slog"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/vectorcore/twag/internal/metrics"
)

// Link is the kernel side of the tunnels (netlink on Linux, a fake in tests).
type Link interface {
	// Add creates the tunnel device to remote, enslaves it to the bridge and
	// brings it up. It returns the name of the device that is the bridge port.
	Add(spec Spec) (port string, err error)
	// Remove deletes the tunnel created by Add.
	Remove(spec Spec) error
	// Stats reads the device counters of a tunnel.
	Stats(spec Spec) (Stats, error)
	// FDB maps a learned station MAC (lower-case, colon form) to the bridge
	// port it was learned on.
	FDB() (map[string]string, error)
}

// Sender returns a GRE packet to an AP (keepalive reflection).
type Sender interface {
	SendTo(gre []byte, dst net.IP) error
}

// Spec is one tunnel to create.
type Spec struct {
	Name      string // device name, derived from the remote address
	Local     net.IP
	Remote    net.IP
	Key       uint32 // 0 = keyless
	InnerVLAN int    // 0 = untagged inside the tunnel
	MTU       int
	Isolated  bool
}

// Stats are the kernel counters of a tunnel device.
type Stats struct{ RxPackets, TxPackets, RxBytes, TxBytes uint64 }

// Options are the parameters of a Manager. AllowedSources and IdleTimeout are
// live: Reload replaces them.
type Options struct {
	Local            net.IP
	AllowedSources   []*net.IPNet
	IdleTimeout      time.Duration
	InnerVLAN        int
	Key              uint32
	MTU              int
	Isolated         bool
	ReflectKeepalive bool
}

// Tunnel is the state of one learned AP tunnel.
type Tunnel struct {
	Remote     net.IP
	Name       string
	Port       string
	FirstSeen  time.Time
	LastSeen   time.Time
	Packets    uint64 // GRE packets seen from the AP in userspace (a sample of the data path: the raw socket gets a copy)
	Keepalives uint64
	spec       Spec
}

// View is the read-only form of a tunnel for the admin API.
type View struct {
	Remote     string `json:"ap_address"`
	Interface  string `json:"interface"`
	FirstSeen  string `json:"first_seen"`
	LastSeen   string `json:"last_seen"`
	IdleSecs   int    `json:"idle_seconds"`
	RxPackets  uint64 `json:"rx_packets"`
	TxPackets  uint64 `json:"tx_packets"`
	RxBytes    uint64 `json:"rx_bytes"`
	TxBytes    uint64 `json:"tx_bytes"`
	Keepalives uint64 `json:"keepalives"`
	Sessions   int    `json:"sessions"`
}

// Outcome of HandlePacket (also the metric label of tunnel events).
const (
	OutcomeKnown     = "known"
	OutcomeLearned   = "learned"
	OutcomeReflected = "keepalive_reflected"
	OutcomeSource    = "rejected_source"
	OutcomeFrame     = "rejected_frame"
	OutcomeError     = "error"
)

// Manager keeps the tunnel table.
type Manager struct {
	log  *slog.Logger
	link Link
	send Sender
	now  func() time.Time

	mu      sync.Mutex
	opts    Options
	tunnels map[string]*Tunnel // by remote IPv4 string
}

// NewManager builds a manager. send may be nil (no keepalive reflection).
func NewManager(opts Options, link Link, send Sender, log *slog.Logger) *Manager {
	return &Manager{log: log, link: link, send: send, now: time.Now, opts: opts, tunnels: map[string]*Tunnel{}}
}

// SetSender installs the keepalive sender (the raw socket).
func (m *Manager) SetSender(s Sender) {
	m.mu.Lock()
	m.send = s
	m.mu.Unlock()
}

// Reload replaces the live options (allow list, idle timeout). A tunnel whose
// AP is no longer allowed is removed at the next Sweep.
func (m *Manager) Reload(allowed []*net.IPNet, idle time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.opts.AllowedSources, m.opts.IdleTimeout = allowed, idle
}

func (m *Manager) allowed(ip net.IP) bool {
	for _, n := range m.opts.AllowedSources {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// DeviceName gives the tunnel device a stable name from the AP address
// (15 characters at most): gre-<8 hex digits of the IPv4 address>.
func DeviceName(remote net.IP) string {
	r := remote.To4()
	if r == nil {
		h := fnv.New32a()
		_, _ = h.Write(remote)
		return fmt.Sprintf("gre-%08x", h.Sum32())
	}
	return fmt.Sprintf("gre-%02x%02x%02x%02x", r[0], r[1], r[2], r[3])
}

// HandlePacket processes one GRE packet (no outer IP header) that arrived from
// src. It learns the tunnel of an allowed AP from the first valid packet,
// refreshes a known tunnel and reflects keepalives. It never forwards user
// frames: the kernel tunnel device does that.
func (m *Manager) HandlePacket(src net.IP, gre []byte) string {
	src4 := src.To4()
	if src4 == nil {
		return m.count(OutcomeFrame)
	}
	hdr, payload, err := ParseHeader(gre)
	if err != nil {
		return m.count(OutcomeFrame)
	}
	m.mu.Lock()
	opts := m.opts
	t := m.tunnels[src4.String()]
	m.mu.Unlock()
	if opts.Key != 0 && (!hdr.HasKey || hdr.Key != opts.Key) {
		return m.count(OutcomeFrame)
	}
	keepalive := IsKeepalive(hdr, payload, src4)
	if !keepalive && hdr.Protocol != ProtoTEB {
		return m.count(OutcomeFrame)
	}
	if t == nil {
		if !m.allowed(src4) {
			return m.count(OutcomeSource)
		}
		if !keepalive {
			f, err := ParseEthernet(payload)
			if err != nil || !innerVLANOK(opts.InnerVLAN, f.VLAN) {
				return m.count(OutcomeFrame)
			}
		}
		return m.learn(src4, keepalive, gre)
	}
	m.mu.Lock()
	t.LastSeen = m.now()
	t.Packets++
	if keepalive {
		t.Keepalives++
	}
	m.mu.Unlock()
	if keepalive {
		return m.reflect(src4, gre)
	}
	return OutcomeKnown
}

func innerVLANOK(want, got int) bool {
	if want == 0 {
		return got == -1
	}
	return got == want
}

func (m *Manager) count(outcome string) string {
	metrics.TunnelEvents.Inc(outcome)
	return outcome
}

func (m *Manager) reflect(src net.IP, gre []byte) string {
	m.mu.Lock()
	send, on := m.send, m.opts.ReflectKeepalive
	m.mu.Unlock()
	if !on || send == nil {
		return OutcomeKnown
	}
	if err := send.SendTo(gre, src); err != nil {
		m.log.Warn("GRE keepalive reflection failed", "ap_address", src.String(), "error", err)
		return m.count(OutcomeError)
	}
	return m.count(OutcomeReflected)
}

func (m *Manager) learn(src net.IP, keepalive bool, gre []byte) string {
	spec := Spec{Name: DeviceName(src), Local: m.opts.Local, Remote: append(net.IP(nil), src...), Key: m.opts.Key,
		InnerVLAN: m.opts.InnerVLAN, MTU: m.opts.MTU, Isolated: m.opts.Isolated}
	m.mu.Lock()
	if _, ok := m.tunnels[src.String()]; ok { // lost a race with another packet
		m.mu.Unlock()
		return OutcomeKnown
	}
	m.mu.Unlock()
	port, err := m.link.Add(spec)
	if err != nil {
		m.log.Warn("GRE tunnel could not be created", "ap_address", src.String(), "error", err)
		return m.count(OutcomeError)
	}
	now := m.now()
	m.mu.Lock()
	m.tunnels[src.String()] = &Tunnel{Remote: spec.Remote, Name: spec.Name, Port: port, FirstSeen: now, LastSeen: now, Packets: 1, spec: spec}
	m.mu.Unlock()
	m.log.Info("GRE tunnel learned", "ap_address", src.String(), "interface", spec.Name, "inner_vlan", spec.InnerVLAN)
	metrics.TunnelEvents.Inc(OutcomeLearned)
	if keepalive {
		m.reflect(src, gre)
	}
	return OutcomeLearned
}

// Sweep removes tunnels idle for longer than the idle timeout and those whose
// AP left the allow list. It returns the AP addresses removed.
func (m *Manager) Sweep() []string {
	m.mu.Lock()
	now, opts := m.now(), m.opts
	var drop []*Tunnel
	for k, t := range m.tunnels {
		if !m.allowed(t.Remote) || (opts.IdleTimeout > 0 && now.Sub(t.LastSeen) > opts.IdleTimeout) {
			drop = append(drop, t)
			delete(m.tunnels, k)
		}
	}
	m.mu.Unlock()
	var out []string
	for _, t := range drop {
		if err := m.link.Remove(t.spec); err != nil {
			m.log.Warn("GRE tunnel removal failed", "ap_address", t.Remote.String(), "error", err)
		}
		m.log.Info("GRE tunnel removed", "ap_address", t.Remote.String(), "interface", t.Name, "reason", "idle or no longer allowed")
		metrics.TunnelEvents.Inc("removed_idle")
		out = append(out, t.Remote.String())
	}
	sort.Strings(out)
	return out
}

// Close removes every tunnel (shutdown).
func (m *Manager) Close() error {
	m.mu.Lock()
	all := make([]*Tunnel, 0, len(m.tunnels))
	for _, t := range m.tunnels {
		all = append(all, t)
	}
	m.tunnels = map[string]*Tunnel{}
	m.mu.Unlock()
	var errs []error
	for _, t := range all {
		if err := m.link.Remove(t.spec); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Count is the number of tunnels in the table.
func (m *Manager) Count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.tunnels)
}

// Snapshot lists the tunnels. sessionMACs are the station MACs of the
// sessions; each is attributed to the tunnel whose port the bridge learned it on.
func (m *Manager) Snapshot(sessionMACs []string) []View {
	fdb, _ := m.link.FDB()
	perPort := map[string]int{}
	for _, mac := range sessionMACs {
		if port, ok := fdb[strings.ToLower(strings.ReplaceAll(mac, "-", ":"))]; ok {
			perPort[port]++
		}
	}
	m.mu.Lock()
	ts := make([]*Tunnel, 0, len(m.tunnels))
	for _, t := range m.tunnels {
		ts = append(ts, t)
	}
	now := m.now()
	m.mu.Unlock()
	out := make([]View, 0, len(ts))
	for _, t := range ts {
		st, _ := m.link.Stats(t.spec)
		m.mu.Lock()
		v := View{Remote: t.Remote.String(), Interface: t.Name, FirstSeen: t.FirstSeen.UTC().Format(time.RFC3339),
			LastSeen: t.LastSeen.UTC().Format(time.RFC3339), IdleSecs: int(now.Sub(t.LastSeen).Seconds()),
			RxPackets: st.RxPackets, TxPackets: st.TxPackets, RxBytes: st.RxBytes, TxBytes: st.TxBytes,
			Keepalives: t.Keepalives, Sessions: perPort[t.Port]}
		m.mu.Unlock()
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Remote < out[j].Remote })
	return out
}
