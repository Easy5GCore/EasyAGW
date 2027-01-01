package network

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/Easy5GCore/EasyCore-HA/hanode"
)

const header = "# Managed by EasyAGW. Edits here are overwritten.\n"

// HA is one node's view of its pair, for rendering.
type HA struct {
	Node hanode.Node
	// Active is true while the node holds the floating addresses.
	Active bool
	// Cost is the OSPF cost of the floating interfaces while active.
	Cost int
}

// FloatingFiles are the floating addresses by the name of the persistent
// .network file of their interface: every IPv4 /32 on a dummy except the
// node's own loopback and link address (the peer's count as this node's own).
func (h *HA) FloatingFiles(m Model) map[string][]string {
	out := map[string][]string{}
	for _, f := range m.Interfaces {
		if f.Kind != KindDummy {
			continue
		}
		for _, a := range f.Addresses {
			p, err := netip.ParsePrefix(a)
			if err != nil || !p.Addr().Is4() || p.Bits() != 32 {
				continue
			}
			if own := h.Node.Own(p.Addr()); own == h.Node.Loopback || own == h.Node.Link {
				continue
			}
			name := FilePrefix + f.Name + ".network"
			out[name] = append(out[name], a)
		}
	}
	return out
}

// LinkFiles are the pair link's networkd files: WireGuard ha0 to the
// peer's transit address, with the node-unique link /32s inside.
func (h *HA) LinkFiles() []Rendered {
	n := h.Node
	nd := &ini{}
	nd.section("NetDev")
	nd.kv("Name", hanode.LinkInterface)
	nd.kv("Kind", "wireguard")
	nd.kv("Description", "EasyAGW HA pair link (encrypted)")
	nd.section("WireGuard")
	nd.kv("PrivateKeyFile", hanode.WireGuardKeyFile)
	nd.kv("ListenPort", hanode.WireGuardPort)
	nd.section("WireGuardPeer")
	nd.kv("PublicKey", strings.TrimSpace(n.Peer.WireGuardKey))
	nd.kv("Endpoint", fmt.Sprintf("%s:%d", n.Peer.Transit, hanode.WireGuardPort))
	nd.kv("AllowedIPs", prefix32(n.Peer.Link))
	nd.kv("PersistentKeepalive", 10)
	nw := &ini{}
	nw.section("Match")
	nw.kv("Name", hanode.LinkInterface)
	nw.section("Link")
	nw.kv("RequiredForOnline", "no")
	nw.section("Network")
	nw.kv("Description", "EasyAGW HA pair link: heartbeat and replication only; never announced")
	nw.kv("DHCP", "no")
	nw.kv("LinkLocalAddressing", "no")
	nw.kv("IPv6AcceptRA", "no")
	nw.kv("Address", prefix32(n.Link))
	nw.section("Route")
	nw.kv("Destination", prefix32(n.Peer.Link))
	f := func(kind string, w *ini) Rendered {
		return Rendered{Name: FilePrefix + hanode.LinkInterface + "." + kind, Content: header + strings.TrimPrefix(w.b.String(), "\n")}
	}
	return []Rendered{f("netdev", nd), f("network", nw)}
}

func prefix32(a netip.Addr) string { return netip.PrefixFrom(a, 32).String() }

type ini struct{ b strings.Builder }

func (w *ini) section(name string) { fmt.Fprintf(&w.b, "\n[%s]\n", name) }
func (w *ini) kv(k string, v any)  { fmt.Fprintf(&w.b, "%s=%v\n", k, v) }
