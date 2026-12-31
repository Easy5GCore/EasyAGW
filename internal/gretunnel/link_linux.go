package gretunnel

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// NetlinkLink creates gretap devices and puts them on an access bridge.
type NetlinkLink struct {
	Bridge string
}

// BridgeMAC is a stable locally administered MAC for the access bridge, from
// the node name. A bridge takes the lowest MAC of its ports unless it is set,
// and the ARP proxy and the DHCP server learn the interface MAC at start.
func BridgeMAC(node string) net.HardwareAddr {
	sum := sha256.Sum256([]byte("easyagw-bridge:" + node))
	mac := net.HardwareAddr(sum[:6])
	mac[0] = (mac[0] | 0x02) &^ 0x01 // locally administered, unicast
	return mac
}

// EnsureBridge creates the access bridge when it is missing and brings it up.
// It never gives the bridge an address: the gateway IP is answered by the ARP
// proxy, as on an access VLAN. rp_filter is turned off on it (best effort).
func EnsureBridge(name string, mac net.HardwareAddr) error {
	l, err := netlink.LinkByName(name)
	if err != nil {
		var nf netlink.LinkNotFoundError
		if !errors.As(err, &nf) {
			return fmt.Errorf("look up bridge %s: %w", name, err)
		}
		br := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: name, HardwareAddr: mac}}
		if err := netlink.LinkAdd(br); err != nil {
			return fmt.Errorf("create bridge %s: %w", name, err)
		}
		if l, err = netlink.LinkByName(name); err != nil {
			return fmt.Errorf("look up bridge %s: %w", name, err)
		}
	} else if l.Type() != "bridge" {
		return fmt.Errorf("access interface %s exists and is a %s, not a bridge (tunnel mode needs a bridge or a name that is free)", name, l.Type())
	}
	if err := netlink.LinkSetUp(l); err != nil {
		return fmt.Errorf("set bridge %s up: %w", name, err)
	}
	_ = os.WriteFile("/proc/sys/net/ipv4/conf/"+name+"/rp_filter", []byte("0"), 0o644)
	return nil
}

func (n *NetlinkLink) Add(s Spec) (string, error) {
	br, err := netlink.LinkByName(n.Bridge)
	if err != nil {
		return "", fmt.Errorf("bridge %s: %w", n.Bridge, err)
	}
	gt := &netlink.Gretap{
		LinkAttrs: netlink.LinkAttrs{Name: s.Name, MTU: s.MTU},
		Local:     s.Local.To4(),
		Remote:    s.Remote.To4(),
		IKey:      s.Key,
		OKey:      s.Key,
	}
	if err := netlink.LinkAdd(gt); err != nil {
		if !errors.Is(err, unix.EEXIST) {
			return "", fmt.Errorf("create gretap %s: %w", s.Name, err)
		}
	}
	link, err := netlink.LinkByName(s.Name)
	if err != nil {
		return "", fmt.Errorf("look up %s: %w", s.Name, err)
	}
	port := link
	portName := s.Name
	if s.InnerVLAN > 0 {
		portName = fmt.Sprintf("%s.%d", s.Name, s.InnerVLAN)
		if len(portName) > 15 {
			portName = portName[:15]
		}
		vl := &netlink.Vlan{LinkAttrs: netlink.LinkAttrs{Name: portName, ParentIndex: link.Attrs().Index, MTU: s.MTU}, VlanId: s.InnerVLAN}
		if err := netlink.LinkAdd(vl); err != nil && !errors.Is(err, unix.EEXIST) {
			_ = netlink.LinkDel(link)
			return "", fmt.Errorf("create vlan %s: %w", portName, err)
		}
		if port, err = netlink.LinkByName(portName); err != nil {
			_ = netlink.LinkDel(link)
			return "", fmt.Errorf("look up %s: %w", portName, err)
		}
		if err := netlink.LinkSetUp(link); err != nil {
			_ = netlink.LinkDel(link)
			return "", fmt.Errorf("set %s up: %w", s.Name, err)
		}
	}
	fail := func(what string, err error) (string, error) {
		_ = netlink.LinkDel(link) // deleting the gretap also deletes its vlan device
		return "", fmt.Errorf("%s %s: %w", what, portName, err)
	}
	if err := netlink.LinkSetMaster(port, br); err != nil {
		return fail("enslave", err)
	}
	if s.Isolated {
		if err := netlink.LinkSetIsolated(port, true); err != nil {
			return fail("isolate", err)
		}
	}
	if err := netlink.LinkSetUp(port); err != nil {
		return fail("set up", err)
	}
	if s.InnerVLAN == 0 {
		return s.Name, nil
	}
	return portName, nil
}

func (n *NetlinkLink) Remove(s Spec) error {
	l, err := netlink.LinkByName(s.Name)
	if err != nil {
		var nf netlink.LinkNotFoundError
		if errors.As(err, &nf) {
			return nil
		}
		return err
	}
	return netlink.LinkDel(l)
}

func (n *NetlinkLink) Stats(s Spec) (Stats, error) {
	l, err := netlink.LinkByName(s.Name)
	if err != nil {
		return Stats{}, err
	}
	st := l.Attrs().Statistics
	if st == nil {
		return Stats{}, nil
	}
	return Stats{RxPackets: st.RxPackets, TxPackets: st.TxPackets, RxBytes: st.RxBytes, TxBytes: st.TxBytes}, nil
}

func (n *NetlinkLink) FDB() (map[string]string, error) {
	br, err := netlink.LinkByName(n.Bridge)
	if err != nil {
		return nil, err
	}
	names := map[int]string{}
	links, err := netlink.LinkList()
	if err != nil {
		return nil, err
	}
	for _, l := range links {
		names[l.Attrs().Index] = l.Attrs().Name
	}
	neighs, err := netlink.NeighList(br.Attrs().Index, unix.AF_BRIDGE)
	if err != nil {
		// FDB entries are on the ports (master = bridge): list every port.
		neighs = nil
	}
	out := map[string]string{}
	for _, l := range links {
		if l.Attrs().MasterIndex != br.Attrs().Index {
			continue
		}
		ns, err := netlink.NeighList(l.Attrs().Index, unix.AF_BRIDGE)
		if err != nil {
			continue
		}
		neighs = append(neighs, ns...)
	}
	for _, ne := range neighs {
		if len(ne.HardwareAddr) == 6 && ne.Flags&netlink.NTF_SELF == 0 {
			if name, ok := names[ne.LinkIndex]; ok && name != n.Bridge {
				out[strings.ToLower(ne.HardwareAddr.String())] = name
			}
		}
	}
	return out, nil
}

// RemoveStale deletes the gre-* tunnel devices a previous run left behind (a
// crash or kill): the new process has no table for them, so it would never age
// them out. It returns how many it removed.
func RemoveStale() (int, error) {
	links, err := netlink.LinkList()
	if err != nil {
		return 0, err
	}
	n := 0
	for _, l := range links {
		if l.Type() == "gretap" && strings.HasPrefix(l.Attrs().Name, "gre-") && !strings.Contains(l.Attrs().Name, ".") {
			if err := netlink.LinkDel(l); err == nil {
				n++
			}
		}
	}
	return n, nil
}
