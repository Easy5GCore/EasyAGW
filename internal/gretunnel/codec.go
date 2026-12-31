// Package gretunnel terminates Ethernet-over-GRE tunnels (SoftGRE / EoGRE)
// from access points.
//
// The data path is the kernel's: one gretap device per learned AP, enslaved
// to the access bridge, so the DHCP server, the ARP proxy and the S2a user
// plane of the daemon see a normal Ethernet segment (exactly as on an access
// VLAN). Userspace only learns tunnels from the first GRE packet of an AP,
// enforces the allow list, answers keepalives and removes idle tunnels. This
// file is the wire format: GRE (RFC 2784/2890) and the Ethernet frame inside,
// with or without one 802.1Q tag.
package gretunnel

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
)

// GRE protocol types.
const (
	// ProtoTEB is Transparent Ethernet Bridging (RFC 1701 / IANA 0x6558):
	// the GRE payload is an Ethernet frame. SoftGRE and EoGRE use it.
	ProtoTEB uint16 = 0x6558
	// ProtoIPv4 is an IPv4 packet (Cisco style keepalives use it).
	ProtoIPv4 uint16 = 0x0800
)

// Ethernet types.
const (
	EtherVLAN uint16 = 0x8100 // 802.1Q
	EtherQinQ uint16 = 0x88a8 // 802.1ad service tag
)

// GRE flag bits (first octet).
const (
	flagChecksum = 0x80
	flagRouting  = 0x40
	flagKey      = 0x20
	flagSeq      = 0x10
)

// Header is a decoded GRE header.
type Header struct {
	Protocol uint16
	HasKey   bool
	Key      uint32
	HasSeq   bool
	Seq      uint32
	HasSum   bool
	// Len is the encoded length of the header.
	Len int
}

// Errors of the decoder.
var (
	ErrShort       = errors.New("gre: packet too short")
	ErrVersion     = errors.New("gre: version is not 0")
	ErrRouting     = errors.New("gre: routing present (RFC 1701 source routing is not supported)")
	ErrNotEthernet = errors.New("gre: payload is not an Ethernet frame")
)

// ParseHeader decodes a GRE header and returns the payload that follows it.
func ParseHeader(b []byte) (Header, []byte, error) {
	var h Header
	if len(b) < 4 {
		return h, nil, ErrShort
	}
	flags := b[0]
	if b[1]&0x07 != 0 {
		return h, nil, ErrVersion
	}
	if flags&flagRouting != 0 {
		return h, nil, ErrRouting
	}
	h.Protocol = binary.BigEndian.Uint16(b[2:4])
	off := 4
	if flags&flagChecksum != 0 {
		if len(b) < off+4 {
			return h, nil, ErrShort
		}
		h.HasSum = true
		off += 4 // checksum and reserved1
	}
	if flags&flagKey != 0 {
		if len(b) < off+4 {
			return h, nil, ErrShort
		}
		h.HasKey, h.Key = true, binary.BigEndian.Uint32(b[off:])
		off += 4
	}
	if flags&flagSeq != 0 {
		if len(b) < off+4 {
			return h, nil, ErrShort
		}
		h.HasSeq, h.Seq = true, binary.BigEndian.Uint32(b[off:])
		off += 4
	}
	h.Len = off
	return h, b[off:], nil
}

// Encapsulate builds a GRE packet (without the outer IP header). key and seq
// are optional; the checksum is not used.
func Encapsulate(proto uint16, key *uint32, seq *uint32, payload []byte) []byte {
	n := 4
	var flags byte
	if key != nil {
		flags |= flagKey
		n += 4
	}
	if seq != nil {
		flags |= flagSeq
		n += 4
	}
	out := make([]byte, n, n+len(payload))
	out[0] = flags
	binary.BigEndian.PutUint16(out[2:4], proto)
	off := 4
	if key != nil {
		binary.BigEndian.PutUint32(out[off:], *key)
		off += 4
	}
	if seq != nil {
		binary.BigEndian.PutUint32(out[off:], *seq)
	}
	return append(out, payload...)
}

// Frame is an Ethernet frame with its optional single VLAN tag split out.
type Frame struct {
	Dst, Src  net.HardwareAddr
	VLAN      int    // -1 when untagged, else the VID (0..4095)
	PCP       uint8  // priority of the tag
	TagType   uint16 // EtherVLAN or EtherQinQ when tagged
	EtherType uint16 // the type after the tag
	Payload   []byte
}

// ParseEthernet decodes an Ethernet frame with at most one 802.1Q (or 802.1ad)
// tag, as carried inside a SoftGRE/EoGRE tunnel.
func ParseEthernet(b []byte) (Frame, error) {
	f := Frame{VLAN: -1}
	if len(b) < 14 {
		return f, fmt.Errorf("%w: %d bytes", ErrNotEthernet, len(b))
	}
	f.Dst = append(net.HardwareAddr(nil), b[0:6]...)
	f.Src = append(net.HardwareAddr(nil), b[6:12]...)
	et := binary.BigEndian.Uint16(b[12:14])
	rest := b[14:]
	if et == EtherVLAN || et == EtherQinQ {
		if len(rest) < 4 {
			return f, fmt.Errorf("%w: truncated 802.1Q tag", ErrNotEthernet)
		}
		tci := binary.BigEndian.Uint16(rest[0:2])
		f.TagType, f.VLAN, f.PCP = et, int(tci&0x0fff), uint8(tci>>13)
		et = binary.BigEndian.Uint16(rest[2:4])
		rest = rest[4:]
	}
	f.EtherType, f.Payload = et, rest
	return f, nil
}

// Marshal encodes the frame, with its tag when VLAN >= 0.
func (f Frame) Marshal() []byte {
	out := make([]byte, 0, 18+len(f.Payload))
	out = append(out, f.Dst...)
	out = append(out, f.Src...)
	if f.VLAN >= 0 {
		tt := f.TagType
		if tt == 0 {
			tt = EtherVLAN
		}
		var tag [4]byte
		binary.BigEndian.PutUint16(tag[0:2], tt)
		binary.BigEndian.PutUint16(tag[2:4], uint16(f.PCP)<<13|uint16(f.VLAN)&0x0fff)
		out = append(out, tag[:]...)
	}
	var et [2]byte
	binary.BigEndian.PutUint16(et[:], f.EtherType)
	out = append(out, et[:]...)
	return append(out, f.Payload...)
}

// ParseTEB decodes a GRE packet that must carry an Ethernet frame.
func ParseTEB(b []byte) (Header, Frame, error) {
	h, payload, err := ParseHeader(b)
	if err != nil {
		return h, Frame{VLAN: -1}, err
	}
	if h.Protocol != ProtoTEB {
		return h, Frame{VLAN: -1}, fmt.Errorf("%w: protocol type 0x%04x", ErrNotEthernet, h.Protocol)
	}
	f, err := ParseEthernet(payload)
	return h, f, err
}

// IsKeepalive reports whether a GRE packet is a Cisco style keepalive: an IPv4
// packet (protocol type 0x0800) whose destination is the sender of the GRE
// packet itself. The sender expects it to come straight back; the peer returns
// the GRE payload unchanged and the sender's tunnel decapsulates it. outerSrc
// is the outer IP source of the GRE packet.
func IsKeepalive(h Header, payload []byte, outerSrc net.IP) bool {
	if h.Protocol != ProtoIPv4 || len(payload) < 20 || payload[0]>>4 != 4 {
		return false
	}
	src4 := outerSrc.To4()
	return src4 != nil && net.IP(payload[16:20]).Equal(src4)
}
