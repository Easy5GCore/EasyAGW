package gretunnel

import (
	"bytes"
	"errors"
	"net"
	"testing"
)

var (
	macA = net.HardwareAddr{0x02, 0, 0, 0, 0, 0x0a}
	macB = net.HardwareAddr{0x02, 0, 0, 0, 0, 0x0b}
)

func ipv4Payload() []byte {
	return []byte{0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0, 10, 10, 0, 1, 10, 10, 0, 2}
}

func TestEncapsulateDecapsulateUntaggedFrame(t *testing.T) {
	f := Frame{Dst: macA, Src: macB, VLAN: -1, EtherType: 0x0800, Payload: ipv4Payload()}
	gre := Encapsulate(ProtoTEB, nil, nil, f.Marshal())
	if gre[0] != 0 || gre[2] != 0x65 || gre[3] != 0x58 {
		t.Fatalf("header % x: want flags 0, protocol 0x6558", gre[:4])
	}
	h, got, err := ParseTEB(gre)
	if err != nil {
		t.Fatal(err)
	}
	if h.HasKey || h.HasSeq || h.Len != 4 {
		t.Fatalf("header %+v", h)
	}
	if got.VLAN != -1 || got.EtherType != 0x0800 || !bytes.Equal(got.Dst, macA) || !bytes.Equal(got.Src, macB) || !bytes.Equal(got.Payload, f.Payload) {
		t.Fatalf("frame %+v", got)
	}
}

func TestEncapsulateDecapsulateFrameWithInner8021Q(t *testing.T) {
	for _, tt := range []uint16{EtherVLAN, EtherQinQ} {
		f := Frame{Dst: macA, Src: macB, VLAN: 120, PCP: 5, TagType: tt, EtherType: 0x0806, Payload: bytes.Repeat([]byte{7}, 28)}
		raw := f.Marshal()
		if len(raw) != 14+4+28 {
			t.Fatalf("encoded %d bytes, want %d", len(raw), 14+4+28)
		}
		_, got, err := ParseTEB(Encapsulate(ProtoTEB, nil, nil, raw))
		if err != nil {
			t.Fatal(err)
		}
		if got.VLAN != 120 || got.PCP != 5 || got.TagType != tt || got.EtherType != 0x0806 || !bytes.Equal(got.Payload, f.Payload) {
			t.Fatalf("tag 0x%04x: frame %+v", tt, got)
		}
	}
}

func TestGREKeyAndSequence(t *testing.T) {
	key, seq := uint32(0xCAFE0001), uint32(77)
	f := Frame{Dst: macA, Src: macB, VLAN: -1, EtherType: 0x0800, Payload: ipv4Payload()}
	gre := Encapsulate(ProtoTEB, &key, &seq, f.Marshal())
	h, payload, err := ParseHeader(gre)
	if err != nil {
		t.Fatal(err)
	}
	if !h.HasKey || h.Key != key || !h.HasSeq || h.Seq != seq || h.Len != 12 || h.Protocol != ProtoTEB {
		t.Fatalf("header %+v", h)
	}
	if !bytes.Equal(payload, f.Marshal()) {
		t.Fatal("payload changed")
	}
}

func TestGREChecksumFieldIsSkipped(t *testing.T) {
	pkt := append([]byte{0x80, 0, 0x65, 0x58, 0xde, 0xad, 0, 0}, Frame{Dst: macA, Src: macB, VLAN: -1, EtherType: 0x0800}.Marshal()...)
	h, f, err := ParseTEB(pkt)
	if err != nil || !h.HasSum || h.Len != 8 || f.EtherType != 0x0800 {
		t.Fatalf("h=%+v f=%+v err=%v", h, f, err)
	}
}

func TestMalformedGRERejected(t *testing.T) {
	good := Encapsulate(ProtoTEB, nil, nil, Frame{Dst: macA, Src: macB, VLAN: -1, EtherType: 0x0800}.Marshal())
	cases := map[string]struct {
		pkt  []byte
		want error
	}{
		"empty":         {nil, ErrShort},
		"3 bytes":       {good[:3], ErrShort},
		"version 1":     {[]byte{0, 1, 0x65, 0x58}, ErrVersion},
		"routing bit":   {[]byte{0x40, 0, 0x65, 0x58, 0, 0, 0, 0}, ErrRouting},
		"key cut":       {[]byte{0x20, 0, 0x65, 0x58, 1, 2}, ErrShort},
		"short frame":   {Encapsulate(ProtoTEB, nil, nil, []byte{1, 2, 3}), ErrNotEthernet},
		"truncated tag": {Encapsulate(ProtoTEB, nil, nil, append(append([]byte{}, macA...), append(macB, 0x81, 0x00, 0x00)...)), ErrNotEthernet},
		"not TEB":       {Encapsulate(ProtoIPv4, nil, nil, ipv4Payload()), ErrNotEthernet},
	}
	for name, c := range cases {
		if _, _, err := ParseTEB(c.pkt); !errors.Is(err, c.want) {
			t.Errorf("%s: err = %v, want %v", name, err, c.want)
		}
	}
}

func TestKeepaliveRecognition(t *testing.T) {
	ap := net.ParseIP("198.51.100.7")
	// Cisco style: an IPv4 packet addressed to the AP, wrapped in GRE
	inner := ipv4Payload()
	copy(inner[16:20], ap.To4())
	h, payload, _ := ParseHeader(Encapsulate(ProtoIPv4, nil, nil, inner))
	if !IsKeepalive(h, payload, ap) {
		t.Fatal("GRE-wrapped IPv4 packet addressed to the sender is a keepalive")
	}
	if IsKeepalive(h, payload, net.ParseIP("198.51.100.8")) {
		t.Fatal("a packet addressed to somebody else is not a keepalive")
	}
	h2, p2, _ := ParseHeader(Encapsulate(ProtoTEB, nil, nil, inner))
	if IsKeepalive(h2, p2, ap) {
		t.Fatal("an Ethernet frame is never a keepalive")
	}
	if IsKeepalive(h, []byte{0x45, 0}, ap) {
		t.Fatal("a truncated packet is not a keepalive")
	}
}

func TestDeviceNameFitsTheInterfaceNameLimit(t *testing.T) {
	if n := DeviceName(net.ParseIP("198.51.100.7")); n != "gre-c6336407" || len(n) > 15 {
		t.Fatalf("name %q", n)
	}
	if n := DeviceName(net.ParseIP("2001:db8::1")); len(n) > 15 {
		t.Fatalf("v6 name %q", n)
	}
}
