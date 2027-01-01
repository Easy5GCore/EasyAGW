// Package network is the small part of EasyIMS's internal/network that the
// HA pairing (internal/hapair) needs, adapted to EasyAGW: the names of the
// networkd files deploy/network.sh writes, the pair link's files and the
// floating service address. EasyAGW has no network model of its own.
package network

// The persistent networkd files of deploy/network.sh: 10-twag0.network,
// 10-dummy-node.network and the pair link's 10-ha0.*. The transit file is
// 20-<TRANSIT_IF>.network and does NOT carry FilePrefix.
const (
	NetworkDir = "/etc/systemd/network"
	FilePrefix = "10-"
)

// Interface kinds.
const (
	KindEthernet = "ethernet"
	KindDummy    = "dummy"
)

// Routing protocols and advertisement kinds.
const (
	ProtoOSPF         = "ospf"
	ProtoBGP          = "bgp"
	AdvServiceAddress = "service-address"
)

// Rendered is one networkd file, by base name inside NetworkDir.
type Rendered struct {
	Name    string `json:"name"`
	Content string `json:"content"`
}

// Model is what the pairing reads of a host's network.
type Model struct {
	Interfaces []Interface `json:"interfaces"`
	Routing    *Routing    `json:"routing,omitempty"`
}

// Interface is one link.
type Interface struct {
	Name      string   `json:"name"`
	Kind      string   `json:"kind"`
	Enabled   bool     `json:"enabled"`
	Addresses []string `json:"addresses"` // static, in CIDR form
}

// Routing is what the host announces.
type Routing struct {
	Advertise []Advertised `json:"advertise"`
}

// Advertised is one announced prefix.
type Advertised struct {
	Prefix    string   `json:"prefix"` // CIDR
	Kind      string   `json:"kind"`
	Interface string   `json:"interface,omitempty"`
	Via       []string `json:"via"` // ospf, bgp
}
