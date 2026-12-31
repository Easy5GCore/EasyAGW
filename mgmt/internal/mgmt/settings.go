package mgmt

// The site file by API (deploy/site.env.example is the reference): the envelope of the ePDG's settings API. A write
// changes the file (nothing else); apply runs the kit's scripts as a job; a network change arms a confirm window and
// is put back when it is not confirmed.

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Field describes one key of the kit's site file.
type Field struct {
	Key      string `json:"key"`
	Group    string `json:"group" doc:"service, access, network, pair"`
	Kind     string `json:"kind" doc:"ipv4, ipv4list, cidrlist, iface, int, enum, text, plmn, ospfkey, secret, apn"`
	Label    string `json:"label"`
	Help     string `json:"help"`
	Required bool   `json:"required"`
	PerNode  bool   `json:"per_node"`
	// Network keys change the host's network: applying them arms the confirm window.
	Network bool     `json:"network"`
	Secret  bool     `json:"secret"`
	Enum    []string `json:"enum,omitempty"`
	Default string   `json:"default,omitempty"`
}

// Fields is the whole site-file model, in the file's order.
var Fields = []Field{
	{Key: "TWAG_IP", Group: "service", Kind: "ipv4", Label: "Gateway Service Address", Help: "The floating address the access points send RADIUS to (UDP 1812 and 1813); the active node of a pair holds it.", Required: true, Network: true},
	{Key: "NODE_LOOPBACK", Group: "service", Kind: "ipv4", Label: "Node Loopback", Help: "This node's own /32, announced into OSPF: the source of S2a GTP-C and GTP-U and the Diameter identity towards the AAA. Required on a pair node.", PerNode: true, Network: true},
	{Key: "AAA_IP", Group: "service", Kind: "ipv4", Label: "AAA Address", Help: "The AAA's Diameter address (STa): the ePDG pair's AAA.", Required: true},
	{Key: "AAA_PORT", Group: "service", Kind: "int", Label: "AAA Port", Help: "TCP port of the AAA's Diameter listener.", Default: "3868"},
	{Key: "PGW_GTPC_IP", Group: "service", Kind: "ipv4", Label: "Core SMF/PGW-C GTP-C Address", Help: "The S2a peer.", Required: true},
	{Key: "PGW_GTPU_IP", Group: "service", Kind: "ipv4", Label: "Core GTP-U Address", Help: "The PGW user-plane address. Empty: the GTP-C address."},
	{Key: "MCC", Group: "service", Kind: "plmn", Label: "MCC", Help: "Home PLMN, 3 digits.", Required: true},
	{Key: "MNC", Group: "service", Kind: "plmn", Label: "MNC", Help: "Home PLMN, 2 or 3 digits. Keep the leading zero: its length is the PLMN's.", Required: true},
	{Key: "DEFAULT_APN", Group: "service", Kind: "apn", Label: "Default APN", Help: "The APN a Wi-Fi session gets when no SSID policy names one.", Default: "wifi"},
	{Key: "S2A_SOURCE", Group: "service", Kind: "enum", Enum: []string{"node", "service"}, Label: "S2a Source Address", Help: "node: S2a GTP-C and GTP-U leave from the node loopback, so each node of a pair is its own GTP peer of the SMF. service: from the gateway service address.", Default: "node"},
	{Key: "STA_IDENTITY", Group: "service", Kind: "enum", Enum: []string{"node", "shared"}, Label: "STa Identity", Help: "node: each node its own Diameter Origin-Host. shared: one Origin-Host for the pair.", Default: "node"},
	{Key: "ACCESS_MODE", Group: "access", Kind: "enum", Enum: []string{"auth_only", "tunnel", "vlan"}, Label: "Access Mode", Help: "auth_only: the AP keeps its own network and sends RADIUS or RadSec only (no VLAN, no access NIC). tunnel: SoftGRE/EoGRE to the tunnel address. vlan: an 802.1Q VLAN on the access NIC. An SSID or AP group of the live config can use another mode.", Default: "auth_only", Network: true},
	{Key: "DHCP_INTERFACE_MTU", Group: "access", Kind: "int", Label: "DHCP Interface MTU", Help: "DHCP option 26 for the phones, 576 to 9000. Empty: not sent."},
	{Key: "AUTH_ONLY_SESSION_TIMEOUT", Group: "access", Kind: "int", Label: "Auth-Only Session Timeout (Seconds)", Help: "An auth_only session with no accounting for this long is ended. Empty: the RADIUS Session-Timeout plus 300."},
	{Key: "ACCESS_IF", Group: "access", Kind: "iface", Label: "Access Interface", Help: "vlan: the NIC on the access points' VLAN. tunnel: the bridge's name (default br-agw). auth_only: leave empty, the gateway has no access NIC.", PerNode: true, Network: true},
	{Key: "ACCESS_VLAN", Group: "access", Kind: "int", Label: "Access VLAN", Help: "A VLAN sub-interface of the access NIC is used when set; it is also the RADIUS VLAN returned to the access point. Empty: the NIC untagged.", Network: true},
	{Key: "ACCESS_GATEWAY_IP", Group: "access", Kind: "ipv4", Label: "Virtual Gateway", Help: "The gateway address the phones get from DHCP; the active node answers for it. Required when the site has an access side (vlan, tunnel or an access NIC)."},
	{Key: "ACCESS_NETMASK", Group: "access", Kind: "ipv4", Label: "Access Netmask"},
	{Key: "ACCESS_DNS", Group: "access", Kind: "ipv4list", Label: "DNS Servers", Help: "Optional fallback for DHCP, space separated. The DNN's DNS servers from the PGW (PCO) are handed out first when present."},
	{Key: "DHCP_LEASE_SEC", Group: "access", Kind: "int", Label: "DHCP Lease (Seconds)", Default: "600"},
	{Key: "WIFI_POOL", Group: "access", Kind: "cidrlist", Label: "Wi-Fi UE Pool", Help: "The pool the PGW assigns from (one network). The virtual gateway is inside it. It is never imported from OSPF here.", Network: true},
	{Key: "RADIUS_SECRET", Group: "access", Kind: "secret", Label: "RADIUS Shared Secret", Help: "For access points without a secret of their own (8 to 128 characters). Per-AP secrets are a live setting of the gateway (Config).", Required: true, Secret: true},
	{Key: "AP_SUBNETS", Group: "access", Kind: "cidrlist", Label: "Access Point Networks", Help: "The networks the access points send RADIUS from. Space separated.", Required: true},
	{Key: "GTP_TABLE", Group: "access", Kind: "int", Label: "GTP Routing Table", Help: "The table the daemon fills with the default route into gtp0 for the UE addresses.", Default: "210"},
	{Key: "RADSEC_ENABLED", Group: "radsec", Kind: "enum", Enum: []string{"no", "yes"}, Label: "RadSec", Help: "RADIUS over TLS on TCP 2083 (RFC 6614). Needs the certificates in place: POST /api/v1/radsec/stage and /activate.", Default: "no", Network: true},
	{Key: "RADSEC_LISTEN", Group: "radsec", Kind: "hostport", Label: "RadSec Listen Address", Help: "IPv4:port the RadSec listener binds.", Default: "0.0.0.0:2083", Network: true},
	{Key: "RADSEC_CERT", Group: "radsec", Kind: "radsecpath", Label: "RadSec Server Certificate File", Help: "A file directly under /etc/easyagw/radsec/ (the certificate API writes it).", Default: "/etc/easyagw/radsec/server.pem"},
	{Key: "RADSEC_KEY", Group: "radsec", Kind: "radsecpath", Label: "RadSec Server Key File", Help: "A file directly under /etc/easyagw/radsec/.", Default: "/etc/easyagw/radsec/server.key"},
	{Key: "RADSEC_CLIENT_CA", Group: "radsec", Kind: "radsecpath", Label: "RadSec Client CA File", Help: "The CA that signed the APs' (or the controller's) certificates. A file directly under /etc/easyagw/radsec/.", Default: "/etc/easyagw/radsec/ap-ca.pem"},
	{Key: "RADSEC_REQUIRE_CLIENT_CERT", Group: "radsec", Kind: "enum", Enum: []string{"yes", "no"}, Label: "Require Client Certificate", Help: "no accepts any TLS client (a lab only).", Default: "yes"},
	{Key: "TUNNEL_ENABLED", Group: "tunnel", Kind: "enum", Enum: []string{"yes", "no"}, Label: "Tunnel Terminator", Help: "Empty: on when the access mode is tunnel. yes also accepts tunnels while the default mode is another one (an SSID or AP group uses tunnel).", Network: true},
	{Key: "TUNNEL_LOCAL_IP", Group: "tunnel", Kind: "ipv4", Label: "Tunnel Endpoint Address", Help: "The /32 the APs send GRE to (it answers ping), announced by OSPF. Empty: the gateway service address. On a pair node it must be that address.", Network: true},
	{Key: "TUNNEL_ALLOWED_SOURCES", Group: "tunnel", Kind: "cidrlist", Label: "Tunnel Allowed Sources", Help: "The outer source networks a tunnel may be learned from. Required when the tunnel terminator is on. GRE has no authentication: keep it tight.", Network: true},
	{Key: "TUNNEL_IDLE_TIMEOUT", Group: "tunnel", Kind: "int", Label: "Tunnel Idle Timeout (Seconds)", Help: "A tunnel with no traffic this long is removed. 0 never.", Default: "300"},
	{Key: "TUNNEL_INNER_VLAN", Group: "tunnel", Kind: "int", Label: "Inner VLAN", Help: "Accept only this 802.1Q tag inside the tunnel and strip it. 0: untagged.", Default: "0"},
	{Key: "TUNNEL_GRE_KEY", Group: "tunnel", Kind: "int", Label: "GRE Key", Help: "Every tunnel must carry this key. 0: keyless.", Default: "0"},
	{Key: "TUNNEL_MTU", Group: "tunnel", Kind: "int", Label: "Tunnel MTU", Help: "576 to 9000; 1462 fits a 1500 byte outer path.", Default: "1462"},
	{Key: "TUNNEL_MANAGE_BRIDGE", Group: "tunnel", Kind: "enum", Enum: []string{"yes", "no"}, Label: "Daemon Makes The Bridge", Help: "yes: the daemon makes the access bridge and the kit makes no access interface. no: the kit makes it with networkd. One owner.", Default: "yes", Network: true},
	{Key: "TUNNEL_PORT_ISOLATION", Group: "tunnel", Kind: "enum", Enum: []string{"yes", "no"}, Label: "Port Isolation", Help: "Phones on different APs cannot reach each other through the bridge.", Default: "yes"},
	{Key: "TUNNEL_REFLECT_KEEPALIVE", Group: "tunnel", Kind: "enum", Enum: []string{"yes", "no"}, Label: "Reflect GRE Keepalives", Help: "Answer Cisco style GRE-in-GRE keepalives.", Default: "yes"},
	{Key: "NODE_NAME", Group: "network", Kind: "text", Label: "Host Name", Help: "Also the FRR host name and the Diameter node name.", PerNode: true, Network: true},
	{Key: "TRANSIT_IF", Group: "network", Kind: "iface", Label: "Transit Interface", Help: "The second NIC; the management NIC stays with your netplan.", Required: true, PerNode: true, Network: true},
	{Key: "TRANSIT_IP", Group: "network", Kind: "ipv4", Label: "Transit Address", Required: true, PerNode: true, Network: true},
	{Key: "TRANSIT_PREFIX", Group: "network", Kind: "int", Label: "Transit Prefix Length", Default: "24", Network: true},
	{Key: "TRANSIT_GW", Group: "network", Kind: "ipv4", Label: "Transit Gateway", Required: true, Network: true},
	{Key: "TRANSIT_MTU", Group: "network", Kind: "int", Label: "Transit MTU", Network: true},
	{Key: "TRANSIT_TABLE", Group: "network", Kind: "int", Label: "Transit Routing Table", Help: "For traffic sourced from the service /32s. Not 200 (the ePDG's) and not the GTP table.", Default: "211", Network: true},
	{Key: "OSPF_AREA", Group: "network", Kind: "text", Label: "OSPF Area", Default: "0.0.0.0", Network: true},
	{Key: "OSPF_IMPORT_NETS", Group: "network", Kind: "cidrlist", Label: "OSPF Import Networks", Help: "Networks whose /32s OSPF may install here. Space separated.", Required: true, Network: true},
	{Key: "OSPF_DENY_NETS", Group: "network", Kind: "cidrlist", Label: "OSPF Deny Networks", Help: "Networks OSPF must never install. The Wi-Fi pool is always denied.", Network: true},
	{Key: "OSPF_AUTH_KEY", Group: "network", Kind: "ospfkey", Label: "OSPF Authentication Key", Help: "A message-digest (MD5) key for the transit link, 1 to 16 characters. Empty: no authentication.", Network: true, Secret: true},
	{Key: "OSPF_HELLO", Group: "network", Kind: "int", Label: "OSPF Hello Interval", Help: "Seconds, 1 to 65535. Empty: 10.", Network: true},
	{Key: "OSPF_DEAD", Group: "network", Kind: "int", Label: "OSPF Dead Interval", Help: "Seconds, longer than the hello interval. Empty: 40.", Network: true},
	{Key: "OSPF_COST", Group: "network", Kind: "int", Label: "OSPF Interface Cost", Help: "1 to 65535. Empty: the default.", Network: true},
	{Key: "OSPF_BFD", Group: "network", Kind: "enum", Enum: []string{"yes", "no"}, Label: "OSPF BFD", Help: "BFD on the transit link. The upstream router must run BFD for OSPF on that link too.", Default: "no", Network: true},
	{Key: "OSPF_BFD_INTERVAL", Group: "network", Kind: "int", Label: "BFD Interval", Help: "Milliseconds, 10 to 60000. Empty: 1000.", Network: true},
	{Key: "OSPF_BFD_MULTIPLIER", Group: "network", Kind: "int", Label: "BFD Multiplier", Help: "2 to 255. Empty: 3.", Network: true},
	{Key: "FIREWALL", Group: "network", Kind: "enum", Enum: []string{"yes", "no"}, Label: "Firewall", Help: "nftables table easyagw_fw (policy accept): RADIUS and RadSec from the AP networks only, GRE and ping to the tunnel address from the allowed sources only, CoA/DM 3799 out.", Default: "yes", Network: true},
	{Key: "MGMT_IP", Group: "pair", Kind: "ipv4", Label: "Management Address", Help: "Where the management API listens (port 8443).", PerNode: true},
	{Key: "NODE_ID", Group: "pair", Kind: "enum", Enum: []string{"a", "b"}, Label: "Node Letter", Help: "Set on a pair node only.", PerNode: true},
	{Key: "PEER_NODE_NAME", Group: "pair", Kind: "text", Label: "Peer Host Name", PerNode: true},
	{Key: "PEER_MGMT_IP", Group: "pair", Kind: "ipv4", Label: "Peer Management Address", PerNode: true},
	{Key: "PEER_TRANSIT_IP", Group: "pair", Kind: "ipv4", Label: "Peer Transit Address", PerNode: true},
	{Key: "PEER_LOOPBACK", Group: "pair", Kind: "ipv4", Label: "Peer Loopback", PerNode: true},
}

var fieldByKey = func() map[string]Field {
	m := map[string]Field{}
	for _, f := range Fields {
		m[f.Key] = f
	}
	return m
}()

// parseSite reads KEY=VALUE lines the way deploy/lib.sh read_site does: comments, a trailing # comment, one pair of
// double quotes, unknown keys refused.
func parseSite(data string) (map[string]string, error) {
	out := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(data))
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		k, v, ok := strings.Cut(line, "=")
		k = strings.Join(strings.Fields(k), "")
		if k == "" || strings.HasPrefix(k, "#") {
			continue
		}
		if !ok {
			v = ""
		}
		if i := strings.Index(v, "#"); i >= 0 {
			v = v[:i]
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
			v = v[1 : len(v)-1]
		}
		if _, known := fieldByKey[k]; !known {
			return nil, fmt.Errorf("line %d: unknown setting %s", n, k)
		}
		out[k] = v
	}
	return out, nil
}

func (s *Server) readSite() (map[string]string, error) {
	b, err := os.ReadFile(s.cfg.Site)
	if err != nil {
		return map[string]string{}, err
	}
	return parseSite(string(b))
}

var (
	reIface  = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`)
	reName   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]*$`)
	reAPN    = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,61}[A-Za-z0-9])?$`)
	reSecret = regexp.MustCompile(`^[A-Za-z0-9._+/=@%^~:,-]{8,128}$`)
	reOSPFKy = regexp.MustCompile(`^[A-Za-z0-9._+/=@%^~:,-]{1,16}$`)
	// reRadsecPath: the directory the certificate API writes to; the same rule as deploy/lib.sh radsec_path.
	reRadsecPath = regexp.MustCompile(`^/etc/easyagw/radsec/[A-Za-z0-9._-]+$`)
)

func cidrOK(c string) bool {
	_, err := netip.ParsePrefix(c)
	return err == nil && strings.Contains(c, ".")
}
func ipOK(c string) bool { a, err := netip.ParseAddr(c); return err == nil && a.Is4() }

// validateValue checks one value by the field's kind (empty is always valid: required keys are checked by validateSite).
func validateValue(f Field, v string) error {
	if v == "" {
		return nil
	}
	if f.Kind != "secret" && f.Kind != "ospfkey" && strings.ContainsAny(v, "\n\r\"#$`\\") {
		return errors.New("must not contain a newline, quote, # or shell characters")
	}
	switch f.Kind {
	case "ipv4":
		if !ipOK(v) {
			return errors.New("is not an IPv4 address")
		}
	case "ipv4list":
		for _, x := range strings.Fields(v) {
			if !ipOK(x) {
				return fmt.Errorf("%q is not an IPv4 address", x)
			}
		}
	case "cidrlist":
		for _, x := range strings.Fields(v) {
			if !cidrOK(x) {
				return fmt.Errorf("%q is not a CIDR", x)
			}
		}
		if f.Key == "WIFI_POOL" && len(strings.Fields(v)) != 1 {
			return errors.New("is one network")
		}
	case "iface":
		if !reIface.MatchString(v) {
			return errors.New("is not an interface name")
		}
	case "int":
		n, err := strconv.Atoi(v)
		if err != nil || strconv.Itoa(n) != v || n < 0 {
			return errors.New("is not a number")
		}
		lo, hi := 0, 65535
		switch f.Key {
		case "AAA_PORT":
			lo = 1
		case "ACCESS_VLAN":
			lo, hi = 1, 4094
		case "DHCP_LEASE_SEC":
			lo, hi = 60, 86400
		case "GTP_TABLE", "TRANSIT_TABLE":
			lo, hi = 1, 252
		case "TRANSIT_PREFIX":
			lo, hi = 8, 30
		case "TRANSIT_MTU":
			lo, hi = 576, 9216
		case "OSPF_HELLO", "OSPF_DEAD", "OSPF_COST":
			lo = 1
		case "OSPF_BFD_INTERVAL":
			lo, hi = 10, 60000
		case "OSPF_BFD_MULTIPLIER":
			lo, hi = 2, 255
		case "DHCP_INTERFACE_MTU", "TUNNEL_MTU":
			lo, hi = 576, 9000
		case "AUTH_ONLY_SESSION_TIMEOUT":
			hi = 999999
		case "TUNNEL_IDLE_TIMEOUT":
			hi = 86400
		case "TUNNEL_INNER_VLAN":
			hi = 4094
		case "TUNNEL_GRE_KEY":
			hi = 4294967295
		}
		if n < lo || n > hi {
			return fmt.Errorf("must be %d to %d", lo, hi)
		}
	case "hostport":
		h, p, ok := strings.Cut(v, ":")
		n, err := strconv.Atoi(p)
		if !ok || !ipOK(h) || err != nil || n < 1 || n > 65535 {
			return errors.New("must be IPv4:port")
		}
	case "radsecpath":
		if !reRadsecPath.MatchString(v) {
			return errors.New("must be a file directly under /etc/easyagw/radsec/")
		}
	case "ospfkey":
		if !reOSPFKy.MatchString(v) {
			return errors.New("must be 1 to 16 characters (letters, digits and . _ + / = @ % ^ ~ : , -)")
		}
	case "secret":
		if !reSecret.MatchString(v) {
			return errors.New("must be 8 to 128 characters (letters, digits and . _ + / = @ % ^ ~ : , -)")
		}
	case "apn":
		if !reAPN.MatchString(v) {
			return errors.New("is not an APN")
		}
	case "enum":
		for _, e := range f.Enum {
			if v == e {
				return nil
			}
		}
		return fmt.Errorf("must be one of %s", strings.Join(f.Enum, ", "))
	case "plmn":
		re := map[string]string{"MCC": `^[0-9]{3}$`, "MNC": `^[0-9]{2,3}$`}[f.Key]
		if !regexp.MustCompile(re).MatchString(v) {
			return errors.New("has the wrong number of digits")
		}
	case "text":
		if f.Key == "OSPF_AREA" {
			if !ipOK(v) {
				return errors.New("is not an area in dotted form (0.0.0.0)")
			}
		} else if !reName.MatchString(v) {
			return errors.New("is not a host name")
		}
	}
	return nil
}

// withDefaults returns vals with the defaults of the empty keys filled in.
func withDefaults(vals map[string]string) map[string]string {
	out := map[string]string{}
	for _, f := range Fields {
		v := vals[f.Key]
		if v == "" {
			v = f.Default
		}
		out[f.Key] = v
	}
	return out
}

func prefixOf(mask string) (int, bool) {
	a, err := netip.ParseAddr(mask)
	if err != nil || !a.Is4() {
		return 0, false
	}
	b := a.As4()
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	n, seen0 := 0, false
	for i := 31; i >= 0; i-- {
		if v>>uint(i)&1 == 1 {
			if seen0 {
				return 0, false
			}
			n++
		} else {
			seen0 = true
		}
	}
	return n, true
}

// accessPlan derives what deploy/lib.sh check_site derives: whether the tunnel terminator is on, and whether the site has an
// access side (DHCP and ARP on an access interface: vlan, tunnel, or an NIC given). v has the defaults filled in.
func accessPlan(v map[string]string) (tunnelOn, accessSide bool) {
	tunnelOn = v["ACCESS_MODE"] == "tunnel" || v["TUNNEL_ENABLED"] == "yes"
	accessSide = v["ACCESS_MODE"] != "auth_only" || tunnelOn || v["ACCESS_IF"] != ""
	return tunnelOn, accessSide
}

// validateSite checks the whole file: every value, the required keys, and the keys that depend on each other. The same
// rules as deploy/lib.sh check_site and network.sh.
func validateSite(raw map[string]string) []string {
	v := withDefaults(raw)
	var errs []string
	add := func(f string, a ...any) { errs = append(errs, fmt.Sprintf(f, a...)) }
	for _, f := range Fields {
		if err := validateValue(f, v[f.Key]); err != nil {
			add("%s %s", f.Key, err)
		}
		if f.Required && v[f.Key] == "" {
			add("%s is required", f.Key)
		}
	}
	if len(errs) > 0 {
		return errs
	}
	if v["TWAG_IP"] == v["AAA_IP"] {
		add("TWAG_IP and AAA_IP must be two addresses")
	}
	if v["NODE_LOOPBACK"] != "" && v["TWAG_IP"] == v["NODE_LOOPBACK"] {
		add("TWAG_IP and NODE_LOOPBACK must be two addresses")
	}
	if (v["S2A_SOURCE"] == "node" || v["STA_IDENTITY"] == "node" || v["NODE_ID"] != "") && v["NODE_LOOPBACK"] == "" {
		add("NODE_LOOPBACK is required: the node's own S2a GTP peer and Diameter identity (and a pair node's address)")
	}
	tunnelOn, accessSide := accessPlan(v)
	if v["ACCESS_MODE"] == "tunnel" && v["TUNNEL_ENABLED"] == "no" {
		add("ACCESS_MODE=tunnel needs the tunnel terminator: TUNNEL_ENABLED must not be no")
	}
	if tunnelOn {
		if v["ACCESS_VLAN"] != "" {
			add("ACCESS_VLAN cannot be used with the tunnel terminator: the access interface is a bridge of GRE ports (TUNNEL_INNER_VLAN is the tag inside the tunnel)")
		}
		local := orStr(v["TUNNEL_LOCAL_IP"], v["TWAG_IP"])
		if local == v["NODE_LOOPBACK"] {
			add("TUNNEL_LOCAL_IP and NODE_LOOPBACK must be two addresses")
		}
		if v["NODE_ID"] != "" && local != v["TWAG_IP"] {
			add("on a pair node TUNNEL_LOCAL_IP must be TWAG_IP (the floating address the HA controller moves): leave it empty")
		}
		if v["TUNNEL_ALLOWED_SOURCES"] == "" {
			add("TUNNEL_ALLOWED_SOURCES is required when the tunnel terminator is on (an empty list would let any host open a tunnel)")
		}
	}
	if v["ACCESS_MODE"] == "vlan" && v["ACCESS_IF"] == "" {
		add("ACCESS_IF is required when ACCESS_MODE is vlan")
	}
	if accessSide {
		for _, k := range []string{"ACCESS_GATEWAY_IP", "ACCESS_NETMASK"} {
			if v[k] == "" {
				add("%s is required when the site has an access side (vlan, tunnel or an access NIC)", k)
			}
		}
		if v["ACCESS_NETMASK"] != "" {
			if p, ok := prefixOf(v["ACCESS_NETMASK"]); !ok || p < 8 || p > 30 {
				add("ACCESS_NETMASK must be a contiguous /8 to /30 netmask")
			}
		}
		if v["WIFI_POOL"] != "" {
			if pool, err := netip.ParsePrefix(v["WIFI_POOL"]); err == nil {
				if gw, err := netip.ParseAddr(v["ACCESS_GATEWAY_IP"]); err == nil && !pool.Contains(gw) {
					add("ACCESS_GATEWAY_IP %s is not inside WIFI_POOL %s", gw, pool)
				}
			}
		}
	} else if v["ACCESS_VLAN"] != "" {
		add("ACCESS_VLAN needs ACCESS_IF (the NIC the VLAN sits on)")
	}
	if v["GTP_TABLE"] == v["TRANSIT_TABLE"] {
		add("GTP_TABLE and TRANSIT_TABLE must differ")
	}
	if accessSide && !tunnelOn && v["TRANSIT_IF"] == v["ACCESS_IF"] {
		add("TRANSIT_IF and ACCESS_IF must be two NICs")
	}
	if v["OSPF_HELLO"] != "" || v["OSPF_DEAD"] != "" {
		h, d := 10, 40
		if v["OSPF_HELLO"] != "" {
			h, _ = strconv.Atoi(v["OSPF_HELLO"])
		}
		if v["OSPF_DEAD"] != "" {
			d, _ = strconv.Atoi(v["OSPF_DEAD"])
		}
		if d <= h {
			add("OSPF_DEAD (%d) must be longer than OSPF_HELLO (%d)", d, h)
		}
	}
	return errs
}

// radsecFilesMissing: RadSec on needs its certificate files in place when the settings are applied (the daemon fails to start
// without them). install.sh makes a self-signed server certificate by itself; the client CA cannot be made up, so it is
// checked here: stage it first (POST /api/v1/radsec/stage, then /activate).
func (s *Server) radsecFilesMissing(raw map[string]string) []string {
	v := withDefaults(raw)
	if v["RADSEC_ENABLED"] != "yes" {
		return nil
	}
	var errs []string
	if v["RADSEC_REQUIRE_CLIENT_CERT"] != "no" {
		if _, err := os.Stat(s.cfg.root(v["RADSEC_CLIENT_CA"])); err != nil {
			errs = append(errs, "RADSEC_ENABLED=yes needs the client CA in "+v["RADSEC_CLIENT_CA"]+": POST /api/v1/radsec/stage (client_ca), then /api/v1/radsec/activate, or set RADSEC_REQUIRE_CLIENT_CERT=no (lab only)")
		}
	}
	return errs
}

func sha(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func (s *Server) baseFile() string    { return filepath.Join(s.cfg.State, "site.env.base") }
func (s *Server) appliedFile() string { return filepath.Join(s.cfg.State, "site.env.applied") }

func redact(vals map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range vals {
		if fieldByKey[k].Secret && v != "" {
			v = "********"
		}
		out[k] = v
	}
	return out
}

// handEdits lists the keys that differ from what the API last wrote (somebody edited the file by hand).
func (s *Server) handEdits(cur map[string]string) []string {
	b, err := os.ReadFile(s.baseFile())
	if err != nil {
		return nil
	}
	base, err := parseSite(string(b))
	if err != nil {
		return nil
	}
	var out []string
	for _, f := range Fields {
		if base[f.Key] != cur[f.Key] {
			out = append(out, f.Key)
		}
	}
	return out
}

// renderedConflicts lists the kept new versions the kit wrote next to hand-edited files (<file>.new).
func (s *Server) renderedConflicts() []string {
	var out []string
	for _, root := range []string{"/etc/easyagw", "/etc/easyagw-kit", "/etc/systemd/system", "/etc/sysctl.d", "/etc/frr", "/etc/systemd/network", "/etc/nftables.d"} {
		_ = filepath.WalkDir(s.cfg.root(root), func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if !d.IsDir() && strings.HasSuffix(p, ".new") {
				out = append(out, strings.TrimPrefix(p, s.cfg.HostRoot))
			}
			return nil
		})
	}
	sort.Strings(out)
	return out
}

func (s *Server) appliedHash() string {
	b, err := os.ReadFile(s.appliedFile())
	if err != nil {
		return ""
	}
	return sha(b)
}

func (s *Server) getSettings(w http.ResponseWriter, r *http.Request, _ *Owner) {
	raw, err := os.ReadFile(s.cfg.Site)
	if err != nil {
		s.problem(w, 404, "settings.none", "no site file "+s.cfg.Site+": the kit is not installed on this node")
		return
	}
	cur, err := parseSite(string(raw))
	if err != nil {
		s.problem(w, 422, "settings.parse", err.Error())
		return
	}
	s.netMu.Lock()
	pend := s.pend
	s.netMu.Unlock()
	s.json(w, 200, map[string]any{
		"fields": Fields, "values": redact(cur), "hash": sha(raw), "hand_edited": s.handEdits(cur),
		"validation": validateSite(cur), "pending_confirm": pend.view(s.cfg.Now()), "kept_new_files": s.renderedConflicts(),
		"applied_differs": s.appliedHash() != sha(raw),
	})
}

type putSettingsIn struct {
	Values map[string]string `json:"values"`
	// Hash is the hash GET /settings returned: the write is refused when the file changed since.
	Hash string `json:"hash"`
	// AcceptHandEdits lets the write change a key somebody edited by hand.
	AcceptHandEdits bool `json:"accept_hand_edits"`
}

func (s *Server) putSettings(w http.ResponseWriter, r *http.Request, _ *Owner) {
	var in putSettingsIn
	if !s.decode(w, r, &in) {
		return
	}
	var resp map[string]any
	var status int
	var code, detail string
	_ = s.jobs.RunSync(func() error {
		resp, status, code, detail = s.writeSettings(in)
		return nil
	})
	if status != 200 {
		s.problem(w, status, code, detail)
		return
	}
	s.audit.Write(AuditEntry{Action: "settings.write", Result: "ok", Remote: clientIP(r), Detail: map[string]any{"keys": resp["changed"]}})
	s.json(w, 200, resp)
}

func (s *Server) writeSettings(in putSettingsIn) (map[string]any, int, string, string) {
	raw, err := os.ReadFile(s.cfg.Site)
	if err != nil {
		return nil, 404, "settings.none", "no site file " + s.cfg.Site
	}
	if in.Hash != "" && in.Hash != sha(raw) {
		return nil, 409, "settings.changed", "the site file changed since you read it: read it again"
	}
	cur, err := parseSite(string(raw))
	if err != nil {
		return nil, 422, "settings.parse", err.Error()
	}
	next := map[string]string{}
	for k, v := range cur {
		next[k] = v
	}
	changed := []string{}
	for k, v := range in.Values {
		f, ok := fieldByKey[k]
		if !ok {
			return nil, 422, "settings.key", "unknown setting " + k
		}
		if f.Secret && v == "********" {
			continue
		}
		v = strings.TrimSpace(v)
		if err := validateValue(f, v); err != nil {
			return nil, 422, "settings.invalid", k + " " + err.Error()
		}
		if next[k] != v {
			next[k] = v
			changed = append(changed, k)
		}
	}
	sort.Strings(changed)
	if errs := validateSite(next); len(errs) > 0 {
		return nil, 422, "settings.invalid", strings.Join(errs, "; ")
	}
	// the hand-edit rule: a key somebody edited by hand since the last write is never changed silently
	if !in.AcceptHandEdits {
		hand := map[string]bool{}
		for _, k := range s.handEdits(cur) {
			hand[k] = true
		}
		var clash []string
		for _, k := range changed {
			if hand[k] {
				clash = append(clash, k)
			}
		}
		if len(clash) > 0 {
			return nil, 409, "settings.hand_edited", "edited by hand since the last write, so not changed: " + strings.Join(clash, ", ") + " (send accept_hand_edits to take your value)"
		}
	}
	if len(changed) == 0 {
		return map[string]any{"changed": changed, "hash": sha(raw), "network": false}, 200, "", ""
	}
	out := renderSite(string(raw), next, changed)
	// the site file holds the RADIUS and OSPF secrets: only root reads it
	if err := writeFile(s.cfg.Site, []byte(out), 0o600); err != nil {
		return nil, 500, "internal", err.Error()
	}
	if _, err := os.Stat(s.baseFile()); err != nil {
		_ = writeFile(s.baseFile(), raw, 0o600) // the first write: the file as it was is the base of the hand edits
	}
	_ = writeFile(s.baseFile(), []byte(out), 0o600)
	return map[string]any{"changed": changed, "hash": sha([]byte(out)), "network": s.touchesNetwork(changed)}, 200, "", ""
}

func (s *Server) touchesNetwork(keys []string) bool {
	for _, k := range keys {
		if fieldByKey[k].Network {
			return true
		}
	}
	return false
}

// renderSite changes the lines of the listed keys in the file's text and keeps everything else (the comments too).
func renderSite(raw string, vals map[string]string, keys []string) string {
	want := map[string]bool{}
	for _, k := range keys {
		want[k] = true
	}
	lines := strings.Split(strings.TrimRight(raw, "\n"), "\n")
	done := map[string]bool{}
	for i, line := range lines {
		k, _, ok := strings.Cut(line, "=")
		k = strings.TrimSpace(k)
		if !ok || strings.HasPrefix(k, "#") || !want[k] {
			continue
		}
		if vals[k] == "" {
			lines[i] = "# " + k + "=" // unset: the key stays visible as a comment
		} else {
			lines[i] = k + "=" + quoteIfNeeded(vals[k])
		}
		done[k] = true
	}
	for _, k := range keys {
		if !done[k] && vals[k] != "" {
			lines = append(lines, k+"="+quoteIfNeeded(vals[k]))
		}
	}
	return strings.Join(lines, "\n") + "\n"
}

func quoteIfNeeded(v string) string {
	if strings.ContainsAny(v, " \t") {
		return `"` + v + `"`
	}
	return v
}

type applyIn struct {
	DryRun bool `json:"dry_run"`
	// ConfirmNetwork (default true) arms the confirm window when network keys changed.
	ConfirmNetwork *bool `json:"confirm_network"`
	// Network re-runs network.sh although no network key changed: it applies what a kit update renders differently.
	Network bool `json:"network"`
}

// applyPlan is the site file last applied, and whether a network key differs from it.
func (s *Server) applyPlan(cur map[string]string) ([]byte, bool) {
	appliedRaw, _ := os.ReadFile(s.appliedFile())
	applied, _ := parseSite(string(appliedRaw))
	netChanged := len(appliedRaw) == 0
	for _, f := range Fields {
		if f.Network && applied[f.Key] != cur[f.Key] {
			netChanged = true
		}
	}
	return appliedRaw, netChanged
}

func (s *Server) kitCmd(script string, ha bool, extra ...string) Cmd {
	args := []string{"--site", s.cfg.Site}
	if ha {
		args = append(args, "--ha")
	}
	args = append(args, extra...)
	return Cmd{Name: s.cfg.deploy(script), Args: args, Managed: true}
}

func (s *Server) step(ctx context.Context, jc *JobCtx, title string, c Cmd) error {
	jc.Logf("== %s", title)
	c.Out = jc
	r, err := s.run.Run(ctx, c)
	if err != nil {
		return fmt.Errorf("%s failed (exit %d): %s", title, r.ExitCode, tail(r.Output, 6))
	}
	return nil
}

func (s *Server) applySettings(w http.ResponseWriter, r *http.Request, _ *Owner) {
	var in applyIn
	if r.ContentLength != 0 && !s.decode(w, r, &in) {
		return
	}
	raw, err := os.ReadFile(s.cfg.Site)
	if err != nil {
		s.problem(w, 404, "settings.none", "no site file "+s.cfg.Site)
		return
	}
	cur, err := parseSite(string(raw))
	if err != nil {
		s.problem(w, 422, "settings.parse", err.Error())
		return
	}
	if errs := validateSite(cur); len(errs) > 0 {
		s.problem(w, 422, "settings.invalid", strings.Join(errs, "; "))
		return
	}
	if errs := s.radsecFilesMissing(cur); len(errs) > 0 {
		s.problem(w, 422, "settings.radsec_files", strings.Join(errs, "; "))
		return
	}
	appliedRaw, netChanged := s.applyPlan(cur)
	confirm := in.ConfirmNetwork == nil || *in.ConfirmNetwork
	ha := cur["NODE_ID"] != ""
	title := "Apply the site settings"
	if in.DryRun {
		title = "Show what applying the site settings would change"
	}
	j, err := s.jobs.Submit("settings.apply", title, func(ctx context.Context, jc *JobCtx) error {
		return s.doApply(ctx, jc, raw, appliedRaw, ha, netChanged, in.Network, in.DryRun, confirm)
	})
	if err != nil {
		s.problem(w, 429, "busy", err.Error())
		return
	}
	s.audit.Write(AuditEntry{Action: "settings.apply", Target: j.ID, Result: "queued", Remote: clientIP(r), Detail: map[string]any{"dry_run": in.DryRun, "network_changed": netChanged, "network": in.Network}})
	s.json(w, 202, map[string]any{"job_id": j.ID, "network_changed": netChanged, "network_rerender": in.Network || netChanged, "confirm_armed": netChanged && confirm && !in.DryRun})
}

func (s *Server) doApply(ctx context.Context, jc *JobCtx, siteRaw, prevApplied []byte, ha, netChanged, rerender, dry, confirm bool) error {
	var dryArg []string
	if dry {
		dryArg = []string{"--dry-run"}
	}
	armed := false
	if netChanged && !dry && confirm {
		s.armPending(prevApplied, ha)
		armed = true
	}
	if netChanged || rerender || dry {
		if err := s.step(ctx, jc, "network.sh: the host network", s.kitCmd("network.sh", ha, dryArg...)); err != nil {
			return err
		}
	}
	if err := s.step(ctx, jc, "install.sh: the daemon's config", s.kitCmd("install.sh", ha, append(dryArg, "--config-only")...)); err != nil {
		return err
	}
	if !dry {
		_ = writeFile(s.appliedFile(), siteRaw, 0o600)
		jc.SetResult("kept_new_files", s.renderedConflicts())
		jc.SetResult("confirm_armed", armed)
		if armed {
			jc.Logf("The network changed: confirm within %s (POST /api/v1/settings/confirm) or the previous settings come back.", s.cfg.ConfirmWindow)
		}
	}
	return nil
}

// ---- the confirm window of a network change

type pendingNet struct {
	Deadline time.Time `json:"deadline"`
	Prev     string    `json:"prev"` // the previously applied site file ("" when there was none)
	HA       bool      `json:"ha"`
	timer    *time.Timer
}

func (p *pendingNet) view(now time.Time) any {
	if p == nil {
		return nil
	}
	return map[string]any{"deadline": p.Deadline, "seconds_left": int(p.Deadline.Sub(now).Seconds())}
}

func (s *Server) pendingFile() string { return filepath.Join(s.cfg.State, "pending-network.json") }

var armMu sync.Mutex

func (s *Server) armPending(prev []byte, ha bool) {
	armMu.Lock()
	defer armMu.Unlock()
	s.netMu.Lock()
	defer s.netMu.Unlock()
	if s.pend != nil && s.pend.timer != nil {
		s.pend.timer.Stop()
	}
	p := &pendingNet{Deadline: s.cfg.Now().Add(s.cfg.ConfirmWindow), Prev: string(prev), HA: ha}
	b, _ := json.Marshal(p)
	_ = writeFile(s.pendingFile(), b, 0o600)
	p.timer = time.AfterFunc(s.cfg.ConfirmWindow, func() { s.revert("the confirm window ended") })
	s.pend = p
}

// resumePending re-arms a confirm window the API was restarted in.
func (s *Server) resumePending() {
	b, err := os.ReadFile(s.pendingFile())
	if err != nil {
		return
	}
	var p pendingNet
	if json.Unmarshal(b, &p) != nil {
		return
	}
	wait := p.Deadline.Sub(s.cfg.Now())
	if wait < 0 {
		wait = 0
	}
	s.netMu.Lock()
	s.pend = &p
	p.timer = time.AfterFunc(wait, func() { s.revert("the confirm window ended while the API was down") })
	s.netMu.Unlock()
}

func (s *Server) confirmNetwork(w http.ResponseWriter, r *http.Request, _ *Owner) {
	s.netMu.Lock()
	p := s.pend
	if p != nil && p.timer != nil {
		p.timer.Stop()
	}
	s.pend = nil
	s.netMu.Unlock()
	if p == nil {
		s.problem(w, 404, "settings.nothing_pending", "no network change waits for a confirm")
		return
	}
	_ = os.Remove(s.pendingFile())
	s.audit.Write(AuditEntry{Action: "settings.confirm", Result: "ok", Remote: clientIP(r)})
	s.json(w, 200, map[string]any{"confirmed": true})
}

func (s *Server) revertNetwork(w http.ResponseWriter, r *http.Request, _ *Owner) {
	if !s.revert("reverted by the owner") {
		s.problem(w, 404, "settings.nothing_pending", "no network change waits for a confirm")
		return
	}
	s.json(w, 202, map[string]any{"reverting": true})
}

// revert puts the previously applied site file back and runs the scripts again.
func (s *Server) revert(why string) bool {
	s.netMu.Lock()
	p := s.pend
	s.pend = nil
	s.netMu.Unlock()
	if p == nil {
		return false
	}
	_ = os.Remove(s.pendingFile())
	s.audit.Write(AuditEntry{Action: "settings.revert", Result: "started", Detail: map[string]any{"why": why}})
	if p.Prev == "" {
		return true // nothing was applied before: nothing to go back to
	}
	_, _ = s.jobs.Submit("settings.revert", "Put the previous network settings back ("+why+")", func(ctx context.Context, jc *JobCtx) error {
		if err := writeFile(s.cfg.Site, []byte(p.Prev), 0o600); err != nil {
			return err
		}
		_ = writeFile(s.baseFile(), []byte(p.Prev), 0o600)
		if err := s.step(ctx, jc, "network.sh", s.kitCmd("network.sh", p.HA)); err != nil {
			return err
		}
		return s.step(ctx, jc, "install.sh", s.kitCmd("install.sh", p.HA, "--config-only"))
	})
	return true
}
