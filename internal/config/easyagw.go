package config

import (
	"fmt"
	"net"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Wi-Fi modes selectable per SSID.
const (
	// WiFiModeInternetViaEPDG gives the UE internet on the Wi-Fi pool APN;
	// VoWiFi is reached through the ePDG over that internet path.
	WiFiModeInternetViaEPDG = "internet_via_epdg"
	// WiFiModeNativeIMS attaches the UE to the IMS APN over S2a and asks the
	// PGW for P-CSCF and DNS addresses in the Create Session PCO.
	WiFiModeNativeIMS = "native_ims"
)

// Access modes: how the Wi-Fi reaches the gateway. Chosen per SSID policy
// (ssids[].access_mode), else per AP client group (radius.clients[].access_mode),
// else access.default_mode.
const (
	// AccessModeAuthOnly is local breakout: the AP only does RADIUS (or RadSec)
	// with EasyAGW; no S2a, no DHCP, no data path through the gateway.
	AccessModeAuthOnly = "auth_only"
	// AccessModeTunnel terminates SoftGRE/EoGRE tunnels from the APs and runs
	// the DHCP/ARP-proxy/S2a access per tunnel.
	AccessModeTunnel = "tunnel"
	// AccessModeVLAN is the original mode: the APs put the SSID on a VLAN
	// that reaches access.interface.
	AccessModeVLAN = "vlan"
)

// ValidAccessMode reports whether m is one of the access modes ("" is not).
func ValidAccessMode(m string) bool {
	switch m {
	case AccessModeAuthOnly, AccessModeTunnel, AccessModeVLAN:
		return true
	}
	return false
}

// Roles for the HA role input.
const (
	RoleActive  = "active"
	RoleStandby = "standby"
)

// AdminConfig configures the admin API and /metrics listener.
type AdminConfig struct {
	Enabled    bool   `yaml:"enabled"`
	ListenAddr string `yaml:"listen_addr"`
	// TokenFile holds the bearer token (first line, whitespace trimmed).
	TokenFile string `yaml:"token_file"`
	// AllowNonLoopback must be true to bind a non-loopback address.
	AllowNonLoopback bool `yaml:"allow_non_loopback"`
	// ConfigPath is filled in by the daemon (the -c file); not a YAML key.
	ConfigPath string `yaml:"-"`
}

// HAConfig is the per-node identity and role input for an active/standby pair.
type HAConfig struct {
	// NodeName identifies this node (defaults to twag.name).
	NodeName string `yaml:"node_name"`
	// NodeLoopback is this node's own address. It is the default for
	// gtp.local_gtpc_ip and gtp.local_gtpu_ip so the SMF sees one GTP peer per
	// node, and is used for the default STa Origin-Host name (<node_name>.<realm>).
	NodeLoopback string `yaml:"node_loopback"`
	// RoleFile contains "active" or "standby". Empty means the role is only
	// set by initial_role and the admin API.
	RoleFile string `yaml:"role_file"`
	// InitialRole is used when the role file is absent or empty (default active).
	InitialRole string `yaml:"initial_role"`
	// GratuitousARPCount is how many gratuitous ARPs are sent on promotion (default 3).
	GratuitousARPCount int `yaml:"gratuitous_arp_count"`
}

// RadiusClient is one AP (source IP) or AP subnet (CIDR) with its own shared secret.
type RadiusClient struct {
	Name   string `yaml:"name"`
	Source string `yaml:"source"`
	Secret string `yaml:"secret"`
	// AccessMode is the default access mode of the SSIDs seen from this AP
	// group (auth_only, tunnel, vlan); an ssids[].access_mode wins; empty =
	// access.default_mode.
	AccessMode string `yaml:"access_mode"`
}

// SSIDPolicy maps an SSID (from Called-Station-Id) to access policy.
type SSIDPolicy struct {
	// SSID is matched case-sensitively against the SSID in Called-Station-Id.
	// "*" matches any SSID not matched by a more specific entry.
	SSID     string `yaml:"ssid"`
	APN      string `yaml:"apn"`
	WiFiMode string `yaml:"wifi_mode"`
	// VLANID overrides radius.vlan_id for this SSID (0 = use the global one).
	VLANID int `yaml:"vlan_id"`
	// AccessMode: auth_only, tunnel or vlan. Empty = the AP group's mode, else
	// access.default_mode.
	AccessMode string `yaml:"access_mode"`
	// APN-AMBR override for sessions on this SSID (kbps). 0 = use gtp.apn_ambr_*.
	AMBRUplinkKbps   uint32 `yaml:"ambr_uplink_kbps"`
	AMBRDownlinkKbps uint32 `yaml:"ambr_downlink_kbps"`
}

// LiveKeyPrefixes are the configuration keys that are applied without a
// restart (SIGHUP or the admin API). Every other key is a site key.
var LiveKeyPrefixes = []string{
	"logging.level",
	"radius.secret",
	"radius.clients",
	"radius.allowed_source_subnets",
	"radius.vlan_id",
	"access.dhcp.pcscf_option_120",
	"access.default_mode",
	"tunnel.allowed_source_subnets",
	"tunnel.idle_timeout_seconds",
	"ssids",
	"passpoint",
}

func (c *Config) applyEasyAGWDefaults() {
	c.applyAccessModeDefaults()
	// The Origin-Host default only applies in HA mode (node name or node loopback set).
	if c.AAA.STa.OriginHost == "" && c.TWAG.Realm != "" && (c.HA.NodeName != "" || c.HA.NodeLoopback != "") {
		name := c.HA.NodeName
		if name == "" {
			name = c.TWAG.Name
		}
		c.AAA.STa.OriginHost = name + "." + c.TWAG.Realm
	}
	if c.HA.NodeName == "" {
		c.HA.NodeName = c.TWAG.Name
	}
	if c.HA.InitialRole == "" {
		c.HA.InitialRole = RoleActive
	}
	if c.HA.GratuitousARPCount == 0 {
		c.HA.GratuitousARPCount = 3
	}
	if c.HA.NodeLoopback != "" {
		if c.GTP.LocalGTPCIP == "" {
			c.GTP.LocalGTPCIP = c.HA.NodeLoopback
		}
		if c.GTP.LocalGTPUIP == "" {
			c.GTP.LocalGTPUIP = c.HA.NodeLoopback
		}
	}
	c.GTP.ServingMCC, c.GTP.ServingMNC = c.TWAG.MCC, c.TWAG.MNC
	if c.GTP.ServingMCC == "" && c.TWAG.Realm != "" {
		if mcc, mnc, ok := realmPLMN(c.TWAG.Realm); ok {
			c.GTP.ServingMCC, c.GTP.ServingMNC = mcc, mnc
			if mnc[0] == '0' {
				c.warn("twag.mcc/twag.mnc not set: PLMN taken from twag.realm as a 3-digit MNC; set twag.mnc explicitly (e.g. \"01\" for a 2-digit MNC)")
			}
		}
	}
	if c.Admin.ListenAddr == "" {
		c.Admin.ListenAddr = "127.0.0.1:8085"
	}
	for i := range c.SSIDs {
		if c.SSIDs[i].WiFiMode == "" {
			c.SSIDs[i].WiFiMode = WiFiModeInternetViaEPDG
		}
	}
}

func (c *Config) validateEasyAGW() []string {
	var errs []string
	seenClients := map[string]bool{}
	for i, cl := range c.Radius.Clients {
		p := fmt.Sprintf("radius.clients[%d]", i)
		if cl.Secret == "" {
			errs = append(errs, p+".secret is required")
		}
		if _, err := ParseClientSource(cl.Source); err != nil {
			errs = append(errs, p+".source: "+err.Error())
		}
		if seenClients[cl.Source] {
			errs = append(errs, p+".source is duplicated")
		}
		seenClients[cl.Source] = true
	}
	seenSSID := map[string]bool{}
	for i, p := range c.SSIDs {
		path := fmt.Sprintf("ssids[%d]", i)
		if p.SSID == "" {
			errs = append(errs, path+".ssid is required")
		}
		if seenSSID[p.SSID] {
			errs = append(errs, path+".ssid is duplicated")
		}
		seenSSID[p.SSID] = true
		if p.APN == "" {
			errs = append(errs, path+".apn is required")
		}
		switch p.WiFiMode {
		case WiFiModeInternetViaEPDG, WiFiModeNativeIMS:
		default:
			errs = append(errs, path+".wifi_mode must be internet_via_epdg or native_ims")
		}
		if p.VLANID < 0 || p.VLANID > 4094 {
			errs = append(errs, path+".vlan_id must be between 0 and 4094")
		}
	}
	errs = append(errs, c.validateAccessModes()...)
	errs = append(errs, c.Passpoint.validate()...)
	if (c.TWAG.MCC == "") != (c.TWAG.MNC == "") {
		errs = append(errs, "twag.mcc and twag.mnc must be set together")
	}
	if c.TWAG.MCC != "" && !allDigits(c.TWAG.MCC, 3, 3) {
		errs = append(errs, "twag.mcc must be 3 digits")
	}
	if c.TWAG.MNC != "" && !allDigits(c.TWAG.MNC, 2, 3) {
		errs = append(errs, "twag.mnc must be 2 or 3 digits (keep the leading zero)")
	}
	switch c.HA.InitialRole {
	case RoleActive, RoleStandby:
	default:
		errs = append(errs, "ha.initial_role must be active or standby")
	}
	if c.HA.NodeLoopback != "" && net.ParseIP(c.HA.NodeLoopback) == nil {
		errs = append(errs, "ha.node_loopback is invalid")
	}
	if c.HA.GratuitousARPCount < 0 || c.HA.GratuitousARPCount > 20 {
		errs = append(errs, "ha.gratuitous_arp_count must be between 0 and 20")
	}
	if c.Admin.Enabled {
		host, _, err := net.SplitHostPort(c.Admin.ListenAddr)
		if err != nil {
			errs = append(errs, "admin.listen_addr is invalid: "+err.Error())
		} else if !c.Admin.AllowNonLoopback && !isLoopbackHost(host) {
			errs = append(errs, "admin.listen_addr must be a loopback address unless admin.allow_non_loopback is true")
		}
		if c.Admin.TokenFile == "" {
			errs = append(errs, "admin.token_file is required when admin.enabled is true")
		}
	}
	return errs
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// ParseClientSource parses a client source: a single IP or a CIDR.
func ParseClientSource(s string) (*net.IPNet, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, fmt.Errorf("source is required")
	}
	if !strings.Contains(s, "/") {
		ip := net.ParseIP(s)
		if ip == nil {
			return nil, fmt.Errorf("%q is not an IP address or CIDR", s)
		}
		if ip4 := ip.To4(); ip4 != nil {
			return &net.IPNet{IP: ip4, Mask: net.CIDRMask(32, 32)}, nil
		}
		return &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)}, nil
	}
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		return nil, fmt.Errorf("%q is not a valid CIDR", s)
	}
	return n, nil
}

// SecretFor returns the RADIUS shared secret for a source IP: the most
// specific matching radius.clients entry, else radius.secret.
func (r RadiusConfig) SecretFor(ip net.IP) string {
	best, bestBits := "", -1
	for _, cl := range r.Clients {
		n, err := ParseClientSource(cl.Source)
		if err != nil || !n.Contains(ip) {
			continue
		}
		if ones, _ := n.Mask.Size(); ones > bestBits {
			best, bestBits = cl.Secret, ones
		}
	}
	if bestBits >= 0 {
		return best
	}
	return r.Secret
}

// ClientNameFor returns the configured name of the best matching client, or "".
func (r RadiusConfig) ClientNameFor(ip net.IP) string {
	best, bestBits := "", -1
	for _, cl := range r.Clients {
		n, err := ParseClientSource(cl.Source)
		if err != nil || !n.Contains(ip) {
			continue
		}
		if ones, _ := n.Mask.Size(); ones > bestBits {
			best, bestBits = cl.Name, ones
		}
	}
	return best
}

// PolicyFor returns the policy for an SSID: exact match, else the "*" entry.
func PolicyFor(ssids []SSIDPolicy, ssid string) (SSIDPolicy, bool) {
	var wildcard *SSIDPolicy
	for i := range ssids {
		if ssids[i].SSID == ssid {
			return ssids[i], true
		}
		if ssids[i].SSID == "*" {
			wildcard = &ssids[i]
		}
	}
	if wildcard != nil {
		return *wildcard, true
	}
	return SSIDPolicy{}, false
}

// SSIDFromCalledStationID extracts the SSID from a Called-Station-Id such as
// "AA-BB-CC-DD-EE-FF:Hotspot" (UniFi, Cisco) or "AA:BB:CC:DD:EE:FF Hotspot".
// It returns "" when the attribute has no SSID part.
func SSIDFromCalledStationID(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	// MAC is 17 characters (xx-xx-xx-xx-xx-xx or xx:xx:...); the SSID follows a ':' or ' ' separator.
	if len(v) > 18 && (v[17] == ':' || v[17] == ' ') {
		if _, err := net.ParseMAC(v[:17]); err == nil {
			return strings.TrimSpace(v[18:])
		}
	}
	return ""
}

// Flatten returns the config as dotted-path leaves. Maps recurse; lists and
// scalars are leaves (so a list change is one key). Secrets are included.
func Flatten(c *Config) (map[string]string, error) {
	b, err := yaml.Marshal(c)
	if err != nil {
		return nil, err
	}
	var generic map[string]any
	if err := yaml.Unmarshal(b, &generic); err != nil {
		return nil, err
	}
	out := map[string]string{}
	var walk func(prefix string, v any)
	walk = func(prefix string, v any) {
		if m, ok := v.(map[string]any); ok {
			for k, vv := range m {
				p := k
				if prefix != "" {
					p = prefix + "." + k
				}
				walk(p, vv)
			}
			return
		}
		out[prefix] = fmt.Sprint(v)
	}
	walk("", generic)
	return out, nil
}

// IsLiveKey reports whether a dotted key is applied without a restart.
func IsLiveKey(key string) bool {
	for _, p := range LiveKeyPrefixes {
		if key == p || (strings.HasSuffix(p, ".") && strings.HasPrefix(key, p)) || strings.HasPrefix(key, p+".") {
			return true
		}
	}
	return false
}

// Change is the diff between two configurations.
type Change struct {
	Live            []string `json:"live"`
	RestartRequired []string `json:"restart_required"`
}

// Empty reports whether nothing changed.
func (c Change) Empty() bool { return len(c.Live) == 0 && len(c.RestartRequired) == 0 }

// Diff compares two configurations and classifies each changed key as live or
// restart-required (site). Key names only, never values.
func Diff(oldCfg, newCfg *Config) (Change, error) {
	a, err := Flatten(oldCfg)
	if err != nil {
		return Change{}, err
	}
	b, err := Flatten(newCfg)
	if err != nil {
		return Change{}, err
	}
	seen := map[string]bool{}
	var ch Change
	for k, v := range a {
		seen[k] = true
		if b[k] != v {
			ch.add(k)
		}
	}
	for k := range b {
		if !seen[k] {
			ch.add(k)
		}
	}
	sort.Strings(ch.Live)
	sort.Strings(ch.RestartRequired)
	return ch, nil
}

func (c *Change) add(key string) {
	if IsLiveKey(key) {
		c.Live = append(c.Live, key)
	} else {
		c.RestartRequired = append(c.RestartRequired, key)
	}
}

// AccountingSecretFor is SecretFor for the accounting listener: a matching
// client's secret, else radius.accounting.secret, else radius.secret.
func (r RadiusConfig) AccountingSecretFor(ip net.IP) string {
	for _, cl := range r.Clients {
		if n, err := ParseClientSource(cl.Source); err == nil && n.Contains(ip) {
			return r.SecretFor(ip)
		}
	}
	if r.Accounting.Secret != "" {
		return r.Accounting.Secret
	}
	return r.Secret
}

func allDigits(s string, min, max int) bool {
	if len(s) < min || len(s) > max {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// realmPLMN reads mccNNN / mncNNN labels from a 3GPP realm. The MNC label is
// always 3 digits in a realm, so the result is a 3-digit MNC.
func realmPLMN(realm string) (string, string, bool) {
	var mcc, mnc string
	for _, part := range strings.Split(realm, ".") {
		if strings.HasPrefix(part, "mcc") && len(part) == 6 {
			mcc = part[3:]
		}
		if strings.HasPrefix(part, "mnc") && len(part) == 6 {
			mnc = part[3:]
		}
	}
	if !allDigits(mcc, 3, 3) || !allDigits(mnc, 3, 3) {
		return "", "", false
	}
	return mcc, mnc, true
}

// BSSIDFromCalledStationID extracts the BSSID (MAC part) from a Called-Station-Id.
func BSSIDFromCalledStationID(v string) net.HardwareAddr {
	v = strings.TrimSpace(v)
	if len(v) < 17 {
		return nil
	}
	mac, err := net.ParseMAC(v[:17])
	if err != nil || len(mac) != 6 {
		return nil
	}
	return mac
}

// RadSecConfig is the RADIUS over TLS listener (RFC 6614, TCP 2083). It carries
// both Access-Request and Accounting-Request; the shared secret is the fixed
// string "radsec" (RFC 6614 2.3), the TLS layer authenticates and encrypts.
type RadSecConfig struct {
	Enabled    bool   `yaml:"enabled"`
	ListenAddr string `yaml:"listen_addr"`
	// CertFile and KeyFile are the server certificate chain and key (PEM).
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
	// ClientCAFile is the CA bundle (PEM) that must have issued the AP
	// client certificates.
	ClientCAFile string `yaml:"client_ca_file"`
	// RequireClientCert defaults to true. Setting it to false (a lab only)
	// accepts any TLS client.
	RequireClientCert *bool `yaml:"require_client_cert"`
}

// ClientCertRequired reports require_client_cert with its default (true).
func (r RadSecConfig) ClientCertRequired() bool {
	return r.RequireClientCert == nil || *r.RequireClientCert
}

// AuthOnlyConfig tunes the auth_only (local breakout) mode.
type AuthOnlyConfig struct {
	// SessionTimeoutSeconds ends an auth_only session that has had no
	// RADIUS accounting for this long (0 = radius.access_accept.session_timeout_seconds
	// + 300 s). The AAA gets a Session-Termination-Request when it ends.
	SessionTimeoutSeconds int `yaml:"session_timeout_seconds"`
}

// TunnelConfig is the SoftGRE / EoGRE tunnel terminator (access mode tunnel).
// It needs the gre, ip_gre and bridge kernel modules and CAP_NET_ADMIN.
type TunnelConfig struct {
	Enabled bool `yaml:"enabled"`
	// LocalIP is the gateway's tunnel endpoint: a configured address of this
	// host (a /32 that the APs can reach). Required when enabled.
	LocalIP string `yaml:"local_ip"`
	// AllowedSourceSubnets are the AP outer source subnets a tunnel may be
	// learned from. Required when enabled: an empty list would accept any host.
	AllowedSourceSubnets []string `yaml:"allowed_source_subnets"`
	// IdleTimeoutSeconds removes a learned tunnel that carried no traffic
	// (default 300).
	IdleTimeoutSeconds int `yaml:"idle_timeout_seconds"`
	// InnerVLANID, when non-zero, accepts only frames carrying this 802.1Q
	// tag inside the tunnel (the Cisco EoGRE VLAN, the Meraki SSID VLAN) and
	// strips it; 0 = untagged inside the tunnel.
	InnerVLANID int `yaml:"inner_vlan_id"`
	// GREKey, when non-zero, is the GRE key every tunnel must carry (ikey and
	// okey); 0 = keyless.
	GREKey uint32 `yaml:"gre_key"`
	// MTU of the tunnel ports (default 1462 = 1500 - 38: a 1500 byte outer
	// path minus IP 20, GRE 4, Ethernet 14). 0 = default.
	MTU int `yaml:"mtu"`
	// ManageBridge lets the daemon create access.interface as a bridge, set it
	// up and put access.gateway_ip on it (default true).
	ManageBridge *bool `yaml:"manage_bridge"`
	// PortIsolation sets the bridge port isolated flag on every tunnel port
	// so phones on different APs (and the same AP) cannot reach each other
	// through the bridge (default true).
	PortIsolation *bool `yaml:"port_isolation"`
	// ReflectKeepalive answers Cisco style GRE keepalives (default true).
	ReflectKeepalive *bool `yaml:"reflect_keepalive"`
}

func boolOr(p *bool, d bool) bool {
	if p == nil {
		return d
	}
	return *p
}

// ManageBridgeOn, PortIsolationOn and ReflectKeepaliveOn give the defaulted booleans.
func (t TunnelConfig) ManageBridgeOn() bool     { return boolOr(t.ManageBridge, true) }
func (t TunnelConfig) PortIsolationOn() bool    { return boolOr(t.PortIsolation, true) }
func (t TunnelConfig) ReflectKeepaliveOn() bool { return boolOr(t.ReflectKeepalive, true) }

// ResolveAccessMode picks the access mode of an authentication: the SSID
// policy, else the AP group (radius.clients), else the default.
func ResolveAccessMode(def string, clients []RadiusClient, ssids []SSIDPolicy, apIP net.IP, ssid string) string {
	if p, ok := PolicyFor(ssids, ssid); ok && p.AccessMode != "" {
		return p.AccessMode
	}
	if apIP != nil {
		best, bestBits := "", -1
		for _, cl := range clients {
			n, err := ParseClientSource(cl.Source)
			if err != nil || !n.Contains(apIP) {
				continue
			}
			if ones, _ := n.Mask.Size(); ones > bestBits {
				best, bestBits = cl.AccessMode, ones
			}
		}
		if best != "" {
			return best
		}
	}
	if def == "" {
		// A caller that never set the default (the config loader always does,
		// to auth_only) keeps the original behaviour.
		return AccessModeVLAN
	}
	return def
}

// NeedsS2a reports whether any configured path can use S2a (so the S2a and
// gtp0 health checks matter): a tunnel or vlan mode anywhere.
func (c *Config) NeedsS2a() bool {
	if c.Access.DefaultMode != AccessModeAuthOnly {
		return true
	}
	for _, cl := range c.Radius.Clients {
		if cl.AccessMode != "" && cl.AccessMode != AccessModeAuthOnly {
			return true
		}
	}
	for _, p := range c.SSIDs {
		if p.AccessMode != "" && p.AccessMode != AccessModeAuthOnly {
			return true
		}
	}
	return false
}

func (c *Config) usesMode(mode string) bool {
	if c.Access.DefaultMode == mode {
		return true
	}
	for _, cl := range c.Radius.Clients {
		if cl.AccessMode == mode {
			return true
		}
	}
	for _, p := range c.SSIDs {
		if p.AccessMode == mode {
			return true
		}
	}
	return false
}

func (c *Config) applyAccessModeDefaults() {
	if c.Access.DefaultMode == "" {
		c.Access.DefaultMode = AccessModeAuthOnly
	}
	if c.Radius.RadSec.ListenAddr == "" {
		c.Radius.RadSec.ListenAddr = "0.0.0.0:2083"
	}
	if c.AuthOnly.SessionTimeoutSeconds == 0 {
		c.AuthOnly.SessionTimeoutSeconds = c.Radius.AccessAccept.SessionTimeoutSeconds + 300
	}
	if c.Tunnel.IdleTimeoutSeconds == 0 {
		c.Tunnel.IdleTimeoutSeconds = 300
	}
	if c.Tunnel.MTU == 0 {
		c.Tunnel.MTU = 1462
	}
}

func (c *Config) validateAccessModes() []string {
	var errs []string
	if !ValidAccessMode(c.Access.DefaultMode) {
		errs = append(errs, "access.default_mode must be auth_only, tunnel or vlan")
	}
	for i, cl := range c.Radius.Clients {
		if cl.AccessMode != "" && !ValidAccessMode(cl.AccessMode) {
			errs = append(errs, fmt.Sprintf("radius.clients[%d].access_mode must be auth_only, tunnel or vlan", i))
		}
	}
	for i, p := range c.SSIDs {
		if p.AccessMode != "" && !ValidAccessMode(p.AccessMode) {
			errs = append(errs, fmt.Sprintf("ssids[%d].access_mode must be auth_only, tunnel or vlan", i))
		}
	}
	if c.AuthOnly.SessionTimeoutSeconds < 0 {
		errs = append(errs, "auth_only.session_timeout_seconds must be 0 or greater")
	}
	if rs := c.Radius.RadSec; rs.Enabled {
		if rs.CertFile == "" || rs.KeyFile == "" {
			errs = append(errs, "radius.radsec.cert_file and key_file are required when radsec is enabled")
		}
		if rs.ClientCertRequired() && rs.ClientCAFile == "" {
			errs = append(errs, "radius.radsec.client_ca_file is required unless require_client_cert is false")
		}
		if _, _, err := net.SplitHostPort(rs.ListenAddr); err != nil {
			errs = append(errs, "radius.radsec.listen_addr is invalid: "+err.Error())
		}
	}
	t := c.Tunnel
	if c.usesMode(AccessModeTunnel) && !t.Enabled {
		errs = append(errs, "tunnel.enabled must be true when an access mode is tunnel")
	}
	if t.InnerVLANID < 0 || t.InnerVLANID > 4094 {
		errs = append(errs, "tunnel.inner_vlan_id must be between 0 and 4094")
	}
	if t.IdleTimeoutSeconds < 0 {
		errs = append(errs, "tunnel.idle_timeout_seconds must be 0 or greater")
	}
	if t.MTU < 576 || t.MTU > 9000 {
		errs = append(errs, "tunnel.mtu must be between 576 and 9000")
	}
	if c.Access.DHCP.InterfaceMTU != 0 && (c.Access.DHCP.InterfaceMTU < 576 || c.Access.DHCP.InterfaceMTU > 9000) {
		errs = append(errs, "access.dhcp.interface_mtu must be 0 or between 576 and 9000")
	}
	if t.Enabled {
		if ip := net.ParseIP(t.LocalIP); ip == nil || ip.To4() == nil {
			errs = append(errs, "tunnel.local_ip must be an IPv4 address")
		}
		if len(t.AllowedSourceSubnets) == 0 {
			errs = append(errs, "tunnel.allowed_source_subnets is required when the tunnel is enabled (an empty list would let any host open a tunnel)")
		}
		for i, cidr := range t.AllowedSourceSubnets {
			if _, _, err := net.ParseCIDR(cidr); err != nil {
				errs = append(errs, fmt.Sprintf("tunnel.allowed_source_subnets[%d] must be a valid CIDR", i))
			}
		}
	}
	return errs
}
