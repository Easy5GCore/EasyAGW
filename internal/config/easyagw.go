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
	"ssids",
}

func (c *Config) applyEasyAGWDefaults() {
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
