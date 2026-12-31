package config

import (
	"fmt"
	"net"
	"regexp"
	"strings"
)

// PasspointConfig is what EasyManager's Passpoint profile generator needs and the
// gateway does not enforce: the operator name, venue, HESSID, roaming
// consortium, domain list and the EAP methods the realm accepts. The PLMN and
// the realm come from twag.mcc, twag.mnc and twag.realm.
type PasspointConfig struct {
	// OperatorFriendlyNames are the HS2.0 operator friendly name entries.
	OperatorFriendlyNames []LangText `yaml:"operator_friendly_names" json:"operator_friendly_names"`
	// Domains is the HS2.0 domain name list (for example the operator's 3GPP network domain).
	Domains []string `yaml:"domains" json:"domains"`
	// HESSID is the homogeneous ESS identifier (the MAC of one AP of the ESS).
	HESSID string `yaml:"hessid" json:"hessid"`
	// RoamingConsortium holds OIs as 6 or 10 hex digits (3 or 5 bytes). Optional.
	RoamingConsortium []string    `yaml:"roaming_consortium" json:"roaming_consortium"`
	Venue             VenueConfig `yaml:"venue" json:"venue"`
	// NAIRealms overrides the derived list (the 3GPP realm of the PLMN with
	// EAP-SIM, EAP-AKA and EAP-AKA'). Empty = derive.
	NAIRealms []NAIRealm `yaml:"nai_realms" json:"nai_realms"`
}

// LangText is a language-tagged string (ISO 639, 2 or 3 letters).
type LangText struct {
	Lang string `yaml:"lang" json:"lang"`
	Text string `yaml:"text" json:"text"`
}

// VenueConfig is the 802.11u venue info (group and type per IEEE 802.11 table 9-61) and its names.
type VenueConfig struct {
	Group int        `yaml:"group" json:"group"`
	Type  int        `yaml:"type" json:"type"`
	Names []LangText `yaml:"names" json:"names"`
}

// NAIRealm is one NAI realm entry with its EAP methods.
type NAIRealm struct {
	Realm string `yaml:"realm" json:"realm"`
	// EAPMethods are EAP type numbers: 18 EAP-SIM, 23 EAP-AKA, 50 EAP-AKA'.
	EAPMethods []int `yaml:"eap_methods" json:"eap_methods"`
}

var (
	reHexOI  = regexp.MustCompile(`^([0-9A-Fa-f]{6}|[0-9A-Fa-f]{10})$`)
	reRealmP = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,253}[A-Za-z0-9])?$`)
	reLang   = regexp.MustCompile(`^[A-Za-z]{2,3}$`)
)

func (p PasspointConfig) validate() []string {
	var errs []string
	checkText := func(path string, l []LangText) {
		for i, t := range l {
			if !reLang.MatchString(t.Lang) {
				errs = append(errs, fmt.Sprintf("%s[%d].lang must be a 2 or 3 letter language code", path, i))
			}
			if t.Text == "" || len(t.Text) > 252 {
				errs = append(errs, fmt.Sprintf("%s[%d].text must be 1 to 252 bytes", path, i))
			}
		}
	}
	checkText("passpoint.operator_friendly_names", p.OperatorFriendlyNames)
	checkText("passpoint.venue.names", p.Venue.Names)
	for i, d := range p.Domains {
		if !reRealmP.MatchString(d) {
			errs = append(errs, fmt.Sprintf("passpoint.domains[%d] is not a domain name", i))
		}
	}
	if p.HESSID != "" {
		if hw, err := net.ParseMAC(p.HESSID); err != nil || len(hw) != 6 {
			errs = append(errs, "passpoint.hessid must be a MAC address")
		}
	}
	for i, oi := range p.RoamingConsortium {
		if !reHexOI.MatchString(oi) {
			errs = append(errs, fmt.Sprintf("passpoint.roaming_consortium[%d] must be 6 or 10 hex digits", i))
		}
	}
	if p.Venue.Group < 0 || p.Venue.Group > 255 || p.Venue.Type < 0 || p.Venue.Type > 255 {
		errs = append(errs, "passpoint.venue group and type must be 0 to 255")
	}
	for i, r := range p.NAIRealms {
		if !reRealmP.MatchString(r.Realm) {
			errs = append(errs, fmt.Sprintf("passpoint.nai_realms[%d].realm is not a realm", i))
		}
		for _, m := range r.EAPMethods {
			if _, ok := eapMethodInfo[m]; !ok {
				errs = append(errs, fmt.Sprintf("passpoint.nai_realms[%d].eap_methods: %d is not 18, 23 or 50", i, m))
			}
		}
	}
	return errs
}

type eapInfo struct {
	name       string
	credential int // IEEE 802.11 credential type: 1 SIM, 2 USIM
	label      string
}

var eapMethodInfo = map[int]eapInfo{
	18: {"EAP-SIM", 1, "SIM"},
	23: {"EAP-AKA", 2, "USIM"},
	50: {"EAP-AKA'", 2, "USIM"},
}

// PasspointData is what GET /passpoint answers: the generator's inputs, computed
// from the config. Nothing in it is enforced by the gateway.
type PasspointData struct {
	Enforced              bool         `json:"enforced"`
	Realm                 string       `json:"realm"`
	NAIHomeRealm          string       `json:"nai_home_realm"`
	PLMN                  *PLMN        `json:"plmn,omitempty"`
	NAIRealms             []NAIRealmV  `json:"nai_realms"`
	RoamingConsortium     []string     `json:"roaming_consortium"`
	Venue                 VenueConfig  `json:"venue"`
	Domains               []string     `json:"domains"`
	OperatorFriendlyNames []LangText   `json:"operator_friendly_names"`
	HESSID                string       `json:"hessid,omitempty"`
	Hostapd               HostapdLines `json:"hostapd"`
	Warnings              []string     `json:"warnings"`
}

// PLMN is the home PLMN with the MNC length stated (it cannot be told from the realm label).
type PLMN struct {
	MCC       string `json:"mcc"`
	MNC       string `json:"mnc"`
	MNCLength int    `json:"mnc_length"`
	PLMNID    string `json:"plmn_id"`
}

// NAIRealmV is a realm entry with the EAP methods spelled out.
type NAIRealmV struct {
	Realm      string      `json:"realm"`
	EAPMethods []EAPMethod `json:"eap_methods"`
	Hostapd    string      `json:"hostapd"`
}

// EAPMethod is one method with its authentication parameter (credential type, IEEE 802.11 auth param id 5).
type EAPMethod struct {
	Method         int    `json:"method"`
	Name           string `json:"name"`
	CredentialType int    `json:"credential_type"`
	Credential     string `json:"credential"`
	Hostapd        string `json:"hostapd"`
}

// HostapdLines are ready lines for a hostapd.conf (other vendors map the same data).
type HostapdLines struct {
	NAIRealm          []string `json:"nai_realm"`
	RoamingConsortium []string `json:"roaming_consortium"`
	Venue             []string `json:"venue"`
	DomainName        string   `json:"domain_name,omitempty"`
	OperatorName      []string `json:"operator_friendly_name"`
	Cell3GPP          string   `json:"anqp_3gpp_cell_net,omitempty"`
	HESSID            string   `json:"hessid,omitempty"`
}

// HomeRealm is the 3GPP WLAN realm of the PLMN (wlan.mnc<3 digits>.mcc<3 digits>.3gppnetwork.org, TS 23.003 clause 14.2).
func HomeRealm(mcc, mnc string) string {
	if mcc == "" || mnc == "" {
		return ""
	}
	return fmt.Sprintf("wlan.mnc%s%s.mcc%s.3gppnetwork.org", strings.Repeat("0", 3-len(mnc)), mnc, mcc)
}

// BuildPasspoint computes the generator data from the config.
func BuildPasspoint(c *Config) PasspointData {
	p := c.Passpoint
	d := PasspointData{Realm: c.TWAG.Realm, Venue: p.Venue, Domains: nz(p.Domains), OperatorFriendlyNames: nzL(p.OperatorFriendlyNames),
		RoamingConsortium: nz(p.RoamingConsortium), HESSID: strings.ToLower(p.HESSID), Warnings: []string{}}
	d.Venue.Names = nzL(d.Venue.Names)
	if c.TWAG.MCC != "" && c.TWAG.MNC != "" {
		d.PLMN = &PLMN{MCC: c.TWAG.MCC, MNC: c.TWAG.MNC, MNCLength: len(c.TWAG.MNC), PLMNID: c.TWAG.MCC + c.TWAG.MNC}
		d.NAIHomeRealm = HomeRealm(c.TWAG.MCC, c.TWAG.MNC)
		d.Hostapd.Cell3GPP = c.TWAG.MCC + "," + c.TWAG.MNC
	} else {
		d.Warnings = append(d.Warnings, "twag.mcc and twag.mnc are not set: the PLMN (and the MNC length) is unknown")
	}
	realms := p.NAIRealms
	if len(realms) == 0 && d.NAIHomeRealm != "" {
		realms = []NAIRealm{{Realm: d.NAIHomeRealm, EAPMethods: []int{23, 50, 18}}}
	}
	d.NAIRealms = []NAIRealmV{}
	for _, r := range realms {
		v := NAIRealmV{Realm: r.Realm, EAPMethods: []EAPMethod{}}
		parts := []string{"0", r.Realm}
		for _, m := range r.EAPMethods {
			info := eapMethodInfo[m]
			h := fmt.Sprintf("%d[5:%d]", m, info.credential)
			v.EAPMethods = append(v.EAPMethods, EAPMethod{Method: m, Name: info.name, CredentialType: info.credential, Credential: info.label, Hostapd: h})
			parts = append(parts, h)
		}
		v.Hostapd = strings.Join(parts[:2], ",")
		if len(parts) > 2 {
			v.Hostapd += "," + strings.Join(parts[2:], ",")
		}
		d.NAIRealms = append(d.NAIRealms, v)
		d.Hostapd.NAIRealm = append(d.Hostapd.NAIRealm, "nai_realm="+v.Hostapd)
	}
	for _, oi := range p.RoamingConsortium {
		d.Hostapd.RoamingConsortium = append(d.Hostapd.RoamingConsortium, "roaming_consortium="+strings.ToLower(oi))
	}
	d.Hostapd.Venue = []string{fmt.Sprintf("venue_group=%d", p.Venue.Group), fmt.Sprintf("venue_type=%d", p.Venue.Type)}
	for _, n := range p.Venue.Names {
		d.Hostapd.Venue = append(d.Hostapd.Venue, fmt.Sprintf("venue_name=%s:%s", n.Lang, n.Text))
	}
	for _, n := range p.OperatorFriendlyNames {
		d.Hostapd.OperatorName = append(d.Hostapd.OperatorName, fmt.Sprintf("hs20_oper_friendly_name=%s:%s", n.Lang, n.Text))
	}
	if len(p.Domains) > 0 {
		d.Hostapd.DomainName = "domain_name=" + strings.Join(p.Domains, ",")
	}
	if p.HESSID != "" {
		d.Hostapd.HESSID = "hessid=" + strings.ToLower(p.HESSID)
	}
	d.Hostapd.NAIRealm = nz(d.Hostapd.NAIRealm)
	d.Hostapd.RoamingConsortium = nz(d.Hostapd.RoamingConsortium)
	d.Hostapd.OperatorName = nz(d.Hostapd.OperatorName)
	if len(p.OperatorFriendlyNames) == 0 {
		d.Warnings = append(d.Warnings, "no operator friendly name is set")
	}
	if len(p.Domains) == 0 {
		d.Warnings = append(d.Warnings, "no domain name is set (the HS2.0 domain list stays empty)")
	}
	return d
}

func nz(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func nzL(s []LangText) []LangText {
	if s == nil {
		return []LangText{}
	}
	return s
}
