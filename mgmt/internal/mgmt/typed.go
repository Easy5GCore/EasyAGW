package mgmt

// The typed live configuration: the keys the daemon's own config API owns (the SSID table, the AP groups and their secrets,
// DHCP option 120, the log level, the S2a echo timers, the Passpoint data) as JSON, with the review flow of the raw config
// (validate, diff, plan_id, apply) underneath. Every other key of the file belongs to the site file (deploy/site.env.example):
// GET /twag/live shows them read-only with the setting that owns them, and PUT refuses them, because the next install would
// write the site file's value back over an edit made here.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"

	"gopkg.in/yaml.v3"
)

type liveSSID struct {
	SSID       string `json:"ssid"`
	APN        string `json:"apn"`
	WiFiMode   string `json:"wifi_mode,omitempty"`
	VLANID     int    `json:"vlan_id"`
	AccessMode string `json:"access_mode,omitempty"`
	AMBRUp     uint32 `json:"ambr_uplink_kbps"`
	AMBRDown   uint32 `json:"ambr_downlink_kbps"`
}

type liveAP struct {
	Name       string `json:"name"`
	Source     string `json:"source"`
	Secret     string `json:"secret,omitempty"`
	SecretSet  bool   `json:"secret_set"`
	AccessMode string `json:"access_mode,omitempty"`
}

type liveEcho struct {
	Enabled         *bool `json:"enabled,omitempty"`
	IntervalSeconds *int  `json:"interval_seconds,omitempty"`
	TimeoutSeconds  *int  `json:"timeout_seconds,omitempty"`
	MaxFailures     *int  `json:"max_failures,omitempty"`
}

// liveKeys are the sections of the typed document, in the order they are shown.
var liveKeys = []string{"ssids", "ap_groups", "dhcp", "logging", "timers", "passpoint"}

// siteOwned are the daemon keys a typed edit cannot change: the site setting that owns each.
var siteOwned = []struct{ Key, Setting, Note string }{
	{"radius.secret", "RADIUS_SECRET", "the shared secret of APs without a group"},
	{"radius.vlan_id", "ACCESS_VLAN", "the VLAN returned to the access point"},
	{"radius.allowed_source_subnets", "AP_SUBNETS", "the networks RADIUS is accepted from"},
	{"radius.access_accept.session_timeout_seconds", "", "RADIUS Session-Timeout (fixed by the kit)"},
	{"radius.radsec.enabled", "RADSEC_ENABLED", "RADIUS over TLS"},
	{"access.default_mode", "ACCESS_MODE", "the mode of an SSID or AP group that sets none"},
	{"access.dns", "ACCESS_DNS", "the DHCP DNS fallback"},
	{"access.dhcp.lease_time_seconds", "DHCP_LEASE_SEC", "DHCP lease"},
	{"tunnel.allowed_source_subnets", "TUNNEL_ALLOWED_SOURCES", "who may open a tunnel"},
	{"tunnel.idle_timeout_seconds", "TUNNEL_IDLE_TIMEOUT", "tunnel idle timeout"},
	{"auth_only.session_timeout_seconds", "AUTH_ONLY_SESSION_TIMEOUT", "auth-only session without accounting"},
	{"aaa.sta.peer_addr", "AAA_IP", "the STa peer (the Diameter watchdog and reconnect timers are fixed in the daemon)"},
	{"gtp.remote_pgw_gtpc_ip", "PGW_GTPC_IP", "the S2a peer"},
}

func (s *Server) liveRead(yamlText string, masked bool) (map[string]any, error) {
	var root map[string]any
	if err := yaml.Unmarshal([]byte(yamlText), &root); err != nil {
		return nil, err
	}
	get := func(path ...string) any {
		var cur any = root
		for _, k := range path {
			m, ok := cur.(map[string]any)
			if !ok {
				return nil
			}
			cur = m[k]
		}
		return cur
	}
	asInt := func(v any) int {
		if n, ok := v.(int); ok {
			return n
		}
		return 0
	}
	asStr := func(v any) string { s, _ := v.(string); return s }
	ssids := []liveSSID{}
	for _, e := range listOf(get("ssids")) {
		ssids = append(ssids, liveSSID{SSID: asStr(e["ssid"]), APN: asStr(e["apn"]), WiFiMode: asStr(e["wifi_mode"]), VLANID: asInt(e["vlan_id"]),
			AccessMode: asStr(e["access_mode"]), AMBRUp: uint32(asInt(e["ambr_uplink_kbps"])), AMBRDown: uint32(asInt(e["ambr_downlink_kbps"]))})
	}
	aps := []liveAP{}
	for _, e := range listOf(get("radius", "clients")) {
		a := liveAP{Name: asStr(e["name"]), Source: asStr(e["source"]), AccessMode: asStr(e["access_mode"]), SecretSet: asStr(e["secret"]) != ""}
		if !masked {
			a.Secret = asStr(e["secret"])
		}
		aps = append(aps, a)
	}
	echo := func(k string) map[string]any {
		out := map[string]any{}
		if m, ok := get("gtp", k).(map[string]any); ok {
			for _, f := range []string{"enabled", "interval_seconds", "timeout_seconds", "max_failures"} {
				if v, ok := m[f]; ok {
					out[f] = v
				}
			}
		}
		return out
	}
	pp := get("passpoint")
	if pp == nil {
		pp = map[string]any{}
	}
	doc := map[string]any{
		"ssids":     ssids,
		"ap_groups": aps,
		"dhcp":      map[string]any{"pcscf_option_120": get("access", "dhcp", "pcscf_option_120") == true},
		"logging":   map[string]any{"level": asStr(get("logging", "level"))},
		"timers": map[string]any{
			"note": "Restart required. The STa watchdog and reconnect timers are fixed in the daemon; the S2a echo timers are these.",
			"s2a":  map[string]any{"control_echo": echo("control_echo"), "user_echo": echo("user_echo")}},
		"passpoint": pp,
	}
	site := []map[string]any{}
	for _, o := range siteOwned {
		path := splitDots(o.Key)
		v := get(path...)
		if o.Key == "radius.secret" {
			v = map[bool]string{true: "<set>", false: ""}[asStr(v) != ""]
		}
		site = append(site, map[string]any{"key": o.Key, "value": v, "setting": o.Setting, "note": o.Note})
	}
	return map[string]any{"doc": doc, "site": site, "editable": liveKeys}, nil
}

func splitDots(k string) []string {
	var out []string
	cur := ""
	for _, c := range k {
		if c == '.' {
			out = append(out, cur)
			cur = ""
			continue
		}
		cur += string(c)
	}
	return append(out, cur)
}

func listOf(v any) []map[string]any {
	var out []map[string]any
	if l, ok := v.([]any); ok {
		for _, e := range l {
			if m, ok := e.(map[string]any); ok {
				out = append(out, m)
			}
		}
	}
	return out
}

// buildLive is the config file with the typed document applied to it. Sections left out of the document stay as they are; an
// AP group with no secret keeps the secret of the group of the same name.
func buildLive(current string, in map[string]json.RawMessage) (string, error) {
	doc, err := parseDoc([]byte(current))
	if err != nil {
		return "", err
	}
	root := doc.Content[0]
	var curMap map[string]any
	_ = yaml.Unmarshal([]byte(current), &curMap)
	encode := func(v any) (*yaml.Node, error) {
		var n yaml.Node
		if err := n.Encode(v); err != nil {
			return nil, err
		}
		return &n, nil
	}
	set := func(path []string, v any) error {
		n, err := encode(v)
		if err != nil {
			return err
		}
		return setPath(root, path, n)
	}
	strict := func(raw json.RawMessage, v any) error {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		return dec.Decode(v)
	}
	if raw, ok := in["ssids"]; ok {
		var l []liveSSID
		if err := strict(raw, &l); err != nil {
			return "", fmt.Errorf("ssids: %w", err)
		}
		out := []map[string]any{}
		for _, e := range l {
			m := map[string]any{"ssid": e.SSID, "apn": e.APN, "wifi_mode": orStr(e.WiFiMode, "internet_via_epdg")}
			if e.VLANID != 0 {
				m["vlan_id"] = e.VLANID
			}
			if e.AccessMode != "" {
				m["access_mode"] = e.AccessMode
			}
			if e.AMBRUp != 0 {
				m["ambr_uplink_kbps"] = e.AMBRUp
			}
			if e.AMBRDown != 0 {
				m["ambr_downlink_kbps"] = e.AMBRDown
			}
			out = append(out, m)
		}
		if err := set([]string{"ssids"}, out); err != nil {
			return "", err
		}
	}
	if raw, ok := in["ap_groups"]; ok {
		var l []liveAP
		if err := strict(raw, &l); err != nil {
			return "", fmt.Errorf("ap_groups: %w", err)
		}
		old := map[string]string{}
		if rm, ok := curMap["radius"].(map[string]any); ok {
			for _, c := range listOf(rm["clients"]) {
				if n, _ := c["name"].(string); n != "" {
					old[n], _ = c["secret"].(string)
				}
			}
		}
		out := []map[string]any{}
		for _, e := range l {
			sec := e.Secret
			if sec == "" || sec == "<unchanged>" || sec == "<redacted>" {
				sec = old[e.Name]
			}
			m := map[string]any{"name": e.Name, "source": e.Source, "secret": sec}
			if e.AccessMode != "" {
				m["access_mode"] = e.AccessMode
			}
			out = append(out, m)
		}
		if err := set([]string{"radius", "clients"}, out); err != nil {
			return "", err
		}
	}
	if raw, ok := in["dhcp"]; ok {
		var d struct {
			P *bool `json:"pcscf_option_120"`
		}
		if err := strict(raw, &d); err != nil {
			return "", fmt.Errorf("dhcp: %w", err)
		}
		if d.P != nil {
			if err := set([]string{"access", "dhcp", "pcscf_option_120"}, *d.P); err != nil {
				return "", err
			}
		}
	}
	if raw, ok := in["logging"]; ok {
		var d struct {
			Level string `json:"level"`
		}
		if err := strict(raw, &d); err != nil {
			return "", fmt.Errorf("logging: %w", err)
		}
		if d.Level != "" {
			if err := set([]string{"logging", "level"}, d.Level); err != nil {
				return "", err
			}
		}
	}
	if raw, ok := in["timers"]; ok {
		var d struct {
			Note string `json:"note"`
			S2a  struct {
				Control *liveEcho `json:"control_echo"`
				User    *liveEcho `json:"user_echo"`
			} `json:"s2a"`
		}
		if err := strict(raw, &d); err != nil {
			return "", fmt.Errorf("timers: %w", err)
		}
		for k, e := range map[string]*liveEcho{"control_echo": d.S2a.Control, "user_echo": d.S2a.User} {
			if e == nil {
				continue
			}
			if e.Enabled != nil {
				if err := set([]string{"gtp", k, "enabled"}, *e.Enabled); err != nil {
					return "", err
				}
			}
			for f, v := range map[string]*int{"interval_seconds": e.IntervalSeconds, "timeout_seconds": e.TimeoutSeconds, "max_failures": e.MaxFailures} {
				if v != nil {
					if err := set([]string{"gtp", k, f}, *v); err != nil {
						return "", err
					}
				}
			}
		}
	}
	if raw, ok := in["passpoint"]; ok {
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			return "", fmt.Errorf("passpoint: %w", err)
		}
		if err := set([]string{"passpoint"}, m); err != nil {
			return "", err
		}
	}
	out, err := encodeDoc(doc)
	return string(out), err
}

// liveDocIn reads {"doc": {...}, ...} and refuses a key the typed document does not own.
func (s *Server) liveDocIn(w http.ResponseWriter, raw json.RawMessage) (map[string]json.RawMessage, bool) {
	var in map[string]json.RawMessage
	if len(raw) == 0 || json.Unmarshal(raw, &in) != nil {
		s.problem(w, 422, "twag.live.doc", "doc must be an object of the typed sections")
		return nil, false
	}
	var bad []string
	for k := range in {
		if !contains(liveKeys, k) {
			bad = append(bad, k)
		}
	}
	if len(bad) > 0 {
		sort.Strings(bad)
		s.problem(w, 422, "twag.live.site_key", fmt.Sprintf("%v cannot be changed here: the typed document has %v; the site-owned keys change with PUT /api/v1/settings (GET /api/v1/twag/live lists which setting owns which key)", bad, liveKeys))
		return nil, false
	}
	return in, true
}

// twagLiveGet is GET /twag/live: the typed document (AP secrets masked: secret_set only), the site-owned keys read-only
// with their setting, and the hash of the file the plan refers to.
func (s *Server) twagLiveGet(w http.ResponseWriter, r *http.Request, _ *Owner) {
	cur, status, b, err := s.getDaemonConfig(r.Context(), false)
	if err != nil {
		s.problem(w, 503, "twag.down", err.Error())
		return
	}
	if cur == nil {
		s.daemonErr(w, status, b)
		return
	}
	out, err := s.liveRead(cur.YAML, true)
	if err != nil {
		s.fail(w, err)
		return
	}
	out["hash"] = sha([]byte(cur.YAML))
	out["restart_required"] = cur.Restart
	s.json(w, 200, out)
}

type liveIn struct {
	Doc     json.RawMessage `json:"doc"`
	PlanID  string          `json:"plan_id"`
	DryRun  bool            `json:"dry_run"`
	Restart bool            `json:"restart"`
}

// twagLivePlan is POST /twag/live/plan: validate the typed change against the daemon and give the diff, what applies live,
// what needs a restart, and the plan_id to PUT it with.
func (s *Server) twagLivePlan(w http.ResponseWriter, r *http.Request, _ *Owner) {
	var in liveIn
	if !s.decode(w, r, &in) {
		return
	}
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	doc, ok := s.liveDocIn(w, in.Doc)
	if !ok {
		return
	}
	text, ok := s.liveYAML(w, r, doc)
	if !ok {
		return
	}
	plan, ok := s.reviewYAML(w, r, text)
	if !ok {
		return
	}
	s.json(w, 200, plan)
}

// liveYAML builds the proposed file from the document over the installed one (cfgMu held).
func (s *Server) liveYAML(w http.ResponseWriter, r *http.Request, doc map[string]json.RawMessage) (string, bool) {
	cur, status, b, err := s.getDaemonConfig(r.Context(), false)
	if err != nil {
		s.problem(w, 503, "twag.down", err.Error())
		return "", false
	}
	if cur == nil {
		s.daemonErr(w, status, b)
		return "", false
	}
	text, err := buildLive(cur.YAML, doc)
	if err != nil {
		s.problem(w, 422, "twag.live.doc", err.Error())
		return "", false
	}
	return text, true
}

// twagLivePut is PUT /twag/live: apply the typed change the plan was made for (the plan_id covers the document and the file
// it was planned over, so a change nobody reviewed, or over a file that moved on, is refused).
func (s *Server) twagLivePut(w http.ResponseWriter, r *http.Request, _ *Owner) {
	var in liveIn
	if !s.decode(w, r, &in) {
		return
	}
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	doc, ok := s.liveDocIn(w, in.Doc)
	if !ok {
		return
	}
	text, ok := s.liveYAML(w, r, doc)
	if !ok {
		return
	}
	s.applyYAML(w, r, configIn{YAML: text, PlanID: in.PlanID, DryRun: in.DryRun, Restart: in.Restart})
}

// twagPasspointGet is GET /twag/passpoint: the generator's inputs (realm, PLMN with the MNC length, NAI realms with EAP
// methods, roaming consortium, venue, domains, operator names, HESSID, hostapd lines) as the daemon computes them, and the
// editable section as "config". Nothing here is enforced by the gateway.
func (s *Server) twagPasspointGet(w http.ResponseWriter, r *http.Request, _ *Owner) {
	st, b, _, err := s.daemon(r.Context(), "GET", "/api/v1/passpoint", nil)
	if err != nil {
		s.problem(w, 503, "twag.down", err.Error())
		return
	}
	if st != 200 {
		s.daemonErr(w, st, b)
		return
	}
	var out map[string]any
	if json.Unmarshal(b, &out) != nil {
		s.problem(w, 502, "twag.bad", "the gateway's answer is not JSON")
		return
	}
	if cur, _, _, err := s.getDaemonConfig(r.Context(), false); err == nil && cur != nil {
		if live, err := s.liveRead(cur.YAML, true); err == nil {
			out["config"] = live["doc"].(map[string]any)["passpoint"]
		}
	}
	s.json(w, 200, out)
}

// twagPasspointPut is PUT /twag/passpoint: set the passpoint section (the whole section, as GET shows it under config). The
// daemon validates it; it is live and not enforced, so there is no separate plan step.
func (s *Server) twagPasspointPut(w http.ResponseWriter, r *http.Request, _ *Owner) {
	var raw json.RawMessage
	if !s.decode(w, r, &raw) {
		return
	}
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	text, ok := s.liveYAML(w, r, map[string]json.RawMessage{"passpoint": raw})
	if !ok {
		return
	}
	plan, ok := s.reviewYAML(w, r, text)
	if !ok {
		return
	}
	if v, _ := plan["valid"].(bool); !v {
		s.json(w, 422, plan)
		return
	}
	s.applyYAML(w, r, configIn{YAML: text, PlanID: fmt.Sprint(plan["plan_id"])})
}
