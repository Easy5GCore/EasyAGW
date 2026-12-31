package mgmt

// GET /metrics/summary: the gateway's counters of the plan's monitoring section as one JSON document, read from the daemon's
// Prometheus text. EasyManager shows and alerts on this; GET /metrics is the same text for a Prometheus push, GET
// /metrics/node the host's node-exporter.

import (
	"bufio"
	"net/http"
	"sort"
	"strconv"
	"strings"
)

type promSample struct {
	name   string
	labels map[string]string
	v      float64
}

// parseProm reads the Prometheus text format (comments skipped; no timestamps or exemplars needed).
func parseProm(text string) []promSample {
	var out []promSample
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		name, rest := line, ""
		labels := map[string]string{}
		if i := strings.IndexByte(line, '{'); i >= 0 {
			j := strings.LastIndexByte(line, '}')
			if j < i {
				continue
			}
			name, rest = line[:i], strings.TrimSpace(line[j+1:])
			for _, kv := range splitLabels(line[i+1 : j]) {
				k, v, ok := strings.Cut(kv, "=")
				if !ok {
					continue
				}
				if u, err := strconv.Unquote(strings.TrimSpace(v)); err == nil {
					v = u
				}
				labels[strings.TrimSpace(k)] = v
			}
		} else if f := strings.Fields(line); len(f) >= 2 {
			name, rest = f[0], f[1]
		}
		f := strings.Fields(rest)
		if len(f) == 0 {
			continue
		}
		v, err := strconv.ParseFloat(f[0], 64)
		if err != nil {
			continue
		}
		out = append(out, promSample{name: name, labels: labels, v: v})
	}
	return out
}

// splitLabels splits a label list at the commas outside quotes.
func splitLabels(s string) []string {
	var out []string
	var cur strings.Builder
	in, esc := false, false
	for _, c := range s {
		switch {
		case esc:
			esc = false
		case c == '\\':
			esc = true
		case c == '"':
			in = !in
		case c == ',' && !in:
			out = append(out, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteRune(c)
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

// sumBy adds the samples of a family by one label (all of them under "" when label is "").
func sumBy(ss []promSample, name, label string) map[string]float64 {
	out := map[string]float64{}
	for _, s := range ss {
		if s.name == name {
			out[s.labels[label]] += s.v
		}
	}
	return out
}

func one(ss []promSample, name string) float64 {
	var t float64
	for _, s := range ss {
		if s.name == name {
			t += s.v
		}
	}
	return t
}

func ratio(sum, n float64) float64 {
	if n == 0 {
		return 0
	}
	return sum / n
}

// summarize builds the summary document from the daemon's metrics.
func summarize(text string) map[string]any {
	ss := parseProm(text)
	attach := map[string]float64{}
	for _, s := range ss {
		if s.name == "easyagw_attach_total" {
			attach[s.labels["result"]] += s.v
		}
	}
	eap := sumBy(ss, "easyagw_eap_total", "result")
	eapFail := map[string]float64{}
	for _, s := range ss {
		if s.name == "easyagw_eap_total" && s.labels["result"] == "failure" {
			eapFail[orStr(s.labels["cause"], "other")] += s.v
		}
	}
	derOK := 0.0
	for _, s := range ss {
		if s.name == "easyagw_sta_der_total" && s.labels["result"] == "ok" {
			derOK += s.v
		}
	}
	derErr := sumBy(ss, "easyagw_sta_der_total", "result")["error"]
	s2aCause := map[string]float64{}
	for _, s := range ss {
		if s.name == "easyagw_s2a_create_total" && s.labels["result"] != "ok" {
			s2aCause[orStr(s.labels["cause"], "error")] += s.v
		}
	}
	s2aCreate := sumBy(ss, "easyagw_s2a_create_total", "result")
	dm := map[string]map[string]float64{}
	for _, s := range ss {
		if s.name == "easyagw_dm_total" {
			k := s.labels["kind"]
			if dm[k] == nil {
				dm[k] = map[string]float64{}
			}
			dm[k][s.labels["result"]] += s.v
		}
	}
	type apRow struct {
		AP              string  `json:"ap"`
		AccessRequests  float64 `json:"access_requests"`
		AcctRequests    float64 `json:"accounting_requests"`
		Accept          float64 `json:"accept"`
		Reject          float64 `json:"reject"`
		Challenge       float64 `json:"challenge"`
		AuthFailureRate float64 `json:"auth_failure_rate"`
	}
	aps := map[string]*apRow{}
	row := func(n string) *apRow {
		if aps[n] == nil {
			aps[n] = &apRow{AP: n}
		}
		return aps[n]
	}
	for _, s := range ss {
		switch s.name {
		case "easyagw_radius_ap_requests_total":
			if s.labels["kind"] == "accounting_request" {
				row(s.labels["ap"]).AcctRequests += s.v
			} else {
				row(s.labels["ap"]).AccessRequests += s.v
			}
		case "easyagw_radius_ap_responses_total":
			switch s.labels["code"] {
			case "accept":
				row(s.labels["ap"]).Accept += s.v
			case "reject":
				row(s.labels["ap"]).Reject += s.v
			case "challenge":
				row(s.labels["ap"]).Challenge += s.v
			}
		}
	}
	apList := make([]*apRow, 0, len(aps))
	for _, a := range aps {
		a.AuthFailureRate = ratio(a.Reject, a.Accept+a.Reject)
		apList = append(apList, a)
	}
	sort.Slice(apList, func(i, j int) bool { return apList[i].AP < apList[j].AP })
	gtp0 := func(name string) map[string]float64 { return sumBy(ss, name, "direction") }
	role := ""
	for _, s := range ss {
		if s.name == "easyagw_ha_role" && s.v == 1 {
			role = s.labels["role"]
		}
	}
	return map[string]any{
		"role":           role,
		"uptime_seconds": one(ss, "easyagw_uptime_seconds"),
		"sessions": map[string]any{"by_state": sumBy(ss, "easyagw_sessions", "state"), "active_by_wifi_mode": sumBy(ss, "easyagw_sessions_active_by_wifi_mode", "wifi_mode"),
			"active_by_access_mode": sumBy(ss, "easyagw_sessions_active_by_access_mode", "access_mode")},
		"attach": map[string]any{"success": attach["success"], "failure": attach["failure"], "by_wifi_mode": sumBy(ss, "easyagw_attach_total", "wifi_mode")},
		"detach": map[string]any{"by_reason": sumBy(ss, "easyagw_detach_total", "reason")},
		"eap":    map[string]any{"challenge": eap["challenge"], "success": eap["success"], "failure": eap["failure"], "failure_by_cause": eapFail},
		"sta": map[string]any{"up": one(ss, "easyagw_sta_up") == 1, "der_ok": derOK, "der_error": derErr,
			"der_avg_seconds": ratio(one(ss, "easyagw_sta_der_seconds_sum"), one(ss, "easyagw_sta_der_seconds_count"))},
		"s2a": map[string]any{"create_ok": s2aCreate["ok"], "create_failed": sumAllBut(s2aCreate, "ok"), "create_failed_by_cause": s2aCause,
			"create_avg_seconds": ratio(one(ss, "easyagw_s2a_create_seconds_sum"), one(ss, "easyagw_s2a_create_seconds_count")),
			"delete":             sumBy(ss, "easyagw_s2a_delete_total", "result"), "echo_up": one(ss, "easyagw_gtp_echo_up"), "echo": sumBy(ss, "easyagw_gtp_echo_total", "result")},
		"gtp0": map[string]any{"packets": gtp0("easyagw_gtp0_packets_total"), "bytes": gtp0("easyagw_gtp0_bytes_total"), "errors": gtp0("easyagw_gtp0_errors_total"),
			"error_indications": one(ss, "easyagw_gtpu_error_indications_total")},
		"dhcp":       sumBy(ss, "easyagw_dhcp_total", "type"),
		"auth_cache": sumBy(ss, "easyagw_auth_cache_total", "result"),
		"radius":     map[string]any{"aps": apList, "dropped": sumBy(ss, "easyagw_radius_dropped_total", "reason")},
		"dm":         dm,
		"access_mode_sessions": func() map[string]map[string]float64 {
			out := map[string]map[string]float64{}
			for _, s := range ss {
				if s.name == "easyagw_access_mode_sessions_total" {
					m := s.labels["mode"]
					if out[m] == nil {
						out[m] = map[string]float64{}
					}
					out[m][s.labels["event"]] += s.v
				}
			}
			return out
		}(),
		"radsec":         map[string]any{"connections": sumBy(ss, "easyagw_radsec_connections_total", "result"), "packets": sumBy(ss, "easyagw_radsec_packets_total", "kind")},
		"tunnel_events":  sumBy(ss, "easyagw_tunnel_events_total", "event"),
		"config_reloads": sumBy(ss, "easyagw_config_reload_total", "result"),
	}
}

func sumAllBut(m map[string]float64, skip string) float64 {
	var t float64
	for k, v := range m {
		if k != skip {
			t += v
		}
	}
	return t
}

// metricsSummary is GET /metrics/summary.
func (s *Server) metricsSummary(w http.ResponseWriter, r *http.Request, _ *Owner) {
	status, b, _, err := s.daemon(r.Context(), "GET", "/metrics", nil)
	if err != nil {
		s.problem(w, 503, "twag.down", err.Error())
		return
	}
	if status != 200 {
		s.daemonErr(w, status, b)
		return
	}
	out := summarize(string(b))
	out["time"] = s.cfg.Now().UTC()
	s.json(w, 200, out)
}
