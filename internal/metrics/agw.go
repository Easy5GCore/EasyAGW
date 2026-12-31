package metrics

// EasyAGW metric families on the Default registry. These names are a stable
// interface (the deploy kit and EasyManager scrape them).
var (
	AttachTotal = Default.NewCounter("easyagw_attach_total", "Session attach attempts by result and Wi-Fi mode.", "result", "wifi_mode")
	DetachTotal = Default.NewCounter("easyagw_detach_total", "Session detaches by reason.", "reason")

	EAPTotal = Default.NewCounter("easyagw_eap_total", "EAP exchange outcomes (result: challenge, success, failure) by cause.", "result", "cause")

	STaDERSeconds = Default.NewHistogram("easyagw_sta_der_seconds", "Diameter STa DER to DEA latency in seconds.", nil)
	STaDERTotal   = Default.NewCounter("easyagw_sta_der_total", "Diameter STa DER requests by result (ok, error).", "result")

	S2aCreateSeconds = Default.NewHistogram("easyagw_s2a_create_seconds", "GTPv2-C Create Session Request to Response latency in seconds.", nil)
	S2aCreateTotal   = Default.NewCounter("easyagw_s2a_create_total", "S2a Create Session outcomes by result (ok, error) and cause (GTPv2 cause name or error class).", "result", "cause")
	S2aDeleteTotal   = Default.NewCounter("easyagw_s2a_delete_total", "S2a Delete Session outcomes by result (ok, error).", "result")

	GTPEchoTotal  = Default.NewCounter("easyagw_gtp_echo_total", "GTP-C echo results (ok, failure).", "result")
	GTPUErrorInds = Default.NewCounter("easyagw_gtpu_error_indications_total", "GTP-U Error Indications received.")

	DHCPTotal = Default.NewCounter("easyagw_dhcp_total", "DHCP messages by type (discover, offer, request, ack, nak, release, decline, ignored).", "type")

	RadiusAPRequests  = Default.NewCounter("easyagw_radius_ap_requests_total", "RADIUS requests per AP (ap = client name or source IP) by kind (access_request, accounting_request).", "ap", "kind")
	RadiusAPResponses = Default.NewCounter("easyagw_radius_ap_responses_total", "RADIUS responses per AP by code (accept, reject, challenge).", "ap", "code")
	RadiusDropped     = Default.NewCounter("easyagw_radius_dropped_total", "RADIUS packets dropped before processing by reason (unauthorized_source).", "reason")

	DMTotal = Default.NewCounter("easyagw_dm_total", "RADIUS Disconnect/CoA to APs by kind (disconnect, coa) and result (ack, nak, timeout, error).", "kind", "result")

	ConfigReloadTotal = Default.NewCounter("easyagw_config_reload_total", "Configuration reloads by source (sighup, api) and result (ok, error).", "source", "result")
	HARole            = Default.NewGauge("easyagw_ha_role", "1 for the current HA role (labelled role=active|standby).", "role")
	BuildInfo         = Default.NewGauge("easyagw_build_info", "Build information (value is always 1).", "version", "commit")
)
