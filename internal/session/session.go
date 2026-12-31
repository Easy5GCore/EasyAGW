package session

import (
	"net"
	"time"
)

type State string

const (
	Pending     State = "pending"
	AuthPending State = "auth_pending"
	Authorized  State = "authorized"
	IPAllocated State = "ip_allocated"
	PGWPending  State = "pgw_pending"
	Active      State = "active"
	Recovering  State = "recovering"
	Terminating State = "terminating"
	Terminated  State = "terminated"
	Failed      State = "failed"
)

type RecoveryState string

const (
	RecoveryNone                  RecoveryState = "none"
	RecoveryRequired              RecoveryState = "recovery_required"
	RecoveryDisconnecting         RecoveryState = "disconnecting"
	RecoveryWaitingAccountingStop RecoveryState = "waiting_accounting_stop"
	RecoveryWaitingReauth         RecoveryState = "waiting_reauth"
	RecoveryFallback              RecoveryState = "fallback_tombstone"
	RecoveryCompleted             RecoveryState = "completed"
	RecoveryExpired               RecoveryState = "expired"
)

type Session struct {
	ID         string `json:"id"`
	IMSI       string `json:"imsi,omitempty"`
	MSISDN     string `json:"msisdn,omitempty"`
	MACAddress string `json:"mac,omitempty"`
	APN        string `json:"apn,omitempty"`
	Realm      string `json:"realm,omitempty"`
	SSID       string `json:"ssid,omitempty"`
	WiFiMode   string `json:"wifi_mode,omitempty"`
	// AccessMode is auth_only, tunnel or vlan (empty = vlan: sessions made
	// before the access modes existed). auth_only sessions have no S2a bearer,
	// no IP of the gateway and no DHCP/ARP service.
	AccessMode string `json:"access_mode,omitempty"`
	// STaSessionID is the Diameter Session-Id of the STa login; an auth_only
	// session ends it with a Session-Termination-Request.
	STaSessionID string `json:"sta_session_id,omitempty"`
	// MSKSent is true when the RADIUS Access-Accept carried the MS-MPPE keys.
	MSKSent          bool     `json:"msk_sent,omitempty"`
	AMBRUplinkKbps   uint32   `json:"ambr_uplink_kbps,omitempty"`
	AMBRDownlinkKbps uint32   `json:"ambr_downlink_kbps,omitempty"`
	PCSCF            []string `json:"pcscf,omitempty"`
	PCODNS           []string `json:"pco_dns,omitempty"`
	// DNS is what DHCP hands the client; DNSSource says where it came from:
	// "pco" (the PGW's Create Session Response) or "static" (access.dns).
	DNS                []string  `json:"dns,omitempty"`
	DNSSource          string    `json:"dns_source,omitempty"`
	Username           string    `json:"username,omitempty"`
	EAPIdentity        string    `json:"eap_identity,omitempty"`
	CallingStationID   string    `json:"calling_station_id,omitempty"`
	CalledStationID    string    `json:"called_station_id,omitempty"`
	NASIP              string    `json:"nas_ip,omitempty"`
	NASIdentifier      string    `json:"nas_identifier,omitempty"`
	AcctSessionID      string    `json:"acct_session_id,omitempty"`
	AcctMultiSessionID string    `json:"acct_multi_session_id,omitempty"`
	AccountingActive   bool      `json:"accounting_active,omitempty"`
	AccountingAtRisk   bool      `json:"accounting_at_risk,omitempty"`
	LastAccountingAt   time.Time `json:"last_accounting_at,omitempty"`
	AcctInputOctets    uint64    `json:"acct_input_octets,omitempty"`
	AcctOutputOctets   uint64    `json:"acct_output_octets,omitempty"`
	AcctInputPackets   uint64    `json:"acct_input_packets,omitempty"`
	AcctOutputPackets  uint64    `json:"acct_output_packets,omitempty"`
	AcctTerminateCause string    `json:"acct_terminate_cause,omitempty"`
	RadiusState        string    `json:"radius_state,omitempty"`
	RadiusClass        []byte    `json:"radius_class,omitempty"`
	ConnectInfo        string    `json:"connect_info,omitempty"`
	FramedMTU          uint32    `json:"framed_mtu,omitempty"`
	SubscriberIP       net.IP    `json:"subscriber_ip,omitempty"`
	GatewayIP          net.IP    `json:"gateway_ip,omitempty"`
	AccessType         string    `json:"access_type,omitempty"`
	AccessInterface    string    `json:"access_interface,omitempty"`
	PGWControlIP       net.IP    `json:"pgw_control_ip,omitempty"`
	PGWUserIP          net.IP    `json:"pgw_user_ip,omitempty"`
	GTPCTEID           uint32    `json:"gtpc_teid,omitempty"`
	LocalGTPUTEID      uint32    `json:"local_gtpu_teid,omitempty"`
	RemoteGTPUTEID     uint32    `json:"remote_gtpu_teid,omitempty"`
	GTPUErrorCount     uint64    `json:"gtpu_error_indications_received,omitempty"`
	LastGTPUErrorAt    time.Time `json:"last_gtpu_error_time,omitempty"`
	LastGTPUErrorTEID  uint32    `json:"last_gtpu_error_teid,omitempty"`
	Authenticated      bool      `json:"authenticated"`
	Authorized         bool      `json:"authorized"`
	State              State     `json:"state"`
	CreatedAt          time.Time `json:"created_at"`
	UpdatedAt          time.Time `json:"updated_at"`
	ExpiresAt          time.Time `json:"expires_at,omitempty"`
	Reason             string    `json:"reason,omitempty"`
}

type AuthCacheEntry struct {
	MACAddress                string    `json:"mac"`
	IMSI                      string    `json:"imsi"`
	UserName                  string    `json:"user_name,omitempty"`
	APN                       string    `json:"apn,omitempty"`
	MSISDN                    string    `json:"msisdn,omitempty"`
	NASIP                     string    `json:"nas_ip,omitempty"`
	NASIdentifier             string    `json:"nas_identifier,omitempty"`
	CalledStationID           string    `json:"called_station_id,omitempty"`
	CallingStationID          string    `json:"calling_station_id,omitempty"`
	SSID                      string    `json:"ssid,omitempty"`
	BSSID                     string    `json:"bssid,omitempty"`
	AcctSessionID             string    `json:"acct_session_id,omitempty"`
	SessionTimeoutSeconds     int       `json:"session_timeout_seconds"`
	AuthStartTime             time.Time `json:"auth_start_time"`
	AuthExpiresAt             time.Time `json:"auth_expires_at"`
	LastSeenTime              time.Time `json:"last_seen_time"`
	LastAccessAcceptSessionID string    `json:"last_access_accept_session_id,omitempty"`
	LastAccountingStopAt      time.Time `json:"last_accounting_stop_at,omitempty"`
	LastAccountingStopCause   string    `json:"last_accounting_stop_cause,omitempty"`
}

type AuthCacheUpdate struct {
	MACAddress                string
	IMSI                      string
	UserName                  string
	APN                       string
	MSISDN                    string
	NASIP                     string
	NASIdentifier             string
	CalledStationID           string
	CallingStationID          string
	SSID                      string
	BSSID                     string
	AcctSessionID             string
	SessionTimeoutSeconds     int
	AuthStartTime             time.Time
	AuthExpiresAt             time.Time
	LastSeenTime              time.Time
	LastAccessAcceptSessionID string
	LastAccountingStopAt      time.Time
	LastAccountingStopCause   string
}

type RecoveryTombstone struct {
	MAC              net.HardwareAddr `json:"mac,omitempty"`
	IMSI             string           `json:"imsi,omitempty"`
	APN              string           `json:"apn,omitempty"`
	OldSubscriberIP  net.IP           `json:"old_subscriber_ip,omitempty"`
	OldSessionID     string           `json:"old_session_id,omitempty"`
	OldRemoteTEID    uint32           `json:"old_remote_teid,omitempty"`
	OldLocalTEID     uint32           `json:"old_local_teid,omitempty"`
	OriginalUsername string           `json:"original_username,omitempty"`
	EAPIdentity      string           `json:"eap_identity,omitempty"`
	RadiusState      string           `json:"radius_state,omitempty"`
	NASIP            string           `json:"nas_ip,omitempty"`
	NASIdentifier    string           `json:"nas_identifier,omitempty"`
	AcctSessionID    string           `json:"acct_session_id,omitempty"`
	CallingStationID string           `json:"calling_station_id,omitempty"`
	CalledStationID  string           `json:"called_station_id,omitempty"`
	Class            []byte           `json:"class,omitempty"`
	ConnectInfo      string           `json:"connect_info,omitempty"`
	FramedMTU        uint32           `json:"framed_mtu,omitempty"`
	Reason           string           `json:"reason,omitempty"`
	State            RecoveryState    `json:"state"`
	CreatedAt        time.Time        `json:"created_at"`
	ExpiresAt        time.Time        `json:"expires_at"`
	LastAction       string           `json:"last_action,omitempty"`
	LastError        string           `json:"last_error,omitempty"`
}

// Tombstone builds a RecoveryTombstone carrying what a RADIUS Disconnect-Request
// needs, without storing it in the manager.
func (s *Session) Tombstone(reason string) *RecoveryTombstone {
	t := &RecoveryTombstone{
		IMSI: s.IMSI, APN: s.APN, OldSubscriberIP: s.SubscriberIP, OldSessionID: s.ID, OriginalUsername: s.Username,
		EAPIdentity: s.EAPIdentity, NASIP: s.NASIP, NASIdentifier: s.NASIdentifier, AcctSessionID: s.AcctSessionID,
		CallingStationID: s.CallingStationID, CalledStationID: s.CalledStationID, Class: s.RadiusClass, Reason: reason,
	}
	if hw, err := net.ParseMAC(s.MACAddress); err == nil {
		t.MAC = hw
	}
	return t
}
