package radius

import (
	"context"
	"crypto/hmac"
	"crypto/md5"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net"
	"strings"
	"sync/atomic"
	"time"

	"github.com/vectorcore/twag/internal/config"
	"github.com/vectorcore/twag/internal/lifecycle"
	"github.com/vectorcore/twag/internal/metrics"
	radiustransport "layeh.com/radius"
	"layeh.com/radius/rfc2865"
	"layeh.com/radius/rfc2866"
	"layeh.com/radius/rfc2868"
	"layeh.com/radius/rfc2869"
	"layeh.com/radius/rfc3580"
)

const radiusDefaultVLANID = 10

type EAPService interface {
	ExchangeEAP(ctx context.Context, req lifecycle.EAPRequest) (*lifecycle.EAPResponse, error)
}

type AccountingService interface {
	HandleAccounting(ctx context.Context, req lifecycle.AccountingRequest) error
}

type liveState struct {
	cfg     config.RadiusConfig
	sub     config.SubscriberConfig
	ssids   []config.SSIDPolicy
	allowed []*net.IPNet
	// defaultMode is access.default_mode (live).
	defaultMode string
}

type Server struct {
	state            atomic.Pointer[liveState]
	running          atomic.Bool
	eap              EAPService
	accounting       AccountingService
	log              *slog.Logger
	server           *radiustransport.PacketServer
	accountingServer *radiustransport.PacketServer
	registry         *APRegistry
}

func (s *Server) lv() *liveState { return s.state.Load() }

// Running reports whether the RADIUS listeners are bound.
func (s *Server) Running() bool { return s.running.Load() }

// ListenAddrs returns the authentication and accounting listen addresses.
func (s *Server) ListenAddrs() (auth, acct string) {
	cfg := s.lv().cfg
	return cfg.ListenAddr, cfg.Accounting.ListenAddr
}

// SecretFor returns the live shared secret for a NAS address (used for CoA/DM).
func (s *Server) SecretFor(ip net.IP) string { return s.lv().cfg.SecretFor(ip) }

// SetSSIDPolicy installs the SSID policy table (live).
func (s *Server) SetSSIDPolicy(ssids []config.SSIDPolicy) {
	cur := *s.lv()
	cur.ssids = append([]config.SSIDPolicy(nil), ssids...)
	s.state.Store(&cur)
}

// SetDefaultAccessMode installs access.default_mode (live).
func (s *Server) SetDefaultAccessMode(mode string) {
	cur := *s.lv()
	cur.defaultMode = mode
	s.state.Store(&cur)
}

// AccessModeFor resolves the access mode for an AP (its source address) and an
// SSID: ssids[].access_mode, else radius.clients[].access_mode, else the default.
func (s *Server) AccessModeFor(ap net.Addr, ssid string) string {
	lv := s.lv()
	return config.ResolveAccessMode(lv.defaultMode, lv.cfg.Clients, lv.ssids, net.ParseIP(radiusSourceIP(ap)), ssid)
}

// Reload applies the live RADIUS keys (secrets, clients, allowed sources,
// VLAN, SSID policy). Listener addresses and enable
// flags are site keys and keep their running values.
func (s *Server) Reload(cfg config.RadiusConfig, sub config.SubscriberConfig, ssids []config.SSIDPolicy) {
	old := s.lv()
	cfg.Enabled = old.cfg.Enabled
	cfg.ListenAddr = old.cfg.ListenAddr
	cfg.Accounting.Enabled = old.cfg.Accounting.Enabled
	cfg.Accounting.ListenAddr = old.cfg.Accounting.ListenAddr
	// Access-Accept lifetime and auth-cache settings are also read by the
	// lifecycle service, so they are site keys and stay as started.
	cfg.AccessAccept = old.cfg.AccessAccept
	cfg.AuthCache = old.cfg.AuthCache
	if cfg.VLANID == 0 {
		cfg.VLANID = radiusDefaultVLANID
	}
	s.state.Store(&liveState{cfg: cfg, sub: sub, ssids: append([]config.SSIDPolicy(nil), ssids...), allowed: parseAllowedSources(cfg.AllowedSourceSubnets, s.log), defaultMode: old.defaultMode})
}

// secretSource resolves the shared secret per client (AP) at packet time so
// secret changes apply live.
type secretSource struct {
	s    *Server
	acct bool
}

func (ss secretSource) RADIUSSecret(_ context.Context, remote net.Addr) ([]byte, error) {
	ip := net.ParseIP(radiusSourceIP(remote))
	if ip == nil {
		return nil, fmt.Errorf("radius: no source address")
	}
	cfg := ss.s.lv().cfg
	var secret string
	if ss.acct {
		secret = cfg.AccountingSecretFor(ip)
	} else {
		secret = cfg.SecretFor(ip)
	}
	if secret == "" {
		return nil, fmt.Errorf("radius: no shared secret for %s", ip)
	}
	return []byte(secret), nil
}

func New(cfg config.RadiusConfig, sub config.SubscriberConfig, eap EAPService, logger *slog.Logger) *Server {
	if cfg.VLANID == 0 {
		cfg.VLANID = radiusDefaultVLANID
	}
	s := &Server{eap: eap, log: logger, registry: NewAPRegistry(logger)}
	s.state.Store(&liveState{cfg: cfg, sub: sub, allowed: parseAllowedSources(cfg.AllowedSourceSubnets, logger)})
	if accounting, ok := eap.(AccountingService); ok {
		s.accounting = accounting
	}
	s.lv().allowed = parseAllowedSources(cfg.AllowedSourceSubnets, logger)
	return s
}

func (s *Server) Start(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !s.lv().cfg.Enabled {
		return nil
	}
	if s.eap == nil {
		return fmt.Errorf("radius eap service is required")
	}
	if s.lv().cfg.Secret == "" && len(s.lv().cfg.Clients) == 0 {
		return fmt.Errorf("radius secret is required")
	}
	if len(s.lv().allowed) == 0 {
		s.log.Warn("RADIUS allowed_source_subnets is empty; accepting RADIUS from any source", "severity", "warning")
	}
	s.server = &radiustransport.PacketServer{
		Addr:         s.lv().cfg.ListenAddr,
		SecretSource: secretSource{s: s},
		Handler:      radiustransport.HandlerFunc(s.handle),
		ErrorLog:     log.New(radiusLogWriter{s.log}, "", 0),
	}
	errCh := make(chan error, 1)
	go func() {
		err := s.server.ListenAndServe()
		if errors.Is(err, radiustransport.ErrServerShutdown) {
			err = nil
		}
		errCh <- err
	}()
	select {
	case err := <-errCh:
		if err != nil {
			return fmt.Errorf("start radius server: %w", err)
		}
	case <-time.After(50 * time.Millisecond):
		s.log.Info("RADIUS server started", "listen_addr", s.lv().cfg.ListenAddr)
	case <-ctx.Done():
		_ = s.Stop(context.Background())
		return ctx.Err()
	}
	if s.lv().cfg.Accounting.Enabled {
		if s.accounting == nil {
			return fmt.Errorf("radius accounting service is required")
		}
		s.accountingServer = &radiustransport.PacketServer{
			Addr:         s.lv().cfg.Accounting.ListenAddr,
			SecretSource: secretSource{s: s, acct: true},
			Handler:      radiustransport.HandlerFunc(s.handleAccounting),
			ErrorLog:     log.New(radiusLogWriter{s.log}, "", 0),
		}
		acctErrCh := make(chan error, 1)
		go func() {
			err := s.accountingServer.ListenAndServe()
			if errors.Is(err, radiustransport.ErrServerShutdown) {
				err = nil
			}
			acctErrCh <- err
		}()
		select {
		case err := <-acctErrCh:
			if err != nil {
				return fmt.Errorf("start radius accounting server: %w", err)
			}
		case <-time.After(50 * time.Millisecond):
			s.log.Info("RADIUS accounting server started", "listen_addr", s.lv().cfg.Accounting.ListenAddr)
		case <-ctx.Done():
			_ = s.Stop(context.Background())
			return ctx.Err()
		}
	}
	s.running.Store(true)
	return nil
}

func (s *Server) Stop(ctx context.Context) error {
	s.running.Store(false)
	if s.server == nil {
		if s.accountingServer == nil {
			return nil
		}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if s.server != nil {
		if err := s.server.Shutdown(ctx); err != nil {
			return err
		}
		s.log.Info("RADIUS server stopped", "listen_addr", s.lv().cfg.ListenAddr)
	}
	if s.accountingServer != nil {
		if err := s.accountingServer.Shutdown(ctx); err != nil {
			return err
		}
		s.log.Info("RADIUS accounting server stopped", "listen_addr", s.lv().cfg.Accounting.ListenAddr)
	}
	return nil
}

func (s *Server) handle(w radiustransport.ResponseWriter, r *radiustransport.Request) {
	if !s.sourceAllowed(r.RemoteAddr) {
		metrics.RadiusDropped.Inc("unauthorized_source")
		s.log.Warn("RADIUS packet dropped from unauthorized source", "source_ip", radiusSourceIP(r.RemoteAddr), "allowed_source_subnets", s.lv().cfg.AllowedSourceSubnets)
		return
	}
	if r.Code != radiustransport.CodeAccessRequest {
		s.log.Warn("RADIUS request rejected", "remote_addr", r.RemoteAddr.String(), "code", r.Code.String(), "reason", "unsupported packet type")
		_ = w.Write(r.Response(radiustransport.CodeAccessReject))
		return
	}
	req := s.eapRequest(r.Packet, r.RemoteAddr)
	ap := s.apLabel(r.RemoteAddr)
	metrics.RadiusAPRequests.Inc(ap, "access_request")
	policy, hasPolicy := config.PolicyFor(s.lv().ssids, req.SSID)
	s.registry.Update(APObservation{
		SourceIP:         radiusSourceIP(r.RemoteAddr),
		NASIP:            req.NASIP,
		NASIdentifier:    req.NASIdentifier,
		CalledStationID:  req.CalledStationID,
		AccountingPacket: false,
	})
	eapInfo := describeEAP(req.EAPPayload)
	s.log.Info("RADIUS Access-Request received",
		"remote_addr", r.RemoteAddr.String(),
		"radius_id", r.Identifier,
		"radius_code", r.Code.String(),
		"username", req.Username,
		"imsi", req.IMSI,
		"mac", req.MACAddress,
		"apn", req.APN,
		"radius_state", req.SessionID,
		"has_state", req.SessionID != "",
		"has_message_authenticator", hasMessageAuthenticator(r.Packet),
		"eap_payload_len", len(req.EAPPayload),
		"eap_code", eapInfo.Code,
		"eap_id", eapInfo.Identifier,
		"eap_type", eapInfo.Type,
		"eap_type_name", eapInfo.TypeName,
		"eap_subtype", eapInfo.Subtype,
		"eap_subtype_name", eapInfo.SubtypeName,
	)
	if len(req.EAPPayload) == 0 {
		s.reject(w, r, req, "missing EAP-Message")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	resp, err := s.eap.ExchangeEAP(ctx, req)
	if err != nil {
		reason := err.Error()
		if resp != nil && resp.Reason != "" {
			reason = resp.Reason
		}
		s.reject(w, r, req, reason)
		return
	}
	if resp != nil && resp.State == "challenge" {
		challenge := r.Response(radiustransport.CodeAccessChallenge)
		challengeEAP := describeEAP(resp.EAPPayload)
		if len(resp.EAPPayload) > 0 {
			_ = rfc2869.EAPMessage_Set(challenge, resp.EAPPayload)
		}
		if resp.SessionID != "" {
			_ = rfc2865.State_SetString(challenge, resp.SessionID)
		}
		if len(resp.EAPPayload) > 0 {
			if err := s.setMessageAuthenticator(challenge); err != nil {
				s.reject(w, r, req, err.Error())
				return
			}
		}
		s.log.Info("RADIUS Access-Challenge sent",
			"remote_addr", r.RemoteAddr.String(),
			"radius_id", challenge.Identifier,
			"radius_code", challenge.Code.String(),
			"session_id", resp.SessionID,
			"username", req.Username,
			"imsi", coalesceString(resp.IMSI, req.IMSI),
			"mac", req.MACAddress,
			"reason", resp.Reason,
			"eap_payload_len", len(resp.EAPPayload),
			"eap_code", challengeEAP.Code,
			"eap_id", challengeEAP.Identifier,
			"eap_type", challengeEAP.Type,
			"eap_type_name", challengeEAP.TypeName,
			"eap_subtype", challengeEAP.Subtype,
			"eap_subtype_name", challengeEAP.SubtypeName,
			"has_message_authenticator", hasMessageAuthenticator(challenge),
		)
		_ = w.Write(challenge)
		s.countResponse(r.RemoteAddr, "challenge")
		return
	}
	accept := r.Response(radiustransport.CodeAccessAccept)
	if resp != nil && resp.SubscriberIP != "" {
		_ = rfc2865.FramedIPAddress_Set(accept, net.ParseIP(resp.SubscriberIP))
	}
	if resp != nil && resp.SessionID != "" {
		_ = rfc2865.Class_SetString(accept, resp.SessionID)
	}
	if err := s.addAccessAcceptLifetime(accept); err != nil {
		s.reject(w, r, req, err.Error())
		return
	}
	// vlan: the AP puts the SSID on the gateway's VLAN. tunnel: the SSID travels
	// in the tunnel, a VLAN attribute only when the policy names one (an inner
	// VLAN on controllers that take it from RADIUS). auth_only: the AP keeps
	// the phone on its own network, no VLAN attribute at all.
	vlanID := 0
	switch req.AccessMode {
	case config.AccessModeAuthOnly:
	case config.AccessModeTunnel:
		if hasPolicy {
			vlanID = policy.VLANID
		}
	default:
		vlanID = s.lv().cfg.VLANID
		if hasPolicy && policy.VLANID > 0 {
			vlanID = policy.VLANID
		}
	}
	if vlanID > 0 {
		if err := addVLAN(accept, vlanID); err != nil {
			s.reject(w, r, req, err.Error())
			return
		}
	}
	if resp != nil && len(resp.EAPPayload) > 0 {
		_ = rfc2869.EAPMessage_Set(accept, resp.EAPPayload)
		if len(resp.MSK) == 64 {
			if err := addMPPEKeys(accept, resp.MSK); err != nil {
				s.reject(w, r, req, err.Error())
				return
			}
			s.log.Info("RADIUS Access-Accept keying attributes added",
				"imsi", coalesceString(resp.IMSI, req.IMSI),
				"mac", req.MACAddress,
				"has_mppe_send_key", true,
				"has_mppe_recv_key", true,
				"msk_len", len(resp.MSK),
			)
		} else {
			s.log.Warn("RADIUS Access-Accept missing MPPE keys because STa DEA did not include MSK",
				"imsi", coalesceString(resp.IMSI, req.IMSI),
				"mac", req.MACAddress,
				"msk_present", len(resp.MSK) > 0,
				"msk_len", len(resp.MSK),
			)
		}
		if err := s.setMessageAuthenticator(accept); err != nil {
			s.reject(w, r, req, err.Error())
			return
		}
	}
	s.log.Info("RADIUS Access-Accept sent",
		"remote_addr", r.RemoteAddr.String(),
		"radius_id", accept.Identifier,
		"radius_code", accept.Code.String(),
		"session_id", eapStringValue(resp, func(r *lifecycle.EAPResponse) string { return r.SessionID }),
		"username", req.Username,
		"imsi", coalesceString(eapStringValue(resp, func(r *lifecycle.EAPResponse) string { return r.IMSI }), req.IMSI),
		"mac", req.MACAddress,
		"subscriber_ip", eapStringValue(resp, func(r *lifecycle.EAPResponse) string { return r.SubscriberIP }),
		"vlan_id", vlanID,
		"ssid", req.SSID,
		"wifi_mode", req.WiFiMode,
		"access_mode", req.AccessMode,
		"session_timeout_seconds", s.lv().cfg.AccessAccept.SessionTimeoutSeconds,
		"termination_action", s.lv().cfg.AccessAccept.TerminationAction,
		"idle_timeout_seconds", s.lv().cfg.AccessAccept.IdleTimeoutSeconds,
		"has_message_authenticator", hasMessageAuthenticator(accept),
	)
	_ = w.Write(accept)
	s.countResponse(r.RemoteAddr, "accept")
}

func (s *Server) handleAccounting(w radiustransport.ResponseWriter, r *radiustransport.Request) {
	if !s.sourceAllowed(r.RemoteAddr) {
		metrics.RadiusDropped.Inc("unauthorized_source")
		s.log.Warn("RADIUS packet dropped from unauthorized source", "source_ip", radiusSourceIP(r.RemoteAddr), "allowed_source_subnets", s.lv().cfg.AllowedSourceSubnets)
		return
	}
	if r.Code != radiustransport.CodeAccountingRequest {
		s.log.Warn("RADIUS accounting request rejected", "remote_addr", r.RemoteAddr.String(), "code", r.Code.String(), "reason", "unsupported packet type")
		return
	}
	req := s.accountingRequest(r.Packet, r.RemoteAddr)
	metrics.RadiusAPRequests.Inc(s.apLabel(r.RemoteAddr), "accounting_request")
	s.registry.Update(APObservation{
		SourceIP:         radiusSourceIP(r.RemoteAddr),
		NASIP:            req.NASIP,
		NASIdentifier:    req.NASIdentifier,
		CalledStationID:  req.CalledStationID,
		AccountingPacket: true,
	})
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	if s.accounting != nil {
		if err := s.accounting.HandleAccounting(ctx, req); err != nil {
			s.log.Warn("RADIUS accounting lifecycle handling failed",
				"remote_addr", r.RemoteAddr.String(),
				"acct_status_type", req.StatusType,
				"acct_session_id", req.AcctSessionID,
				"error", err,
			)
		}
	}
	_ = w.Write(r.Response(radiustransport.CodeAccountingResponse))
}

func (s *Server) accountingRequest(packet *radiustransport.Packet, remoteAddr net.Addr) lifecycle.AccountingRequest {
	status := rfc2866.AcctStatusType_Get(packet)
	username := rfc2865.UserName_GetString(packet)
	nasIP := ""
	if ip := rfc2865.NASIPAddress_Get(packet); ip != nil && ip.To4() != nil {
		nasIP = ip.String()
	}
	if nasIP == "" {
		nasIP = radiusSourceIP(remoteAddr)
	}
	framed := rfc2865.FramedIPAddress_Get(packet)
	if framed != nil && framed.Equal(net.IPv4zero) {
		framed = nil
	}
	eventTimestamp := rfc2869.EventTimestamp_Get(packet)
	return lifecycle.AccountingRequest{
		AccessMode:         s.AccessModeFor(remoteAddr, config.SSIDFromCalledStationID(rfc2865.CalledStationID_GetString(packet))),
		StatusType:         accountingStatus(status),
		UserName:           username,
		IMSI:               imsiFromNAI(username),
		MACAddress:         normalizeMAC(rfc2865.CallingStationID_GetString(packet)),
		CallingStationID:   rfc2865.CallingStationID_GetString(packet),
		CalledStationID:    rfc2865.CalledStationID_GetString(packet),
		NASIP:              nasIP,
		NASIdentifier:      rfc2865.NASIdentifier_GetString(packet),
		NASPort:            uint32(rfc2865.NASPort_Get(packet)),
		NASPortType:        rfc2865.NASPortType_Get(packet).String(),
		AcctSessionID:      rfc2866.AcctSessionID_GetString(packet),
		AcctMultiSessionID: rfc2866.AcctMultiSessionID_GetString(packet),
		AcctAuthentic:      rfc2866.AcctAuthentic_Get(packet).String(),
		AcctSessionTime:    uint32(rfc2866.AcctSessionTime_Get(packet)),
		InputOctets:        acctCounter(uint64(rfc2866.AcctInputOctets_Get(packet)), uint64(rfc2869.AcctInputGigawords_Get(packet))),
		OutputOctets:       acctCounter(uint64(rfc2866.AcctOutputOctets_Get(packet)), uint64(rfc2869.AcctOutputGigawords_Get(packet))),
		InputPackets:       uint64(rfc2866.AcctInputPackets_Get(packet)),
		OutputPackets:      uint64(rfc2866.AcctOutputPackets_Get(packet)),
		TerminateCause:     rfc2866.AcctTerminateCause_Get(packet).String(),
		FramedIPAddress:    framed,
		Class:              append([]byte(nil), rfc2865.Class_Get(packet)...),
		EventTimestamp:     eventTimestamp,
		ConnectInfo:        rfc2869.ConnectInfo_GetString(packet),
		SourceIP:           radiusSourceIP(remoteAddr),
	}
}

func accountingStatus(status rfc2866.AcctStatusType) lifecycle.AccountingStatus {
	switch status {
	case rfc2866.AcctStatusType_Value_Start:
		return lifecycle.AccountingStart
	case rfc2866.AcctStatusType_Value_Stop:
		return lifecycle.AccountingStop
	case rfc2866.AcctStatusType_Value_InterimUpdate:
		return lifecycle.AccountingInterimUpdate
	case rfc2866.AcctStatusType_Value_AccountingOn:
		return lifecycle.AccountingOn
	case rfc2866.AcctStatusType_Value_AccountingOff:
		return lifecycle.AccountingOff
	default:
		return lifecycle.AccountingStatus(status.String())
	}
}

func acctCounter(octets, gigawords uint64) uint64 {
	return (gigawords << 32) | octets
}

func (s *Server) addAccessAcceptLifetime(packet *radiustransport.Packet) error {
	if s.lv().cfg.AccessAccept.SessionTimeoutSeconds > 0 {
		if err := rfc2865.SessionTimeout_Set(packet, rfc2865.SessionTimeout(s.lv().cfg.AccessAccept.SessionTimeoutSeconds)); err != nil {
			return fmt.Errorf("set radius session timeout: %w", err)
		}
	}
	switch s.lv().cfg.AccessAccept.TerminationAction {
	case "", "radius_request":
		if err := rfc2865.TerminationAction_Set(packet, rfc2865.TerminationAction_Value_RADIUSRequest); err != nil {
			return fmt.Errorf("set radius termination action: %w", err)
		}
	case "default":
		if err := rfc2865.TerminationAction_Set(packet, rfc2865.TerminationAction_Value_Default); err != nil {
			return fmt.Errorf("set radius termination action: %w", err)
		}
	default:
		return fmt.Errorf("unsupported radius termination action %q", s.lv().cfg.AccessAccept.TerminationAction)
	}
	if s.lv().cfg.AccessAccept.IdleTimeoutSeconds > 0 {
		if err := rfc2865.IdleTimeout_Set(packet, rfc2865.IdleTimeout(s.lv().cfg.AccessAccept.IdleTimeoutSeconds)); err != nil {
			return fmt.Errorf("set radius idle timeout: %w", err)
		}
	}
	return nil
}

func addVLAN(packet *radiustransport.Packet, vlanID int) error {
	const tunnelTag byte = 0
	if err := rfc2868.TunnelType_Set(packet, tunnelTag, rfc3580.TunnelType_Value_VLAN); err != nil {
		return fmt.Errorf("set radius tunnel type: %w", err)
	}
	if err := rfc2868.TunnelMediumType_Set(packet, tunnelTag, rfc2868.TunnelMediumType_Value_IEEE802); err != nil {
		return fmt.Errorf("set radius tunnel medium type: %w", err)
	}
	if err := rfc2868.TunnelPrivateGroupID_SetString(packet, tunnelTag, fmt.Sprintf("%d", vlanID)); err != nil {
		return fmt.Errorf("set radius tunnel private group id: %w", err)
	}
	return nil
}

func (s *Server) reject(w radiustransport.ResponseWriter, r *radiustransport.Request, req lifecycle.EAPRequest, reason string) {
	s.log.Warn("RADIUS Access-Reject sent",
		"remote_addr", r.RemoteAddr.String(),
		"radius_id", r.Identifier,
		"username", req.Username,
		"imsi", req.IMSI,
		"mac", req.MACAddress,
		"reason", reason,
	)
	reject := r.Response(radiustransport.CodeAccessReject)
	_ = rfc2865.ReplyMessage_SetString(reject, reason)
	_ = w.Write(reject)
	s.countResponse(r.RemoteAddr, "reject")
}

// apLabel names the AP for per-AP metrics: the configured client name, else the source IP.
func (s *Server) apLabel(addr net.Addr) string {
	ip := radiusSourceIP(addr)
	if parsed := net.ParseIP(ip); parsed != nil {
		if name := s.lv().cfg.ClientNameFor(parsed); name != "" {
			return name
		}
	}
	if ip == "" {
		return "unknown"
	}
	return ip
}

func (s *Server) countResponse(addr net.Addr, code string) {
	metrics.RadiusAPResponses.Inc(s.apLabel(addr), code)
	s.registry.RecordResponse(radiusSourceIP(addr), code)
}

// Registry exposes the AP registry (read-only use) for the admin API.
func (s *Server) Registry() *APRegistry { return s.registry }

// ResolvePolicy returns the SSID policy for a Called-Station-Id.
func (s *Server) ResolvePolicy(calledStationID string) (config.SSIDPolicy, bool) {
	return config.PolicyFor(s.lv().ssids, config.SSIDFromCalledStationID(calledStationID))
}

type eapDescription struct {
	Code        string
	Identifier  int
	Type        int
	TypeName    string
	Subtype     int
	SubtypeName string
}

func describeEAP(payload []byte) eapDescription {
	desc := eapDescription{Identifier: -1, Type: -1, Subtype: -1}
	if len(payload) < 4 {
		return desc
	}
	desc.Code = eapCodeName(payload[0])
	desc.Identifier = int(payload[1])
	length := int(payload[2])<<8 | int(payload[3])
	if length > len(payload) || length < 4 {
		desc.Code = "invalid"
		return desc
	}
	if payload[0] == 1 || payload[0] == 2 {
		if length >= 5 {
			desc.Type = int(payload[4])
			desc.TypeName = eapTypeName(payload[4])
		}
		if (payload[4] == 23 || payload[4] == 50) && length >= 6 {
			desc.Subtype = int(payload[5])
			desc.SubtypeName = eapAKASubtypeName(payload[5])
		}
	}
	return desc
}

func eapCodeName(code byte) string {
	switch code {
	case 1:
		return "request"
	case 2:
		return "response"
	case 3:
		return "success"
	case 4:
		return "failure"
	default:
		return fmt.Sprintf("code-%d", code)
	}
}

func eapTypeName(typ byte) string {
	switch typ {
	case 1:
		return "identity"
	case 18:
		return "sim"
	case 23:
		return "aka"
	case 50:
		return "aka-prime"
	default:
		return fmt.Sprintf("type-%d", typ)
	}
}

func eapAKASubtypeName(subtype byte) string {
	switch subtype {
	case 1:
		return "challenge"
	case 2:
		return "authentication-rejection"
	case 4:
		return "synchronization-failure"
	case 5:
		return "identity"
	case 12:
		return "client-error"
	case 14:
		return "notification"
	default:
		return fmt.Sprintf("subtype-%d", subtype)
	}
}

func hasMessageAuthenticator(packet *radiustransport.Packet) bool {
	return len(rfc2869.MessageAuthenticator_Get(packet)) > 0
}

func (s *Server) setMessageAuthenticator(packet *radiustransport.Packet) error {
	if err := rfc2869.MessageAuthenticator_Set(packet, make([]byte, md5.Size)); err != nil {
		return err
	}
	wire, err := packet.MarshalBinary()
	if err != nil {
		return err
	}
	mac := hmac.New(md5.New, packet.Secret)
	_, _ = mac.Write(wire)
	return rfc2869.MessageAuthenticator_Set(packet, mac.Sum(nil))
}

func (s *Server) eapRequest(packet *radiustransport.Packet, remoteAddr net.Addr) lifecycle.EAPRequest {
	username := rfc2865.UserName_GetString(packet)
	eapPayload := rfc2869.EAPMessage_Get(packet)
	eapID := eapIdentity(eapPayload)
	if username == "" {
		username = eapID
	}
	mac := normalizeMAC(rfc2865.CallingStationID_GetString(packet))
	imsi := imsiFromNAI(username)
	nasIP := ""
	if ip := rfc2865.NASIPAddress_Get(packet); ip != nil && ip.To4() != nil {
		nasIP = ip.String()
	}
	if nasIP == "" {
		nasIP = radiusSourceIP(remoteAddr)
	}
	called := rfc2865.CalledStationID_GetString(packet)
	ssid := config.SSIDFromCalledStationID(called)
	apn, wifiMode := s.lv().sub.DefaultAPN, config.WiFiModeInternetViaEPDG
	var ambrUL, ambrDL uint32
	if policy, ok := config.PolicyFor(s.lv().ssids, ssid); ok {
		apn, wifiMode = policy.APN, policy.WiFiMode
		ambrUL, ambrDL = policy.AMBRUplinkKbps, policy.AMBRDownlinkKbps
	}
	return lifecycle.EAPRequest{
		AccessMode:       s.AccessModeFor(remoteAddr, ssid),
		SessionID:        rfc2865.State_GetString(packet),
		IMSI:             imsi,
		MACAddress:       mac,
		Username:         username,
		EAPIdentity:      eapID,
		Realm:            s.lv().sub.DefaultRealm,
		APN:              apn,
		SSID:             ssid,
		WiFiMode:         wifiMode,
		AMBRUplinkKbps:   ambrUL,
		AMBRDownlinkKbps: ambrDL,
		CallingStationID: rfc2865.CallingStationID_GetString(packet),
		CalledStationID:  called,
		NASIP:            nasIP,
		NASIdentifier:    rfc2865.NASIdentifier_GetString(packet),
		AcctSessionID:    rfc2866.AcctSessionID_GetString(packet),
		RadiusClass:      append([]byte(nil), rfc2865.Class_Get(packet)...),
		ConnectInfo:      rfc2869.ConnectInfo_GetString(packet),
		FramedMTU:        uint32(rfc2865.FramedMTU_Get(packet)),
		EAPPayload:       eapPayload,
	}
}

func radiusSourceIP(addr net.Addr) string {
	switch a := addr.(type) {
	case *net.UDPAddr:
		if a != nil && a.IP != nil {
			return a.IP.String()
		}
	case *net.TCPAddr:
		if a != nil && a.IP != nil {
			return a.IP.String()
		}
	}
	if addr == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return ""
	}
	return host
}

func parseAllowedSources(cidrs []string, log *slog.Logger) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(cidrs))
	for _, cidr := range cidrs {
		_, network, err := net.ParseCIDR(cidr)
		if err != nil {
			if log != nil {
				log.Warn("invalid RADIUS allowed source subnet ignored", "subnet", cidr, "error", err)
			}
			continue
		}
		out = append(out, network)
	}
	return out
}

func (s *Server) sourceAllowed(addr net.Addr) bool {
	if len(s.lv().allowed) == 0 {
		return true
	}
	ip := net.ParseIP(radiusSourceIP(addr))
	if ip == nil {
		return false
	}
	for _, network := range s.lv().allowed {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

func imsiFromNAI(username string) string {
	local := username
	if at := strings.IndexByte(local, '@'); at >= 0 {
		local = local[:at]
	}
	local = strings.TrimSpace(local)

	// EAP-AKA permanent identity:
	//   0<IMSI>@realm
	//
	// EAP-AKA' / AKA-Prime permanent identity:
	//   6<IMSI>@realm
	//
	// Android sends AKA-Prime as:
	//   6311435000070571@wlan.mnc435.mcc311.3gppnetwork.org
	//
	// The leading 6 is not part of the IMSI.
	//
	// Only strip when the prefix is really there: a decorated identity is
	// prefix + a full 15-digit IMSI (16 digits). A bare IMSI that happens to
	// start with 0 (every 001-01 test IMSI) or 6 must be kept intact.
	if len(local) == 16 && (local[0] == '0' || local[0] == '6') && looksLikeIMSI(local[1:]) {
		return local[1:]
	}

	if looksLikeIMSI(local) {
		return local
	}

	return ""
}

func looksLikeIMSI(s string) bool {
	// Real IMSI max length is 15 digits.
	// Do not allow 16 here, because decorated AKA identities like
	// 6<IMSI> are 16 digits and must be normalized first.
	if len(s) < 5 || len(s) > 15 {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func normalizeMAC(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" {
		return ""
	}
	replacer := strings.NewReplacer("-", ":", ".", "")
	s = replacer.Replace(s)
	if strings.Count(s, ":") == 5 {
		return s
	}
	if len(s) != 12 {
		return s
	}
	var b strings.Builder
	for i := 0; i < 12; i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(s[i : i+2])
	}
	return b.String()
}

func eapIdentity(payload []byte) string {
	if len(payload) < 5 {
		return ""
	}
	code := payload[0]
	length := int(payload[2])<<8 | int(payload[3])
	if code != 2 || length > len(payload) || payload[4] != 1 {
		return ""
	}
	return string(payload[5:length])
}

func coalesceString(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func eapStringValue(resp *lifecycle.EAPResponse, fn func(*lifecycle.EAPResponse) string) string {
	if resp == nil {
		return ""
	}
	return fn(resp)
}

type radiusLogWriter struct {
	log *slog.Logger
}

func (w radiusLogWriter) Write(p []byte) (int, error) {
	if w.log != nil {
		w.log.Warn("RADIUS server error", "error", strings.TrimSpace(string(p)))
	}
	return len(p), nil
}
