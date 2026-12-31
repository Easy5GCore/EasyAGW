package radius

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"time"

	"github.com/vectorcore/twag/internal/config"
	"github.com/vectorcore/twag/internal/metrics"
	"github.com/vectorcore/twag/internal/session"
	radiustransport "layeh.com/radius"
	"layeh.com/radius/rfc2865"
	"layeh.com/radius/rfc2866"
	"layeh.com/radius/rfc3576"
)

type DynamicAuthorizer struct {
	cfg config.RadiusDisconnectConfig
	log *slog.Logger
	// secretFor, when set, returns the shared secret for a NAS address
	// (per-AP secrets); an empty result falls back to cfg.Secret.
	secretFor func(net.IP) string
	// stream, when set and holding a connection from the NAS, carries the
	// request instead of UDP (a RadSec peer).
	stream StreamExchanger
}

// StreamExchanger sends a request down an AP's existing RadSec connection.
type StreamExchanger interface {
	Has(nasIP string) bool
	Exchange(ctx context.Context, nasIP string, p *radiustransport.Packet) (*radiustransport.Packet, error)
}

// SetStreamExchanger installs the RadSec path for Disconnect/CoA.
func (d *DynamicAuthorizer) SetStreamExchanger(x StreamExchanger) { d.stream = x }

// SetSecretResolver installs a per-NAS shared-secret lookup.
func (d *DynamicAuthorizer) SetSecretResolver(fn func(net.IP) string) { d.secretFor = fn }

func NewDynamicAuthorizer(cfg config.RadiusDisconnectConfig, log *slog.Logger) *DynamicAuthorizer {
	return &DynamicAuthorizer{cfg: cfg, log: log}
}

func (d *DynamicAuthorizer) DisconnectOrCoA(ctx context.Context, tombstone *session.RecoveryTombstone) error {
	if tombstone == nil {
		return fmt.Errorf("recovery tombstone is required")
	}
	if !d.cfg.Enabled {
		return fmt.Errorf("RADIUS dynamic authorization disabled")
	}
	return d.send(ctx, tombstone)
}

// Disconnect sends a Disconnect-Request for an operator-initiated release.
// It works even when session_recovery.radius_disconnect.enabled is false.
func (d *DynamicAuthorizer) Disconnect(ctx context.Context, tombstone *session.RecoveryTombstone) error {
	if tombstone == nil {
		return fmt.Errorf("recovery tombstone is required")
	}
	cfg := *d
	cfg.cfg.RequestType = "disconnect"
	return cfg.send(ctx, tombstone)
}

func (d *DynamicAuthorizer) secretForNAS(nasIP string) string {
	if d.secretFor != nil {
		if s := d.secretFor(net.ParseIP(nasIP)); s != "" {
			return s
		}
	}
	return d.cfg.Secret
}

func (d *DynamicAuthorizer) send(ctx context.Context, tombstone *session.RecoveryTombstone) error {
	nasIP := tombstone.NASIP
	if net.ParseIP(nasIP) == nil {
		return fmt.Errorf("RADIUS dynamic authorization destination NAS IP unavailable for session")
	}
	addr := fmt.Sprintf("%s:%d", nasIP, d.cfg.NASPort)
	code := radiustransport.CodeDisconnectRequest
	ack := radiustransport.CodeDisconnectACK
	nak := radiustransport.CodeDisconnectNAK
	requestType := "disconnect"
	if d.cfg.RequestType == "coa" {
		code = radiustransport.CodeCoARequest
		ack = radiustransport.CodeCoAACK
		nak = radiustransport.CodeCoANAK
		requestType = "coa"
	}
	attempts := d.cfg.Retries + 1
	var lastErr error
	for attempt := 1; attempt <= attempts; attempt++ {
		viaStream := d.stream != nil && d.stream.Has(nasIP)
		secret := d.secretForNAS(nasIP)
		if viaStream {
			secret = RadSecSecret
		}
		packet := radiustransport.New(code, []byte(secret))
		addDynamicAuthorizationAttributes(packet, tombstone, nasIP)
		timeout := time.Duration(d.cfg.TimeoutSeconds) * time.Second
		if timeout <= 0 {
			timeout = 3 * time.Second
		}
		attemptCtx, cancel := context.WithTimeout(ctx, timeout)
		msg := "RADIUS Disconnect-Request sent for session recovery"
		if requestType == "coa" {
			msg = "RADIUS CoA-Request sent for session recovery"
		}
		d.log.Info(msg,
			"request_type", requestType,
			"attempt", attempt,
			"max_attempts", attempts,
			"nas_ip", nasIP,
			"nas_port", d.cfg.NASPort,
			"old_session_id", tombstone.OldSessionID,
			"imsi", tombstone.IMSI,
			"mac", tombstone.MAC.String(),
			"old_subscriber_ip", ipString(tombstone.OldSubscriberIP),
		)
		var resp *radiustransport.Packet
		var err error
		if viaStream {
			resp, err = d.stream.Exchange(attemptCtx, nasIP, packet)
		} else {
			resp, err = radiustransport.Exchange(attemptCtx, packet, addr)
		}
		cancel()
		if err != nil {
			lastErr = err
			metrics.DMTotal.Inc(requestType, dmErrorResult(err))
			DMStats.Record(nasIP, requestType, dmErrorResult(err))
			d.log.Warn("RADIUS dynamic authorization request failed",
				"request_type", requestType,
				"attempt", attempt,
				"max_attempts", attempts,
				"nas_addr", addr,
				"old_session_id", tombstone.OldSessionID,
				"error", err,
			)
			continue
		}
		if resp.Code == ack {
			metrics.DMTotal.Inc(requestType, "ack")
			DMStats.Record(nasIP, requestType, "ack")
			d.log.Info("RADIUS dynamic authorization ACK received",
				"request_type", requestType,
				"nas_addr", addr,
				"old_session_id", tombstone.OldSessionID,
				"imsi", tombstone.IMSI,
				"mac", tombstone.MAC.String(),
			)
			return nil
		}
		if resp.Code == nak {
			metrics.DMTotal.Inc(requestType, "nak")
			DMStats.Record(nasIP, requestType, "nak")
			cause := rfc3576.ErrorCause_Get(resp)
			return fmt.Errorf("RADIUS %s NAK received: error_cause=%s", requestType, cause.String())
		}
		lastErr = fmt.Errorf("unexpected RADIUS dynamic authorization response code %s", resp.Code.String())
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("RADIUS dynamic authorization timed out")
	}
	return lastErr
}

func dmErrorResult(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timeout"
	}
	return "error"
}

func addDynamicAuthorizationAttributes(packet *radiustransport.Packet, tombstone *session.RecoveryTombstone, nasIP string) {
	if tombstone.OriginalUsername != "" {
		_ = rfc2865.UserName_SetString(packet, tombstone.OriginalUsername)
	} else if tombstone.IMSI != "" {
		_ = rfc2865.UserName_SetString(packet, tombstone.IMSI)
	}
	callingStationID := tombstone.CallingStationID
	if callingStationID == "" && tombstone.MAC != nil {
		callingStationID = tombstone.MAC.String()
	}
	if callingStationID != "" {
		_ = rfc2865.CallingStationID_SetString(packet, callingStationID)
	}
	if tombstone.CalledStationID != "" {
		_ = rfc2865.CalledStationID_SetString(packet, tombstone.CalledStationID)
	}
	if ip := net.ParseIP(nasIP); ip != nil {
		_ = rfc2865.NASIPAddress_Set(packet, ip)
	}
	if tombstone.NASIdentifier != "" {
		_ = rfc2865.NASIdentifier_SetString(packet, tombstone.NASIdentifier)
	}
	if tombstone.AcctSessionID != "" {
		_ = rfc2866.AcctSessionID_SetString(packet, tombstone.AcctSessionID)
	} else if tombstone.OldSessionID != "" {
		_ = rfc2866.AcctSessionID_SetString(packet, tombstone.OldSessionID)
	}
	if len(tombstone.Class) > 0 {
		_ = rfc2865.Class_Set(packet, tombstone.Class)
	} else if tombstone.OldSessionID != "" {
		_ = rfc2865.Class_SetString(packet, tombstone.OldSessionID)
	}
	if tombstone.OldSubscriberIP != nil {
		_ = rfc2865.FramedIPAddress_Set(packet, tombstone.OldSubscriberIP)
	}
}

func ipString(ip net.IP) string {
	if ip == nil {
		return ""
	}
	return ip.String()
}
