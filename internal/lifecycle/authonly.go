package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/vectorcore/twag/internal/aaa"
	"github.com/vectorcore/twag/internal/config"
	"github.com/vectorcore/twag/internal/events"
	"github.com/vectorcore/twag/internal/metrics"
	"github.com/vectorcore/twag/internal/session"
)

// Access mode auth_only (local breakout): the AP authenticates the phone
// through EasyAGW (RADIUS or RadSec, EAP-AKA/AKA' relayed over STa) and keeps
// the data path to itself. There is no S2a session, no IP from the gateway, no
// DHCP or ARP service and no user plane. The session record exists to show who
// is on which AP, to take the RADIUS accounting, to release the user on
// operator request (CoA/Disconnect) and to end the STa session at the AAA.

type keepSTaKey struct{}

// authOnlyTimeout is how long an auth_only session lives without accounting.
func (s *Service) authOnlyTimeout() time.Duration {
	return time.Duration(s.cfg.AuthOnly.SessionTimeoutSeconds) * time.Second
}

// acceptAuthOnly records an authenticated phone without touching S2a. res is
// the successful STa result (it carries the MSK for the Access-Accept).
func (s *Service) acceptAuthOnly(ctx context.Context, req EAPRequest, res *aaa.EAPResult) (*EAPResponse, error) {
	imsi := coalesceString(res.IMSI, req.IMSI)
	apn := coalesceString(res.APN, req.APN)
	unlock, err := s.lockSubscriber(ctx, imsi, req.MACAddress, apn)
	if err != nil {
		return nil, err
	}
	defer unlock()
	// A re-authentication (roaming to another AP, a new association) replaces
	// the old record. No STR: the new login is the one the AAA now holds.
	if existing := s.findAttachExisting(AttachRequest{IMSI: imsi, MACAddress: req.MACAddress, APN: apn}); existing != nil {
		kctx := context.WithValue(ctx, keepSTaKey{}, true)
		if _, err := s.detachSessionLocked(kctx, existing); err != nil {
			s.log.Warn("auth_only: replacing the old session failed", append(sessionLogAttrs(existing), "error", err)...)
		}
	}
	sess := s.sessions.Create(session.CreateInput{
		IMSI:             imsi,
		MSISDN:           coalesceString(res.MSISDN, req.MSISDN),
		MACAddress:       req.MACAddress,
		APN:              apn,
		Realm:            req.Realm,
		SSID:             coalesceString(req.SSID, config.SSIDFromCalledStationID(req.CalledStationID)),
		WiFiMode:         req.WiFiMode,
		AccessMode:       config.AccessModeAuthOnly,
		STaSessionID:     res.SessionID,
		MSKSent:          len(res.MSK) == 64,
		Username:         req.Username,
		EAPIdentity:      req.EAPIdentity,
		CallingStationID: req.CallingStationID,
		CalledStationID:  req.CalledStationID,
		NASIP:            req.NASIP,
		NASIdentifier:    req.NASIdentifier,
		AcctSessionID:    req.AcctSessionID,
		RadiusState:      res.SessionID,
		RadiusClass:      req.RadiusClass,
		ConnectInfo:      req.ConnectInfo,
		FramedMTU:        req.FramedMTU,
		AccessType:       config.AccessModeAuthOnly,
		TTL:              s.authOnlyTimeout(),
	})
	// Pending -> ... -> Active is the one valid chain; S2a is skipped.
	for _, step := range []func(string) (*session.Session, error){s.sessions.MarkAuthPending, s.sessions.MarkAuthorized, s.sessions.MarkPGWPending, s.sessions.MarkActive} {
		if _, err := step(sess.ID); err != nil {
			_, _ = s.sessions.Delete(sess.ID)
			return nil, err
		}
	}
	metrics.AttachTotal.Inc("success", config.AccessModeAuthOnly)
	metrics.AccessModeSessions.Inc(config.AccessModeAuthOnly, "created")
	events.Default.Add(events.Event{Type: events.TypeAttach, Result: "success", IMSI: imsi, MSISDN: sess.MSISDN, MAC: req.MACAddress,
		SSID: sess.SSID, AP: coalesceString(req.NASIdentifier, req.NASIP), APN: apn, Detail: fmt.Sprintf("auth_only; msk_sent=%t", sess.MSKSent)})
	s.log.Info("auth_only session recorded; no S2a, no gateway IP",
		"session_id", sess.ID, "imsi", imsi, "mac", req.MACAddress, "ssid", sess.SSID, "ap", coalesceString(req.NASIdentifier, req.NASIP),
		"msk_sent", sess.MSKSent, "sta_session_id", res.SessionID)
	return &EAPResponse{
		SessionID:  coalesceString(sess.ID, res.SessionID),
		State:      string(aaa.EAPStateSuccess),
		IMSI:       imsi,
		APN:        apn,
		EAPPayload: res.EAPPayload,
		MSK:        append([]byte(nil), res.MSK...),
	}, nil
}

// releaseAuthOnly ends an auth_only session: it leaves the table and, unless
// a newer login holds the STa session (keepSTaKey) or the user has another
// session left here, the AAA gets a Session-Termination-Request.
func (s *Service) releaseAuthOnly(ctx context.Context, sess *session.Session) (*DetachResponse, error) {
	terminating, err := s.sessions.MarkTerminating(sess.ID)
	if err != nil {
		return nil, err
	}
	var errs []error
	terminated, _ := s.sessions.Delete(terminating.ID)
	if keep, _ := ctx.Value(keepSTaKey{}).(bool); !keep && terminating.STaSessionID != "" && !s.otherSessionOf(terminating) {
		if t, ok := s.aaa.(aaa.SessionTerminator); ok {
			tctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			err := t.TerminateSession(tctx, terminating.STaSessionID, terminating.IMSI)
			cancel()
			if err != nil {
				errs = append(errs, fmt.Errorf("STa session termination: %w", err))
				metrics.AccessModeSessions.Inc(config.AccessModeAuthOnly, "str_error")
			} else {
				metrics.AccessModeSessions.Inc(config.AccessModeAuthOnly, "str_ok")
			}
		}
	}
	if terminated != nil {
		s.log.Info("auth_only session terminated", sessionLogAttrs(terminated)...)
		metrics.DetachTotal.Inc(detachReasonLabel(terminated))
		metrics.AccessModeSessions.Inc(config.AccessModeAuthOnly, "ended")
		events.Default.Add(events.Event{Type: events.TypeDetach, Result: "ok", Cause: terminated.AcctTerminateCause, IMSI: terminated.IMSI,
			MSISDN: terminated.MSISDN, MAC: terminated.MACAddress, IP: ipString(terminated.SubscriberIP), SSID: terminated.SSID,
			AP: coalesceString(terminated.NASIdentifier, terminated.NASIP), APN: terminated.APN, Detail: "auth_only: " + terminated.Reason})
	}
	return detachResponseFromSession(terminated), errors.Join(errs...)
}

// otherSessionOf reports whether the same IMSI has another live session here.
func (s *Service) otherSessionOf(sess *session.Session) bool {
	for _, x := range s.sessions.List() {
		if x.ID != sess.ID && x.IMSI == sess.IMSI && x.State != session.Terminated && x.State != session.Failed {
			return true
		}
	}
	return false
}

// noteAuthOnlyIP keeps the address the AP reports (Framed-IP-Address of the
// accounting packet) on an auth_only session; the gateway never assigns one.
func (s *Service) noteAuthOnlyIP(sess *session.Session, req AccountingRequest) {
	if sess == nil || sess.AccessMode != config.AccessModeAuthOnly || req.FramedIPAddress == nil || req.FramedIPAddress.IsUnspecified() {
		return
	}
	_, _ = s.sessions.UpdateSubscriberIP(sess.ID, req.FramedIPAddress)
}

// SweepAuthOnly ends auth_only sessions with no accounting (or creation) for
// the auth_only timeout, so a session whose Accounting-Stop never arrived does
// not stay, and the STa session at the AAA is closed. It returns how many ended.
func (s *Service) SweepAuthOnly(ctx context.Context, now time.Time) int {
	timeout := s.authOnlyTimeout()
	if timeout <= 0 {
		return 0
	}
	n := 0
	for _, x := range s.sessions.List() {
		if x.AccessMode != config.AccessModeAuthOnly || x.State != session.Active {
			continue
		}
		last := x.CreatedAt
		if x.LastAccountingAt.After(last) {
			last = x.LastAccountingAt
		}
		if now.Sub(last) < timeout {
			continue
		}
		unlock, err := s.lockSubscriber(ctx, x.IMSI, x.MACAddress, x.APN)
		if err != nil {
			continue
		}
		cur, ok := s.sessions.Get(x.ID)
		if ok && cur.State == session.Active {
			cur.Reason = "auth_only session timeout"
			if _, err := s.detachSessionLocked(ctx, cur); err != nil {
				s.log.Warn("auth_only sweep failed", append(sessionLogAttrs(cur), "error", err)...)
			}
			n++
		}
		unlock()
	}
	return n
}

// RunAuthOnlySweeper calls SweepAuthOnly every 30 s until ctx ends.
func (s *Service) RunAuthOnlySweeper(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			s.SweepAuthOnly(ctx, now)
		}
	}
}
