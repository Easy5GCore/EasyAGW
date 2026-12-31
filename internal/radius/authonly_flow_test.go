package radius

import (
	"context"
	"log/slog"
	"net"
	"sync"
	"testing"

	"github.com/vectorcore/twag/internal/aaa"
	"github.com/vectorcore/twag/internal/config"
	"github.com/vectorcore/twag/internal/lifecycle"
	"github.com/vectorcore/twag/internal/session"
	radiustransport "layeh.com/radius"
	"layeh.com/radius/rfc2865"
	"layeh.com/radius/rfc2866"
	"layeh.com/radius/rfc2869"
	"layeh.com/radius/vendors/microsoft"
)

// fakeSTa answers the identity with an EAP-AKA' challenge and the challenge
// response with success and a 64 byte MSK, and records the STRs.
type fakeSTa struct {
	mu   sync.Mutex
	eap  int
	strs []string
}

func (f *fakeSTa) Start(context.Context) error { return nil }
func (f *fakeSTa) Stop() error                 { return nil }
func (f *fakeSTa) Type() string                { return "fake-sta" }
func (f *fakeSTa) Authenticate(context.Context, aaa.AuthRequest) (*aaa.AuthResult, error) {
	return &aaa.AuthResult{Allowed: true}, nil
}
func (f *fakeSTa) ExchangeEAP(_ context.Context, r aaa.EAPRequest) (*aaa.EAPResult, error) {
	f.mu.Lock()
	f.eap++
	n := f.eap
	f.mu.Unlock()
	sid := r.SessionID
	if sid == "" {
		sid = "agw.epc.example;1;1"
	}
	if n == 1 {
		return &aaa.EAPResult{SessionID: sid, State: aaa.EAPStateChallenge, IMSI: "001010000000001", APN: r.APN, EAPPayload: []byte{1, 2, 0, 5, 50}}, nil
	}
	msk := make([]byte, 64)
	for i := range msk {
		msk[i] = byte(0xA0 + i%16)
	}
	return &aaa.EAPResult{SessionID: sid, State: aaa.EAPStateSuccess, Allowed: true, IMSI: "001010000000001", MSISDN: "15550001", APN: r.APN,
		EAPPayload: []byte{3, 2, 0, 4}, MSK: msk}, nil
}
func (f *fakeSTa) TerminateSession(_ context.Context, sid, _ string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.strs = append(f.strs, sid)
	return nil
}

func TestAuthOnlyRADIUSFlowWithFakeSTa(t *testing.T) {
	cfg := &config.Config{
		Subscriber: config.SubscriberConfig{DefaultAPN: "internet", DefaultRealm: "wlan.epc.example"},
		Radius: config.RadiusConfig{AccessAccept: config.RadiusAccessAcceptConfig{SessionTimeoutSeconds: 3600},
			Accounting: config.RadiusAccountingConfig{ClearSessionOnStop: false}},
		AuthOnly: config.AuthOnlyConfig{SessionTimeoutSeconds: 3900},
	}
	sta := &fakeSTa{}
	sm := session.NewManager(slog.New(slog.DiscardHandler))
	// no PGW, no IPAM, no routing: an auth_only login must not touch them
	lc := lifecycle.New(cfg, sta, sm, nil, nil, nil, slog.New(slog.DiscardHandler))
	srv := New(cfg.Radius, cfg.Subscriber, lc, slog.New(slog.DiscardHandler))
	srv.SetDefaultAccessMode(config.AccessModeAuthOnly)
	lc.SetPolicyResolver(srv.ResolvePolicy)
	ap := &net.UDPAddr{IP: net.ParseIP("198.51.100.7"), Port: 40000}

	newReq := func(state string) *radiustransport.Packet {
		p := radiustransport.New(radiustransport.CodeAccessRequest, []byte("ap-secret"))
		_ = rfc2865.UserName_SetString(p, "0001010000000001@wlan.mnc001.mcc001.3gppnetwork.org")
		_ = rfc2865.CallingStationID_SetString(p, "AA-BB-CC-DD-EE-01")
		_ = rfc2865.CalledStationID_SetString(p, "00-11-22-33-44-55:Guest")
		_ = rfc2865.NASIdentifier_SetString(p, "ap-lobby")
		_ = rfc2865.NASIPAddress_Set(p, net.ParseIP("198.51.100.7"))
		if state != "" {
			_ = rfc2865.State_SetString(p, state)
		}
		_ = rfc2869.EAPMessage_Set(p, []byte{2, 1, 0, 10, 1, 'i', 'd', 'e', 'n', 't'})
		return p
	}
	w1 := &captureWriter{}
	srv.handle(w1, &radiustransport.Request{RemoteAddr: ap, Packet: newReq("")})
	if w1.packet == nil || w1.packet.Code != radiustransport.CodeAccessChallenge {
		t.Fatalf("first answer %v, want Access-Challenge", w1.packet)
	}
	state := rfc2865.State_GetString(w1.packet)
	req2, w2 := newReq(state), &captureWriter{}
	srv.handle(w2, &radiustransport.Request{RemoteAddr: ap, Packet: req2})
	if w2.packet == nil || w2.packet.Code != radiustransport.CodeAccessAccept {
		t.Fatalf("second answer %v, want Access-Accept", w2.packet)
	}
	if _, err := microsoft.MSMPPERecvKey_Lookup(w2.packet, req2); err != nil {
		t.Fatalf("MSK missing in the accept: %v", err)
	}
	if hasVLANAttrs(w2.packet) {
		t.Fatal("VLAN attribute in the accept")
	}
	list := sm.List()
	if len(list) != 1 || list[0].AccessMode != config.AccessModeAuthOnly || list[0].SSID != "Guest" || !list[0].MSKSent || list[0].NASIdentifier != "ap-lobby" {
		t.Fatalf("session %+v", list)
	}
	class := rfc2865.Class_Get(w2.packet)

	// accounting, from the same AP: start, interim with counters and the venue's address, stop
	srv.accounting = lc
	acct := func(status rfc2866.AcctStatusType, in uint32) {
		p := radiustransport.New(radiustransport.CodeAccountingRequest, []byte("ap-secret"))
		_ = rfc2866.AcctStatusType_Set(p, status)
		_ = rfc2866.AcctSessionID_SetString(p, "acct-1")
		_ = rfc2865.CallingStationID_SetString(p, "AA-BB-CC-DD-EE-01")
		_ = rfc2865.CalledStationID_SetString(p, "00-11-22-33-44-55:Guest")
		_ = rfc2865.NASIPAddress_Set(p, net.ParseIP("198.51.100.7"))
		_ = rfc2865.Class_Set(p, class)
		_ = rfc2865.FramedIPAddress_Set(p, net.ParseIP("203.0.113.40"))
		_ = rfc2866.AcctInputOctets_Set(p, rfc2866.AcctInputOctets(in))
		w := &captureWriter{}
		srv.handleAccounting(w, &radiustransport.Request{RemoteAddr: ap, Packet: p})
		if w.packet == nil || w.packet.Code != radiustransport.CodeAccountingResponse {
			t.Fatalf("accounting %v answered %v", status, w.packet)
		}
	}
	acct(rfc2866.AcctStatusType_Value_Start, 0)
	acct(rfc2866.AcctStatusType_Value_InterimUpdate, 9000)
	s := sm.List()[0]
	if s.AcctInputOctets != 9000 || s.SubscriberIP == nil || s.SubscriberIP.String() != "203.0.113.40" || !s.AccountingActive {
		t.Fatalf("accounting not recorded: %+v", s)
	}
	acct(rfc2866.AcctStatusType_Value_Stop, 9100)
	if len(sm.List()) != 0 {
		t.Fatal("session left after Accounting-Stop")
	}
	if len(sta.strs) != 1 || sta.strs[0] != state || state == "" {
		t.Fatalf("STR %v", sta.strs)
	}
}
