package lifecycle

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/vectorcore/twag/internal/aaa"
	"github.com/vectorcore/twag/internal/config"
	"github.com/vectorcore/twag/internal/session"
)

// staAAA is a fake STa: EAP success with a 64 byte MSK, and it records the
// Session-Termination-Requests it is asked to send.
type staAAA struct {
	fakeAAA
	mu   sync.Mutex
	strs []string
	n    int
}

func (a *staAAA) ExchangeEAP(_ context.Context, req aaa.EAPRequest) (*aaa.EAPResult, error) {
	a.mu.Lock()
	a.n++
	n := a.n
	a.mu.Unlock()
	msk := make([]byte, 64)
	for i := range msk {
		msk[i] = byte(i + 1)
	}
	sid := req.SessionID
	if sid == "" {
		sid = "agw;sta;" + string(rune('0'+n))
	}
	return &aaa.EAPResult{SessionID: sid, State: aaa.EAPStateSuccess, Allowed: true, IMSI: "001010000000001", MSISDN: "17892000001",
		APN: "internet", EAPPayload: []byte{3, 1, 0, 4}, MSK: msk}, nil
}

func (a *staAAA) TerminateSession(_ context.Context, sessionID, _ string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.strs = append(a.strs, sessionID)
	return nil
}

func (a *staAAA) terminated() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.strs...)
}

func authOnlyReq(mac, state string) EAPRequest {
	return EAPRequest{SessionID: state, IMSI: "001010000000001", MACAddress: mac, Username: "0001010000000001@wlan.example",
		APN: "internet", Realm: "wlan.example", AccessMode: config.AccessModeAuthOnly, WiFiMode: config.WiFiModeInternetViaEPDG,
		CalledStationID: "AA-BB-CC-00-00-01:Hotspot", SSID: "Hotspot", NASIP: "198.51.100.7", NASIdentifier: "ap-1",
		EAPPayload: []byte{2, 1, 0, 5, 1}}
}

func TestAuthOnlyFlowNeedsNoS2aAndSendsTheKeys(t *testing.T) {
	svc, deps := newTestService(t)
	sta := &staAAA{}
	svc.aaa = sta
	resp, err := svc.ExchangeEAP(context.Background(), authOnlyReq("aa:bb:cc:dd:ee:01", "agw;sta;1"))
	if err != nil {
		t.Fatalf("ExchangeEAP: %v", err)
	}
	if resp.State != string(aaa.EAPStateSuccess) || len(resp.MSK) != 64 {
		t.Fatalf("response %+v: want success with the 64 byte MSK", resp)
	}
	if resp.SubscriberIP != "" {
		t.Fatalf("the gateway handed out %q; auth_only never assigns an address", resp.SubscriberIP)
	}
	if deps.pgw.created != 0 {
		t.Fatalf("S2a Create Session was sent %d times in auth_only mode", deps.pgw.created)
	}
	list := svc.sessions.List()
	if len(list) != 1 {
		t.Fatalf("%d sessions, want 1", len(list))
	}
	s := list[0]
	if s.State != session.Active || s.AccessMode != config.AccessModeAuthOnly || !s.MSKSent || s.STaSessionID != "agw;sta;1" || s.SSID != "Hotspot" {
		t.Fatalf("session %+v", s)
	}
	if s.SubscriberIP != nil || s.GTPCTEID != 0 {
		t.Fatalf("session carries S2a/IP state: %+v", s)
	}
	if got := sta.terminated(); len(got) != 0 {
		t.Fatalf("STR sent before the session ended: %v", got)
	}
}

func TestAuthOnlyAccountingRecordsCountersAndStopEndsTheSTaSession(t *testing.T) {
	svc, deps := newTestService(t)
	svc.cfg.Radius.Accounting.ClearSessionOnStop = false // auth_only must end on Stop all the same
	sta := &staAAA{}
	svc.aaa = sta
	resp, err := svc.ExchangeEAP(context.Background(), authOnlyReq("aa:bb:cc:dd:ee:01", "agw;sta;1"))
	if err != nil {
		t.Fatal(err)
	}
	ip := net.ParseIP("203.0.113.44")
	base := AccountingRequest{MACAddress: "aa:bb:cc:dd:ee:01", Class: []byte(resp.SessionID), NASIP: "198.51.100.7", AccessMode: config.AccessModeAuthOnly, FramedIPAddress: ip}
	for _, st := range []struct {
		status AccountingStatus
		in     uint64
	}{{AccountingStart, 0}, {AccountingInterimUpdate, 4096}} {
		r := base
		r.StatusType, r.InputOctets = st.status, st.in
		if err := svc.HandleAccounting(context.Background(), r); err != nil {
			t.Fatalf("%s: %v", st.status, err)
		}
	}
	s := svc.sessions.List()[0]
	if s.AcctInputOctets != 4096 || !s.AccountingActive || s.SubscriberIP == nil || !s.SubscriberIP.Equal(ip) {
		t.Fatalf("accounting not recorded: %+v", s)
	}
	stop := base
	stop.StatusType, stop.TerminateCause = AccountingStop, "User-Request"
	if err := svc.HandleAccounting(context.Background(), stop); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if n := len(svc.sessions.List()); n != 0 {
		t.Fatalf("%d sessions left after Accounting-Stop", n)
	}
	if got := sta.terminated(); len(got) != 1 || got[0] != "agw;sta;1" {
		t.Fatalf("STR = %v, want one for agw;sta;1", got)
	}
	if deps.pgw.deleted != 0 {
		t.Fatalf("S2a Delete Session sent for an auth_only session")
	}
}

func TestAuthOnlyReauthenticationReplacesWithoutEndingTheNewSTaSession(t *testing.T) {
	svc, _ := newTestService(t)
	sta := &staAAA{}
	svc.aaa = sta
	for i, state := range []string{"agw;sta;1", "agw;sta;2"} {
		if _, err := svc.ExchangeEAP(context.Background(), authOnlyReq("aa:bb:cc:dd:ee:01", state)); err != nil {
			t.Fatalf("auth %d: %v", i, err)
		}
	}
	if got := sta.terminated(); len(got) != 0 {
		t.Fatalf("STR %v after a re-authentication: it would end the new login at the AAA", got)
	}
	list := svc.sessions.List()
	if len(list) != 1 || list[0].STaSessionID != "agw;sta;2" {
		t.Fatalf("sessions %+v, want only the second login", list)
	}
}

func TestAuthOnlySweepEndsSilentSessions(t *testing.T) {
	svc, _ := newTestService(t)
	svc.cfg.AuthOnly.SessionTimeoutSeconds = 600
	sta := &staAAA{}
	svc.aaa = sta
	if _, err := svc.ExchangeEAP(context.Background(), authOnlyReq("aa:bb:cc:dd:ee:01", "agw;sta;1")); err != nil {
		t.Fatal(err)
	}
	if n := svc.SweepAuthOnly(context.Background(), time.Now().Add(5*time.Minute)); n != 0 {
		t.Fatalf("swept %d sessions before the timeout", n)
	}
	if n := svc.SweepAuthOnly(context.Background(), time.Now().Add(11*time.Minute)); n != 1 {
		t.Fatalf("swept %d sessions after the timeout, want 1", n)
	}
	if len(svc.sessions.List()) != 0 || len(sta.terminated()) != 1 {
		t.Fatalf("sessions %d, STRs %v", len(svc.sessions.List()), sta.terminated())
	}
}

func TestAuthOnlyAccountingStartWithoutSessionIsNotDisconnected(t *testing.T) {
	svc, _ := newTestService(t)
	dm := &forcedDM{}
	svc.SetDynamicAuthorizer(dm)
	err := svc.HandleAccounting(context.Background(), AccountingRequest{StatusType: AccountingStart, MACAddress: "aa:bb:cc:dd:ee:09",
		NASIP: "198.51.100.7", AccessMode: config.AccessModeAuthOnly, AcctSessionID: "x"})
	if err != nil || len(dm.disconnects) != 0 {
		t.Fatalf("err=%v disconnects=%v: an auth_only AP's phone must be left alone", err, dm.disconnects)
	}
}

func TestVLANModeStillCreatesTheS2aSession(t *testing.T) {
	svc, deps := newTestService(t)
	req := authOnlyReq("aa:bb:cc:dd:ee:02", "agw;sta;9")
	req.AccessMode = config.AccessModeVLAN
	if _, err := svc.ExchangeEAP(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	if deps.pgw.created != 1 {
		t.Fatalf("vlan mode created %d S2a sessions, want 1", deps.pgw.created)
	}
}

// A tunnel (or VLAN) login does S2a and its session keeps the access mode it was resolved with: status, metrics and
// the sessions API count it under tunnel, not under the empty-means-vlan default.
func TestTunnelLoginKeepsItsAccessMode(t *testing.T) {
	for _, mode := range []string{config.AccessModeTunnel, config.AccessModeVLAN} {
		svc, deps := newTestService(t)
		svc.aaa = &staAAA{}
		req := authOnlyReq("aa:bb:cc:dd:ee:02", "agw;sta;1")
		req.AccessMode = mode
		resp, err := svc.ExchangeEAP(context.Background(), req)
		if err != nil {
			t.Fatalf("%s: ExchangeEAP: %v", mode, err)
		}
		if resp.State != string(aaa.EAPStateSuccess) || deps.pgw.created != 1 {
			t.Fatalf("%s: response %+v, %d S2a creates: want success and one Create Session", mode, resp, deps.pgw.created)
		}
		list := svc.sessions.List()
		if len(list) != 1 || list[0].AccessMode != mode {
			t.Fatalf("%s: sessions %+v: want one session with access mode %s", mode, list, mode)
		}
	}
}
