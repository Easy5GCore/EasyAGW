package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/vectorcore/twag/internal/aaa"
	"github.com/vectorcore/twag/internal/accessside"
	"github.com/vectorcore/twag/internal/admin"
	"github.com/vectorcore/twag/internal/config"
	"github.com/vectorcore/twag/internal/diameter"
	"github.com/vectorcore/twag/internal/events"
	"github.com/vectorcore/twag/internal/gtp"
	"github.com/vectorcore/twag/internal/lifecycle"
	"github.com/vectorcore/twag/internal/metrics"
	"github.com/vectorcore/twag/internal/pgw"
	radiusserver "github.com/vectorcore/twag/internal/radius"
	"github.com/vectorcore/twag/internal/routing"
	"github.com/vectorcore/twag/internal/session"
)

var discard = slog.New(slog.DiscardHandler)

func newTestRuntime(t *testing.T) (*runtime, *session.Manager, *lifecycle.Service, *radiusserver.DynamicAuthorizer) {
	t.Helper()
	cfg := config.Default()
	cfg.Radius.Enabled = false // no listeners, no raw sockets
	cfg.HA.GratuitousARPCount = 0
	sm := session.NewManager(discard)
	sta := diameter.NewStubSTaClient(cfg.AAA.STa, discard)
	prov, err := aaa.NewProvider(cfg.AAA, sta, discard)
	if err != nil {
		t.Fatal(err)
	}
	lc := lifecycle.New(cfg, prov, sm, nil, nil, nil, discard)
	rs := radiusserver.New(cfg.Radius, cfg.Subscriber, lc, discard)
	am := accessside.New(cfg, sm, discard)
	return newRuntime(cfg, discard, rs, am, lc, sm), sm, lc, radiusserver.NewDynamicAuthorizer(cfg.Recovery.RadiusDisconnect, discard)
}

func TestReconcilePromotesAndDemotes(t *testing.T) {
	rt, _, _, _ := newTestRuntime(t)
	ctx := context.Background()
	if rt.isActive() {
		t.Fatal("new runtime must not be active before reconcile")
	}
	if err := rt.reconcile(ctx, config.RoleStandby); err != nil || rt.isActive() {
		t.Fatalf("standby reconcile: err=%v active=%v", err, rt.isActive())
	}
	if err := rt.reconcile(ctx, config.RoleActive); err != nil || !rt.isActive() {
		t.Fatalf("promote: err=%v active=%v", err, rt.isActive())
	}
	if err := rt.reconcile(ctx, config.RoleActive); err != nil || !rt.isActive() {
		t.Fatal("idempotent promote failed")
	}
	if err := rt.reconcile(ctx, config.RoleStandby); err != nil || rt.isActive() {
		t.Fatalf("demote: err=%v active=%v", err, rt.isActive())
	}
	evs := events.Default.Query(0, events.TypeHA, 4)
	var got []string
	for _, e := range evs {
		got = append(got, e.Result)
	}
	if !strings.Contains(strings.Join(got, ","), "standby") || !strings.Contains(strings.Join(got, ","), "active") {
		t.Fatalf("HA events = %v", got)
	}
}

type fakePGW struct {
	deleted []string
	pcscf   []net.IP
}

func (f *fakePGW) Probe(context.Context) error                           { return nil }
func (f *fakePGW) StartEchoWatchdog(context.Context)                     {}
func (f *fakePGW) SetNetworkDeleteHandler(func(context.Context, uint32)) {}
func (f *fakePGW) CreateSession(_ context.Context, s *session.Session) (*pgw.CreateSessionResult, error) {
	return &pgw.CreateSessionResult{SubscriberIP: net.ParseIP("10.10.70.5"), PGWControlIP: net.ParseIP("198.51.100.37"), PGWUserIP: net.ParseIP("198.51.100.37"),
		GTPCTEID: 7, LocalGTPUTEID: 8, RemoteGTPUTEID: 9, PCSCF: f.pcscf}, nil
}
func (f *fakePGW) DeleteSession(_ context.Context, s *session.Session) error {
	f.deleted = append(f.deleted, s.IMSI)
	return nil
}
func (f *fakePGW) Close() error { return nil }
func (f *fakePGW) Type() string { return pgw.ModeGTP }

func TestReleaseSession(t *testing.T) {
	cfg := config.Default()
	cfg.Radius.Enabled = false
	cfg.Routing.InstallRoutes = false
	sm := session.NewManager(discard)
	sta := diameter.NewStubSTaClient(cfg.AAA.STa, discard)
	prov, err := aaa.NewProvider(cfg.AAA, sta, discard)
	if err != nil {
		t.Fatal(err)
	}
	fp := &fakePGW{pcscf: []net.IP{net.ParseIP("10.10.1.5")}}
	lc := lifecycle.New(cfg, prov, sm, nil, fp, routing.New(cfg.Routing, discard), discard)
	authz := radiusserver.NewDynamicAuthorizer(cfg.Recovery.RadiusDisconnect, discard)
	ctx := context.Background()

	if _, err := releaseSession(ctx, sm, lc, authz, "001010000000001", ""); !errors.Is(err, admin.ErrNotFound) {
		t.Fatalf("missing session err = %v", err)
	}
	resp, err := lc.AttachAuthorized(ctx, lifecycle.AttachRequest{IMSI: "001010000000001", MSISDN: "15550001", MACAddress: "aa:bb:cc:dd:ee:01",
		APN: "ims", Realm: "epc.example", WiFiMode: config.WiFiModeNativeIMS, CalledStationID: "AA-BB-CC-00-00-01:IMS-WiFi"}, nil)
	if err != nil {
		t.Fatalf("attach: %v", err)
	}
	sess, ok := sm.Get(resp.SessionID)
	if !ok || sess.State != session.Active || sess.SSID != "IMS-WiFi" || sess.WiFiMode != config.WiFiModeNativeIMS {
		t.Fatalf("session = %+v", sess)
	}
	if len(sess.PCSCF) != 1 || sess.PCSCF[0] != "10.10.1.5" {
		t.Fatalf("P-CSCF list not stored on the session: %v", sess.PCSCF)
	}
	sm.UpsertAuthCache(session.AuthCacheUpdate{MACAddress: "aa:bb:cc:dd:ee:01", IMSI: "001010000000001", APN: "ims", AuthExpiresAt: time.Now().Add(time.Hour), LastSeenTime: time.Now()})

	res, err := releaseSession(ctx, sm, lc, authz, "", "aa:bb:cc:dd:ee:01") // by MAC
	if err != nil {
		t.Fatalf("release: %v", err)
	}
	if res.S2aDelete != "ok" || res.IMSI != "001010000000001" || res.DM != "skipped: no NAS address" {
		t.Fatalf("result = %+v", res)
	}
	if len(fp.deleted) != 1 {
		t.Fatalf("S2a Delete not sent: %v", fp.deleted)
	}
	if _, ok := sm.LookupByIMSI("001010000000001"); ok {
		t.Fatal("session still present")
	}
	if _, ok := sm.LookupValidAuthCache("aa:bb:cc:dd:ee:01", "001010000000001", "ims", time.Now()); ok {
		t.Fatal("auth cache entry must be cleared by an operator release")
	}
	if _, err := releaseSession(ctx, sm, lc, authz, "001010000000001", ""); !errors.Is(err, admin.ErrNotFound) {
		t.Fatalf("second release err = %v", err)
	}
}

func TestTombstoneFromSession(t *testing.T) {
	s := &session.Session{ID: "s1", IMSI: "001010000000001", MACAddress: "aa:bb:cc:dd:ee:01", SubscriberIP: net.ParseIP("10.10.70.5"),
		NASIP: "192.0.2.10", NASIdentifier: "ap1", AcctSessionID: "acct", CalledStationID: "AA-BB-CC-00-00-01:Hotspot", RadiusClass: []byte("c")}
	tomb := tombstoneFromSession(s)
	if tomb.MAC.String() != "aa:bb:cc:dd:ee:01" || tomb.NASIP != "192.0.2.10" || tomb.AcctSessionID != "acct" || string(tomb.Class) != "c" || tomb.OldSessionID != "s1" {
		t.Fatalf("tombstone = %+v", tomb)
	}
}

func TestDMResultClassification(t *testing.T) {
	cases := []struct {
		err  error
		nas  string
		want string
	}{
		{nil, "192.0.2.10", "ack"},
		{errors.New("x"), "", "skipped: no NAS address"},
		{errors.New("RADIUS disconnect NAK received: error_cause=X"), "192.0.2.10", "nak"},
		{context.DeadlineExceeded, "192.0.2.10", "timeout"},
		{errors.New("read udp: i/o timeout"), "192.0.2.10", "timeout"},
		{errors.New("boom"), "192.0.2.10", "error: boom"},
	}
	for _, c := range cases {
		if got := dmResult(c.err, c.nas); got != c.want {
			t.Errorf("dmResult(%v,%q) = %q, want %q", c.err, c.nas, got, c.want)
		}
	}
}

func TestS2aInfoWithoutHealthSource(t *testing.T) {
	cfg := config.Default()
	cfg.GTP.LocalGTPCIP, cfg.GTP.RemotePGWGTPCIP = "203.0.113.52", "198.51.100.37"
	info := s2aInfo(cfg, nil)
	if info.LocalIP != "203.0.113.52" || info.PeerIP != "198.51.100.37" || info.Echo != string(gtp.PeerHealthUnknown) {
		t.Fatalf("info = %+v", info)
	}
}

func TestRegisterMetricsExposesGauges(t *testing.T) {
	sm := session.NewManager(discard)
	s := sm.Create(session.CreateInput{IMSI: "001010000000001", WiFiMode: config.WiFiModeNativeIMS})
	_, _ = sm.MarkAuthPending(s.ID)
	cfg := config.Default()
	sta := diameter.NewSTaClient(cfg.AAA.STa, discard)
	registerMetrics("", sm, sta, nil)
	var sb strings.Builder
	if err := metrics.Default.WriteText(&sb); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`easyagw_sessions{state="auth_pending"} 1`, "easyagw_sta_up 0", "easyagw_gtp_echo_up -1", "easyagw_build_info{", "easyagw_uptime_seconds"} {
		if !strings.Contains(sb.String(), want) {
			t.Errorf("metrics missing %q", want)
		}
	}
}
