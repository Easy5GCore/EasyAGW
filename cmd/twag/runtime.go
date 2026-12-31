package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vectorcore/twag/internal/accessside"
	"github.com/vectorcore/twag/internal/admin"
	"github.com/vectorcore/twag/internal/buildinfo"
	"github.com/vectorcore/twag/internal/config"
	"github.com/vectorcore/twag/internal/diameter"
	"github.com/vectorcore/twag/internal/events"
	"github.com/vectorcore/twag/internal/gretunnel"
	"github.com/vectorcore/twag/internal/gtp"
	"github.com/vectorcore/twag/internal/ha"
	"github.com/vectorcore/twag/internal/lifecycle"
	"github.com/vectorcore/twag/internal/metrics"
	"github.com/vectorcore/twag/internal/pgw"
	radiusserver "github.com/vectorcore/twag/internal/radius"
	"github.com/vectorcore/twag/internal/session"
	"github.com/vectorcore/twag/internal/userplane"
	"github.com/vishvananda/netlink"
)

// runtime owns the role-dependent part of the daemon: the RADIUS listeners
// and the access side (DHCP, ARP proxy, forwarding) run only on the active node.
type runtime struct {
	cfg      *config.Config
	log      *slog.Logger
	radius   *radiusserver.Server
	access   *accessside.Manager
	lc       *lifecycle.Service
	sessions *session.Manager
	tunnels  *tunnelRuntime
	radsec   *radiusserver.RadSecServer

	mu     sync.Mutex
	active bool
	start  time.Time
}

func newRuntime(cfg *config.Config, log *slog.Logger, r *radiusserver.Server, a *accessside.Manager, lc *lifecycle.Service, sm *session.Manager) *runtime {
	return &runtime{cfg: cfg, log: log, radius: r, access: a, lc: lc, sessions: sm, start: time.Now()}
}

func (r *runtime) isActive() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.active
}

// reconcile makes the running listeners match the wanted role. It is
// idempotent and is retried periodically after a failure.
func (r *runtime) reconcile(ctx context.Context, role string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch {
	case role == config.RoleActive && !r.active:
		return r.activateLocked(ctx)
	case role == config.RoleStandby && r.active:
		r.deactivateLocked(ctx)
	}
	return nil
}

func (r *runtime) activateLocked(ctx context.Context) error {
	r.log.Info("activating: starting access side and RADIUS listeners")
	if r.tunnels != nil {
		if err := r.tunnels.prepare(); err != nil {
			return fmt.Errorf("prepare tunnel bridge: %w", err)
		}
	}
	if err := r.access.Start(ctx); err != nil {
		return fmt.Errorf("start access side: %w", err)
	}
	if err := r.radius.Start(ctx); err != nil {
		_ = r.access.Stop()
		return fmt.Errorf("start RADIUS: %w", err)
	}
	if r.radsec != nil {
		if err := r.radsec.Start(ctx); err != nil {
			_ = r.radius.Stop(ctx)
			_ = r.access.Stop()
			return fmt.Errorf("start RadSec: %w", err)
		}
	}
	if r.tunnels != nil {
		if err := r.tunnels.start(ctx); err != nil {
			if r.radsec != nil {
				_ = r.radsec.Stop(ctx)
			}
			_ = r.radius.Stop(ctx)
			_ = r.access.Stop()
			return fmt.Errorf("start GRE tunnels: %w", err)
		}
	}
	r.active = true
	// Tell the AP VLAN that the virtual gateway moved to this node.
	if err := r.access.AnnounceGateway(r.cfg.HA.GratuitousARPCount); err != nil {
		r.log.Warn("gratuitous ARP failed", "error", err)
	}
	events.Default.Add(events.Event{Type: events.TypeHA, Result: "active", Detail: "listeners started"})
	return nil
}

func (r *runtime) deactivate(ctx context.Context) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.deactivateLocked(ctx)
}

func (r *runtime) deactivateLocked(ctx context.Context) {
	if !r.active {
		return
	}
	r.log.Info("deactivating: stopping RADIUS listeners and access side")
	if r.radsec != nil {
		if err := r.radsec.Stop(ctx); err != nil {
			r.log.Warn("stop RadSec failed", "error", err)
		}
	}
	if err := r.radius.Stop(ctx); err != nil {
		r.log.Warn("stop RADIUS failed", "error", err)
	}
	if r.tunnels != nil {
		r.tunnels.stop()
	}
	// Sessions of a node that is no longer active are released at the PGW.
	if err := r.lc.Shutdown(ctx); err != nil {
		r.log.Warn("release sessions on demotion incomplete", "error", err)
	}
	if err := r.access.Stop(); err != nil {
		r.log.Warn("stop access side failed", "error", err)
	}
	r.active = false
	events.Default.Add(events.Event{Type: events.TypeHA, Result: "standby", Detail: "listeners stopped"})
}

func (r *runtime) adminDeps(cfg *config.Config, cm *admin.ConfigManager, hm *ha.Manager, sta *diameter.STaDiameterClient, pgwc pgw.Client,
	authz *radiusserver.DynamicAuthorizer, up userplane.UserPlane, lc *lifecycle.Service, rs *radiusserver.Server, log *slog.Logger) admin.Deps {
	return admin.Deps{
		Started: r.start, NodeName: cfg.HA.NodeName, Realm: cfg.TWAG.Realm, TokenFile: cfg.Admin.TokenFile,
		Role:     hm.Info,
		SetRole:  func(role string) error { return hm.Set(role, "api") },
		Sessions: r.sessions.List,
		APs:      rs.Registry().Snapshot,
		STa:      sta.Status, STaOrigin: cfg.AAA.STa.OriginHost,
		S2a:          func() admin.S2aInfo { return s2aInfo(cfg, pgwc) },
		GTPInterface: cfg.GTP.KernelInterface, GTPUp: func() bool { return linkUp(cfg.GTP.KernelInterface) },
		Listeners: func() admin.Listeners {
			a, c := rs.ListenAddrs()
			on := r.isActive()
			l := admin.Listeners{RadiusAuth: a, RadiusAcct: c, AuthBound: rs.Running(), AcctBound: rs.Running() && cfg.Radius.Accounting.Enabled,
				DHCP: on && cfg.Access.DHCP.Enabled, ARPProxy: on && cfg.Access.ARPProxy.Enabled}
			if cfg.Radius.RadSec.Enabled {
				l.RadSec = cfg.Radius.RadSec.ListenAddr
				l.RadSecBound = on && r.radsec != nil && r.radsec.Addr() != ""
			}
			return l
		},
		NeedsS2a: cfg.NeedsS2a,
		Tunnels: func() (bool, []gretunnel.View) {
			if r.tunnels == nil {
				return false, nil
			}
			var macs []string
			for _, x := range r.sessions.List() {
				if x.MACAddress != "" {
					macs = append(macs, x.MACAddress)
				}
			}
			return r.tunnels.view(macs)
		},
		Release: func(ctx context.Context, imsi, mac string) (admin.ReleaseResult, error) {
			return releaseSession(ctx, r.sessions, lc, authz, imsi, mac)
		},
		Config: cm, Log: log,
	}
}

func s2aInfo(cfg *config.Config, c pgw.Client) admin.S2aInfo {
	info := admin.S2aInfo{LocalIP: cfg.GTP.LocalGTPCIP, PeerIP: cfg.GTP.RemotePGWGTPCIP, Echo: string(gtp.PeerHealthUnknown)}
	if h, ok := c.(interface{ PeerHealth() gtp.PeerHealthStatus }); ok {
		st := h.PeerHealth()
		info.Echo, info.Failures = string(st.Health), st.ConsecutiveFailures
		if !st.LastSuccess.IsZero() {
			info.LastSuccess = st.LastSuccess.UTC().Format(time.RFC3339)
		}
		info.LatencyMS = float64(st.LastLatency.Microseconds()) / 1000
	}
	return info
}

func linkUp(name string) bool {
	l, err := netlink.LinkByName(name)
	if err != nil {
		return false
	}
	return l.Attrs().Flags&net.FlagUp != 0
}

// releaseSession implements the operator release: delete the S2a session,
// then send a Disconnect-Request to the AP. Lookup is by IMSI or MAC.
func releaseSession(ctx context.Context, sm *session.Manager, lc *lifecycle.Service, authz *radiusserver.DynamicAuthorizer, imsi, mac string) (admin.ReleaseResult, error) {
	var sess *session.Session
	var ok bool
	if imsi != "" {
		sess, ok = sm.LookupByIMSI(imsi)
	} else {
		sess, ok = sm.LookupByMAC(mac)
	}
	if !ok || sess == nil {
		return admin.ReleaseResult{}, admin.ErrNotFound
	}
	res := admin.ReleaseResult{SessionID: sess.ID, IMSI: sess.IMSI, MAC: sess.MACAddress, S2aDelete: "ok", DM: "skipped"}
	// Without this the DHCP/accounting recovery path would rebuild the session at once.
	sm.DeleteAuthCache(sess.MACAddress, sess.IMSI, sess.APN)
	tomb := tombstoneFromSession(sess)
	_, derr := lc.Detach(ctx, lifecycle.DetachRequest{SessionID: sess.ID})
	if derr != nil {
		res.S2aDelete = "error: " + derr.Error()
	}
	res.DM = dmResult(authz.Disconnect(ctx, tomb), tomb.NASIP)
	return res, derr
}

func tombstoneFromSession(s *session.Session) *session.RecoveryTombstone {
	return s.Tombstone("operator release")
}

func dmResult(err error, nasIP string) string {
	switch {
	case err == nil:
		return "ack"
	case net.ParseIP(nasIP) == nil:
		return "skipped: no NAS address"
	case strings.Contains(err.Error(), "NAK"):
		return "nak"
	case errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), "timed out") || strings.Contains(err.Error(), "i/o timeout"):
		return "timeout"
	default:
		return "error: " + err.Error()
	}
}

// registerMetrics wires the scrape-time gauges.
func registerMetrics(gtpIface string, sm *session.Manager, sta *diameter.STaDiameterClient, pgwc pgw.Client) {
	metrics.BuildInfo.Set(1, buildinfo.Version, buildinfo.Commit)
	metrics.Default.NewGaugeFunc("easyagw_sessions", "Sessions by state.", func() []metrics.Sample {
		counts := map[string]float64{}
		for _, s := range sm.List() {
			counts[string(s.State)]++
		}
		out := make([]metrics.Sample, 0, len(counts))
		for st, n := range counts {
			out = append(out, metrics.Sample{Labels: map[string]string{"state": st}, Value: n})
		}
		return out
	})
	metrics.Default.NewGaugeFunc("easyagw_sessions_active_by_wifi_mode", "Active sessions by Wi-Fi mode.", func() []metrics.Sample {
		counts := map[string]float64{}
		for _, s := range sm.List() {
			if s.State == session.Active {
				counts[s.WiFiMode]++
			}
		}
		out := make([]metrics.Sample, 0, len(counts))
		for m, n := range counts {
			out = append(out, metrics.Sample{Labels: map[string]string{"wifi_mode": m}, Value: n})
		}
		return out
	})
	metrics.Default.NewGaugeFunc("easyagw_sessions_active_by_access_mode", "Active sessions by access mode (auth_only, tunnel, vlan).", func() []metrics.Sample {
		counts := map[string]float64{}
		for _, s := range sm.List() {
			if s.State == session.Active {
				m := s.AccessMode
				if m == "" {
					m = config.AccessModeVLAN
				}
				counts[m]++
			}
		}
		out := make([]metrics.Sample, 0, len(counts))
		for m, n := range counts {
			out = append(out, metrics.Sample{Labels: map[string]string{"access_mode": m}, Value: n})
		}
		return out
	})
	metrics.Default.NewGaugeFunc("easyagw_sta_up", "1 when the Diameter STa peer connection is open.", func() []metrics.Sample {
		v := 0.0
		if sta.Status().State == "open" {
			v = 1
		}
		return []metrics.Sample{{Value: v}}
	})
	metrics.Default.NewGaugeFunc("easyagw_gtp_echo_up", "1 when the S2a GTP-C peer is healthy (echo), 0 when unhealthy, -1 unknown.", func() []metrics.Sample {
		v := -1.0
		if h, ok := pgwc.(interface{ PeerHealth() gtp.PeerHealthStatus }); ok {
			switch h.PeerHealth().Health {
			case gtp.PeerHealthHealthy:
				v = 1
			case gtp.PeerHealthUnhealthy:
				v = 0
			}
		}
		return []metrics.Sample{{Value: v}}
	})
	for _, c := range []struct{ name, help, stat string }{
		{"easyagw_gtp0_packets_total", "Packets through the kernel GTP interface by direction (the S2a user plane).", "packets"},
		{"easyagw_gtp0_bytes_total", "Bytes through the kernel GTP interface by direction.", "bytes"},
		{"easyagw_gtp0_errors_total", "Errors on the kernel GTP interface by direction.", "errors"},
	} {
		c := c
		metrics.Default.NewCounterFunc(c.name, c.help, func() []metrics.Sample { return ifaceStats(gtpIface, c.stat) })
	}
	metrics.Default.NewGaugeFunc("easyagw_uptime_seconds", "Seconds since the daemon started.", func() []metrics.Sample {
		return []metrics.Sample{{Value: time.Since(processStart).Seconds()}}
	})
}

var processStart = time.Now()

// ifaceStats reads /sys/class/net/<name>/statistics/{rx,tx}_<stat>; nothing when the interface is not there.
func ifaceStats(name, stat string) []metrics.Sample {
	if name == "" {
		return nil
	}
	var out []metrics.Sample
	for _, dir := range []string{"rx", "tx"} {
		b, err := os.ReadFile(filepath.Join("/sys/class/net", name, "statistics", dir+"_"+stat))
		if err != nil {
			return nil
		}
		v, err := strconv.ParseFloat(strings.TrimSpace(string(b)), 64)
		if err != nil {
			return nil
		}
		out = append(out, metrics.Sample{Labels: map[string]string{"direction": dir}, Value: v})
	}
	return out
}
