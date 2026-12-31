package main

import (
	"context"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/vectorcore/twag/internal/config"
	"github.com/vectorcore/twag/internal/gretunnel"
)

// tunnelRuntime owns the GRE tunnel terminator of the active node: the access
// bridge, the raw GRE socket and the tunnel table.
type tunnelRuntime struct {
	cfg *config.Config
	log *slog.Logger

	mu     sync.Mutex
	mgr    *gretunnel.Manager
	raw    *gretunnel.RawConn
	cancel context.CancelFunc
}

func newTunnelRuntime(cfg *config.Config, log *slog.Logger) *tunnelRuntime {
	return &tunnelRuntime{cfg: cfg, log: log}
}

func (t *tunnelRuntime) enabled() bool { return t.cfg.Tunnel.Enabled }

func parseSubnets(cidrs []string) []*net.IPNet {
	var out []*net.IPNet
	for _, c := range cidrs {
		if _, n, err := net.ParseCIDR(c); err == nil {
			out = append(out, n)
		}
	}
	return out
}

func (t *tunnelRuntime) options() gretunnel.Options {
	c := t.cfg.Tunnel
	return gretunnel.Options{
		Local:            net.ParseIP(c.LocalIP).To4(),
		AllowedSources:   parseSubnets(c.AllowedSourceSubnets),
		IdleTimeout:      time.Duration(c.IdleTimeoutSeconds) * time.Second,
		InnerVLAN:        c.InnerVLANID,
		Key:              c.GREKey,
		MTU:              c.MTU,
		Isolated:         c.PortIsolationOn(),
		ReflectKeepalive: c.ReflectKeepaliveOn(),
	}
}

// prepare creates the access bridge (before the DHCP server and the ARP proxy
// bind to it).
func (t *tunnelRuntime) prepare() error {
	if !t.enabled() || !t.cfg.Tunnel.ManageBridgeOn() {
		return nil
	}
	return gretunnel.EnsureBridge(t.cfg.Access.Interface, gretunnel.BridgeMAC(t.cfg.HA.NodeName))
}

// start opens the GRE socket and begins learning tunnels.
func (t *tunnelRuntime) start(ctx context.Context) error {
	if !t.enabled() {
		return nil
	}
	if n, err := gretunnel.RemoveStale(); err != nil {
		t.log.Warn("could not list stale GRE tunnel devices", "error", err)
	} else if n > 0 {
		t.log.Info("removed stale GRE tunnel devices of a previous run", "count", n)
	}
	opts := t.options()
	raw, err := gretunnel.ListenRaw(opts.Local, t.log)
	if err != nil {
		return err
	}
	mgr := gretunnel.NewManager(opts, &gretunnel.NetlinkLink{Bridge: t.cfg.Access.Interface}, raw, t.log)
	sctx, cancel := context.WithCancel(ctx)
	t.mu.Lock()
	t.mgr, t.raw, t.cancel = mgr, raw, cancel
	t.mu.Unlock()
	raw.Serve(mgr)
	go gretunnel.RunSweeper(sctx, mgr)
	t.log.Info("GRE tunnel terminator started", "local_ip", opts.Local.String(), "bridge", t.cfg.Access.Interface,
		"inner_vlan", opts.InnerVLAN, "allowed_sources", t.cfg.Tunnel.AllowedSourceSubnets)
	return nil
}

func (t *tunnelRuntime) stop() {
	t.mu.Lock()
	mgr, raw, cancel := t.mgr, t.raw, t.cancel
	t.mgr, t.raw, t.cancel = nil, nil, nil
	t.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if raw != nil {
		_ = raw.Close()
	}
	if mgr != nil {
		if err := mgr.Close(); err != nil {
			t.log.Warn("removing GRE tunnels failed", "error", err)
		}
	}
}

// reload applies the live tunnel keys.
func (t *tunnelRuntime) reload(next *config.Config) {
	t.mu.Lock()
	mgr := t.mgr
	t.mu.Unlock()
	t.cfg.Tunnel.AllowedSourceSubnets, t.cfg.Tunnel.IdleTimeoutSeconds = next.Tunnel.AllowedSourceSubnets, next.Tunnel.IdleTimeoutSeconds
	if mgr != nil {
		mgr.Reload(parseSubnets(next.Tunnel.AllowedSourceSubnets), time.Duration(next.Tunnel.IdleTimeoutSeconds)*time.Second)
	}
}

// view lists the tunnels for the admin API.
func (t *tunnelRuntime) view(sessionMACs []string) (bool, []gretunnel.View) {
	t.mu.Lock()
	mgr := t.mgr
	t.mu.Unlock()
	if mgr == nil {
		return t.enabled(), nil
	}
	return true, mgr.Snapshot(sessionMACs)
}
