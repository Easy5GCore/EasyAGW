package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/Easy5GCore/EasyAGW/mgmt/internal/hanet"
	_ "github.com/Easy5GCore/EasyAGW/mgmt/internal/haprod" // names the shared HA module (EasyCore-HA) for EasyAGW
	"github.com/Easy5GCore/EasyAGW/mgmt/internal/mgmt"
	"github.com/Easy5GCore/EasyCore-HA/filedata"
	"github.com/Easy5GCore/EasyCore-HA/ha"
	"github.com/Easy5GCore/EasyCore-HA/hanode"
)

// haRun is `easyagw-api ha`: the in-process HA controller of an EasyAGW node
// (active/standby) — the same shared controller, heartbeats and file sync as
// the canonical products (core/IMS/DNS). A host without a node identity is a
// single node and the controller has nothing to do (it waits quietly so the
// unit does not restart-loop; adopt/join restart it once the node is paired).
//
// The management API (easyagw-api serve) serves the public role and the signed
// switchover by talking to this controller over its control socket (hactl), so
// the controller serves no HTTP of its own.
func haRun(args []string) error {
	if len(args) > 0 && args[0] == "render-standby" {
		return renderStandby()
	}
	if len(args) > 0 && args[0] == "leave" {
		return haLeave(args[1:])
	}
	fs := flag.NewFlagSet("ha", flag.ExitOnError)
	cfgPath := fs.String("config", hanet.DefaultConfigPath, "EasyAGW HA configuration file")
	nodePath := fs.String("node", hanode.Path, "node identity file")
	keyPath := fs.String("key", ha.PairKeyFile, "pair key file")
	_ = fs.Parse(args)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))

	node, err := hanode.Load(*nodePath)
	if errors.Is(err, hanode.ErrNotPaired) {
		log.Info("single node (no node identity): the HA controller has nothing to do", "file", *nodePath)
		<-ctx.Done()
		return nil
	}
	if err != nil {
		return fmt.Errorf("node identity: %w", err)
	}
	key, err := ha.LoadPairKey(*keyPath)
	if err != nil {
		return fmt.Errorf("pair key: %w", err)
	}
	cfg, err := hanet.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	// The files the standby copies from the active node (the daemon's live
	// settings, which the management API exports on the active node and merges
	// on the standby): served while active, fetched while not.
	data, err := filedata.New(filedata.Config{Node: node, Key: key, Paths: cfg.Sync.Paths, Trees: cfg.Sync.Trees, Log: log})
	if err != nil {
		return err
	}
	go data.Serve(ctx)
	network := hanet.New(node, cfg, hanet.WithLogger(log), hanet.WithPauser(data))
	actions, err := ha.NewActions(network, data)
	if err != nil {
		return err
	}
	ctl, err := ha.New(ha.Config{Node: node, Key: key, Actions: actions, Log: log, SocketGID: -1})
	if err != nil {
		return err
	}
	log.Info("starting the EasyAGW HA controller", "node", string(node.ID), "peer", string(node.Peer.ID))
	return ctl.Run(ctx)
}

// haLeave is `easyagw-api ha leave [--force] [--dry-run]`: take this node out of its pair (root).
func haLeave(args []string) error {
	fs := flag.NewFlagSet("ha leave", flag.ExitOnError)
	force := fs.Bool("force", false, "leave although the peer is silent or reports this node lost (not for the active node)")
	dry := fs.Bool("dry-run", false, "check and say what would happen, change nothing")
	_ = fs.Parse(args)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return mgmt.LeaveCLI(ctx, os.Stdout, *dry, *force)
}

// renderStandby is `easyagw-api ha render-standby`: it re-renders this standby
// node's own files (easyagw-ha-render.service, on a timer and once at join).
//
// The canonical products (core/IMS/DNS) render a standby's files from their
// replicated database; EasyAGW keeps no database, so a standby's files come
// from its own site file, exactly like a single node's. The rendering is
// therefore the kit's install.sh --config-only: it renders the daemon config
// and the pair's files (HA is implied by NODE_ID in the site file) and builds
// no binary. --config-only leaves the network and the daemon alone, so a
// standby's daemon stays stopped and no address flaps. It is refused on the
// active node, whose files come from its own deployments.
func renderStandby() error {
	if _, err := os.Stat(hanode.Path); err != nil {
		return fmt.Errorf("not a node of a pair (no %s): nothing to render", hanode.Path)
	}
	if _, err := os.Stat(hanode.ActiveMarker); err == nil {
		return errors.New("this node is active: its files come from its deployments, not a standby rendering")
	}
	env := installedEnv(envFile)
	kit := env("EASYAGW_KIT")
	if kit == "" {
		return errors.New("EASYAGW_KIT is not set (the kit checkout): cannot find install.sh")
	}
	site := env("EASYAGW_SITE")
	if site == "" {
		site = "/etc/easyagw-kit/site.env"
	}
	cmd := exec.Command(filepath.Join(kit, "deploy", "install.sh"), "--site", site, "--config-only")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	// EASYCORE_MANAGED_BY=easymanager marks this as an authorized internal run:
	// it passes the kit's owner guard on an EasyManager-owned node, and makes
	// install.sh skip network.sh and the API replacement (a render touches
	// neither), leaving only the config and the pair's files rendered.
	cmd.Env = append(os.Environ(), "EASYCORE_MANAGED_BY=easymanager")
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("install.sh --config-only (standby render): %w", err)
	}
	return nil
}
