package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/Easy5GCore/EasyAGW/mgmt/internal/hanet"
	_ "github.com/Easy5GCore/EasyAGW/mgmt/internal/haprod" // names the shared HA module (EasyCore-HA) for EasyAGW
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
