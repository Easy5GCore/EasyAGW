package mgmt

// HA redeploy: the pairing engine's converge step.
//
// When a node joins or adopts a pair, the pairing engine (the hapair package,
// running as a session inside THIS easyagw-api process) converts the node to a
// pair node and then needs the product's configuration deployed "in force" for
// the new topology: the HA units installed, the controller's agw.yaml written,
// the floating address taken out of the daemon's persistent networkd file and
// the daemon linked into the active target. The engine asks for that the same
// way every Easy product does: it writes hactl.RedeployRequestFile and then
// blocks, polling hactl.RedeployStatusFile, for the report.
//
// The engine also asks to restart easyagw-api.service, but that restart is held
// back by the session (selfRestart in hapairing.go) until the run ends, because
// the run lives in this process. So, unlike the database-backed products, the
// converge cannot run from a fresh process after a restart: it has to run here,
// live, while the session waits. watchHARedeploy is that concurrent servicer.
// It runs install.sh's HA converge (reusing the installed binary, leaving the
// API alone) and writes the status the engine is waiting for.
//
// (hactl.RedeployRequestFile/StatusFile resolve under /var/lib/easyagw because
// internal/haprod configures the shared HA module for EasyAGW; the engine, in
// this same process, writes the identical paths.)

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/hactl"
	"github.com/Easy5GCore/EasyCore-HA/hanode"
)

// haRedeployPoll is how often the watcher looks for a request and a running
// converge job is checked.
var haRedeployPoll = 2 * time.Second

// watchHARedeploy services the pairing engine's redeploy requests until ctx is
// done. A request is written only when a converge is actually needed (the
// engine checks converted() first), so between pairings this is a cheap stat.
func (s *Server) watchHARedeploy(ctx context.Context) {
	t := time.NewTicker(haRedeployPoll)
	defer t.Stop()
	var handled string // the ID of the last request run, so it runs once
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		req, ok, err := hactl.ReadRedeployRequest(hactl.RedeployRequestFile)
		if err != nil {
			// An unreadable request: report it failed and drop it, so the
			// engine stops waiting instead of timing out in 20 minutes.
			s.log.Error("ha redeploy: unreadable request", "err", err)
			s.finishRedeploy(handled, hactl.RedeployStatus{State: hactl.RedeployFailed, Error: err.Error()})
			handled = ""
			continue
		}
		if !ok || req.ID == handled {
			continue
		}
		handled = req.ID
		s.runHARedeploy(ctx, req)
	}
}

// runHARedeploy converges this node to its pair configuration with install.sh
// and reports the outcome in the status file the engine polls.
func (s *Server) runHARedeploy(ctx context.Context, req hactl.RedeployRequest) {
	s.log.Info("ha redeploy: converging to the pair configuration", "request", req.ID, "reason", req.Reason)
	s.reportRedeploy(hactl.RedeployStatus{ID: req.ID, State: hactl.RedeployStarted, Detail: "HA converge started"})

	// install.sh --config-only renders the config and (with --ha) installs the
	// HA units and the controller's agw.yaml and establishes the pair-node
	// network, reusing the installed binary and leaving easyagw-api.service
	// alone (it is this process). It is safe to run again.
	//
	// --ha only while this is still a pair node (node.yaml present). A dissolve
	// or leave removes node.yaml and then asks for a single-node redeploy: --ha
	// there would put the HA drop-in and the active-target want back and defeat
	// the teardown, so it is left off.
	args := []string{s.cfg.deploy("install.sh"), "--site", s.cfg.Site, "--config-only"}
	single := true
	if _, err := os.Stat(hanode.Path); err == nil {
		args, single = append(args, "--ha"), false
	}
	j, err := s.jobs.Submit("ha.redeploy", "Converge to the pair configuration", func(ctx context.Context, jc *JobCtx) error {
		if single {
			if err := s.becomeSingle(ctx, jc); err != nil {
				return err
			}
		}
		_, err := s.unitRun(ctx, jc, "install.sh --ha --config-only: the pair configuration in force", "easyagw-ha-redeploy", args...)
		return err
	})
	if err != nil {
		s.finishRedeploy(req.ID, hactl.RedeployStatus{State: hactl.RedeployFailed, Error: "the converge did not start: " + err.Error()})
		return
	}
	s.reportRedeploy(hactl.RedeployStatus{ID: req.ID, State: hactl.RedeployStarted, Detail: "job " + j.ID})
	for {
		select {
		case <-ctx.Done():
			return // the request stays; the session was interrupted too
		case <-time.After(haRedeployPoll):
		}
		jb, ok := s.jobs.Get(j.ID)
		if !ok || jb.Ended == nil {
			continue
		}
		if jb.State == JobDone {
			s.log.Info("ha redeploy: converged", "job", j.ID)
			s.finishRedeploy(req.ID, hactl.RedeployStatus{State: hactl.RedeployDone, Detail: "converged (job " + j.ID + ")"})
		} else {
			s.log.Error("ha redeploy: the converge failed", "job", j.ID, "err", jb.Error)
			s.finishRedeploy(req.ID, hactl.RedeployStatus{State: hactl.RedeployFailed, Error: "the converge (job " + j.ID + ") failed: " + jb.Error})
		}
		return
	}
}

// becomeSingle is what a dissolved node needs before install.sh: the site file loses its pair keys (NODE_ID alone
// implies --ha), and network.sh puts the floating address back into the persistent files (--config-only skips it).
func (s *Server) becomeSingle(ctx context.Context, jc *JobCtx) error {
	clear := map[string]string{}
	for _, k := range []string{"NODE_ID", "PEER_NODE_NAME", "PEER_MGMT_IP", "PEER_TRANSIT_IP", "PEER_LOOPBACK"} {
		clear[k] = ""
	}
	if _, status, _, detail := s.writeSettings(putSettingsIn{Values: clear, AcceptHandEdits: true}); status != 200 {
		return fmt.Errorf("the site file could not be changed: %s", detail)
	}
	return s.step(ctx, jc, "network.sh: the host network of a single node", s.kitCmd("network.sh", false))
}

// reportRedeploy writes the status the engine polls (it keeps the request).
func (s *Server) reportRedeploy(st hactl.RedeployStatus) {
	st.Updated = time.Now().UTC()
	if err := hactl.WriteRedeployStatus(hactl.RedeployStatusFile, st); err != nil {
		s.log.Warn("ha redeploy: writing the status failed", "err", err)
	}
}

// finishRedeploy writes the final status and removes the request, so the
// servicer does not run it again and the engine reads an end.
func (s *Server) finishRedeploy(id string, st hactl.RedeployStatus) {
	st.ID = id
	s.reportRedeploy(st)
	if err := os.Remove(hactl.RedeployRequestFile); err != nil && !os.IsNotExist(err) {
		s.log.Warn("ha redeploy: removing the request failed", "err", err)
	}
}
