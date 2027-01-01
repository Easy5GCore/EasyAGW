package mgmt

// Taking a node out of its pair (POST /ha/leave and `easyagw-api ha leave`), the ePDG's "dissolve the pair on this
// node". The engine has two operations for it and the node's state picks one: the active node is dissolved (it stays, as
// a single node that keeps serving), any other node leaves (it serves nothing afterwards and nothing is redeployed).
// Both refuse while the other node could still serve.

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"

	"github.com/Easy5GCore/EasyAGW/mgmt/internal/hapair"
)

const (
	opLeave    = "leave"
	opDissolve = "dissolve"
)

// leaveOp is the operation this node's state calls for.
func leaveOp(e *hapair.Env) string {
	if e.StaysOnLeave() {
		return opDissolve
	}
	return opLeave
}

// LeaveCLI is `easyagw-api ha leave`. A dissolve restarts the API, which then deploys this node as a single one.
func LeaveCLI(ctx context.Context, out io.Writer, dry, force bool) error {
	e := newHAEnv(out, dry)
	if leaveOp(e) == opDissolve {
		return e.Dissolve(ctx)
	}
	return e.Leave(ctx, hapair.LeaveInput{Force: force})
}

// haLeave is POST /ha/leave ({"acknowledge": true, "force": false}): checked at once with a dry run, then run as a job.
func (s *Server) haLeave(w http.ResponseWriter, r *http.Request, _ *Owner) {
	var in struct {
		Acknowledge bool `json:"acknowledge"`
		// Force: leave although the peer is silent or reports this node lost (a dissolve has no such override).
		Force bool `json:"force"`
	}
	if !s.decode(w, r, &in) {
		return
	}
	if !in.Acknowledge {
		s.problem(w, 422, "ha.leave_ack", "send {\"acknowledge\":true}: the pair on this side is gone afterwards")
		return
	}
	p := s.pair
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.session || p.join || p.leaving {
		s.problem(w, 409, "ha.busy", "a pairing, join or leave is running on this node")
		return
	}
	var log strings.Builder
	dry := p.env(&log, true)
	op := leaveOp(dry)
	run := func(ctx context.Context, e *hapair.Env) error {
		if op == opDissolve {
			return p.dissolve(ctx, e)
		}
		return p.leave(ctx, e, hapair.LeaveInput{Force: in.Force})
	}
	entry := AuditEntry{Action: "ha.leave", Result: "refused", Remote: clientIP(r), Detail: map[string]any{"operation": op, "force": in.Force}}
	if err := run(r.Context(), dry); err != nil {
		s.audit.Write(entry)
		code := "ha.refused"
		if errors.Is(err, hapair.ErrLeaveNeedsForce) {
			code = "ha.leave_needs_force"
		}
		s.problem(w, 409, code, err.Error())
		return
	}
	title := "Leave the pair"
	if op == opDissolve {
		title = "Dissolve the pair (this node stays, as a single node)"
	}
	p.leaving = true
	held := &atomic.Bool{}
	// not in the serial queue: a dissolve waits for the redeploy job (watchHARedeploy), which needs that queue
	j := s.jobs.SubmitDetached("ha.leave", title, func(ctx context.Context, jc *JobCtx) error {
		defer func() {
			p.mu.Lock()
			p.leaving = false
			p.mu.Unlock()
		}()
		return run(ctx, p.runEnv(jc, held))
	}, func() { s.restartIfHeld(held) })
	entry.Target, entry.Result = j.ID, "queued"
	s.audit.Write(entry)
	s.json(w, 202, map[string]any{"job_id": j.ID, "operation": op})
}
