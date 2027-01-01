package mgmt

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"testing"
	"time"

	"github.com/Easy5GCore/EasyAGW/mgmt/internal/hapair"
	"github.com/Easy5GCore/EasyCore-HA/ha"
)

func TestHALeavePicksTheOperationByRole(t *testing.T) {
	for _, tc := range []struct {
		role ha.Role
		op   string
	}{{ha.RoleActive, opDissolve}, {ha.RoleStandby, opLeave}} {
		t.Run(tc.op, func(t *testing.T) {
			e := newEnv(t)
			hostRoot(e)
			tok := e.claim(t)
			e.s.pair.env = func(out io.Writer, dry bool) *hapair.Env {
				env := newHAEnv(out, dry)
				env.Root = t.TempDir()
				env.Status = func() (ha.Status, bool, error) { return ha.Status{Role: tc.role}, true, nil }
				return env
			}
			var ran []string
			var refuse error
			stub := func(op string, env *hapair.Env) error {
				if refuse != nil {
					return refuse
				}
				ran = append(ran, fmt.Sprintf("%s dry=%v", op, env.DryRun))
				return nil
			}
			e.s.pair.leave = func(_ context.Context, env *hapair.Env, _ hapair.LeaveInput) error { return stub(opLeave, env) }
			e.s.pair.dissolve = func(_ context.Context, env *hapair.Env) error { return stub(opDissolve, env) }

			if c, _ := e.do(t, "POST", "/api/v1/ha/leave", tok, map[string]any{}); c != 422 {
				t.Fatalf("no acknowledgement: %d", c)
			}
			body := map[string]any{"acknowledge": true}
			refuse = fmt.Errorf("%w: silent", hapair.ErrLeaveNeedsForce)
			if c, b := e.do(t, "POST", "/api/v1/ha/leave", tok, body); c != 409 {
				t.Fatalf("refused: %d %s", c, b)
			}
			refuse = nil
			c, b := e.do(t, "POST", "/api/v1/ha/leave", tok, body)
			var out struct {
				ID        string `json:"job_id"`
				Operation string `json:"operation"`
			}
			if err := json.Unmarshal(b, &out); c != 202 || err != nil || out.Operation != tc.op {
				t.Fatalf("leave: %d %s", c, b)
			}
			for i := 0; ; i++ {
				if j, _ := e.s.jobs.Get(out.ID); j.State == JobDone {
					break
				} else if i > 200 {
					t.Fatalf("job: %+v", j)
				}
				time.Sleep(10 * time.Millisecond)
			}
			if want := fmt.Sprint([]string{tc.op + " dry=true", tc.op + " dry=false"}); fmt.Sprint(ran) != want {
				t.Fatalf("ran %v, want %s", ran, want)
			}
		})
	}
}
