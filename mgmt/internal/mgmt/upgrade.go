package mgmt

// Upgrade by API: a ref and the commit it must name. The kit's checkout fetches the ref, refuses it when it is not that
// commit, and the new kit's install.sh builds the daemon and the API from exactly that commit, keeps the build that runs
// now for a rollback, installs, and restarts the daemon. The install runs in its own systemd unit (systemd-run), so
// it survives this API restarting itself at the end; this API is replaced last, detached.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

// KitRepo is the only repository an upgrade fetches from.
const KitRepo = "https://github.com/Easy5GCore/EasyAGW"

var (
	reRef    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,100}$`)
	reCommit = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

type upgradeIn struct {
	Ref string `json:"ref"`
	// ExpectedCommit pins the ref: the upgrade refuses when the ref resolves to another commit.
	ExpectedCommit string `json:"expected_commit"`
	DryRun         bool   `json:"dry_run"`
}

// upgradeState is GET /upgrade: what runs, what a rollback would bring back, and the kit's checkout.
func (s *Server) upgradeState(w http.ResponseWriter, r *http.Request, _ *Owner) {
	k := s.kitRevision(r.Context())
	s.json(w, 200, map[string]any{"installed": k["installed"], "previous": k["previous"], "kit": k, "rollback_possible": k["previous"] != nil})
}

func (s *Server) upgrade(w http.ResponseWriter, r *http.Request, _ *Owner) {
	var in upgradeIn
	if !s.decode(w, r, &in) {
		return
	}
	if !reRef.MatchString(in.Ref) || strings.Contains(in.Ref, "..") {
		s.problem(w, 422, "upgrade.ref", "ref is a tag, a branch or a commit of EasyAGW")
		return
	}
	if in.ExpectedCommit != "" && !reCommit.MatchString(in.ExpectedCommit) {
		s.problem(w, 422, "upgrade.commit", "expected_commit is a full 40-character commit")
		return
	}
	if in.ExpectedCommit == "" && !reCommit.MatchString(in.Ref) {
		s.problem(w, 422, "upgrade.commit", "pin the ref: give expected_commit (the full commit the ref must resolve to), or a full commit as the ref")
		return
	}
	j, err := s.jobs.Submit("upgrade", "Upgrade the gateway to "+in.Ref, func(ctx context.Context, jc *JobCtx) error {
		return s.doUpgrade(ctx, jc, in)
	})
	if err != nil {
		s.problem(w, 429, "busy", err.Error())
		return
	}
	s.audit.Write(AuditEntry{Action: "upgrade", Target: j.ID, Result: "queued", Remote: clientIP(r), Detail: map[string]any{"ref": in.Ref, "dry_run": in.DryRun}})
	s.json(w, 202, map[string]any{"job_id": j.ID})
}

func (s *Server) git(ctx context.Context, args ...string) (string, error) {
	c := Cmd{Name: "git", Args: append([]string{"-c", "safe.directory=" + s.cfg.Kit, "-C", s.cfg.Kit}, args...)}
	r, err := s.run.Run(ctx, c)
	if err != nil {
		return r.Output, errors.New("git " + args[0] + ": " + tail(r.Output, 4))
	}
	return strings.TrimSpace(r.Output), nil
}

// unitRun runs a command as a transient systemd unit and waits for it, its output into the job's log.
// unitRun runs a deploy script in its own transient systemd unit (so it survives this API restarting itself) and
// returns its exit code. systemd-run --wait --pipe propagates the script's exit status, so callers can tell a clean
// run (0) from a build/install failure (1) from "binaries installed, daemon did not come up" (3, see install.sh).
func (s *Server) unitRun(ctx context.Context, jc *JobCtx, title, unit string, argv ...string) (int, error) {
	args := append([]string{"--wait", "--collect", "--pipe", "--quiet", "--unit=" + unit, "-E", "EASYCORE_MANAGED_BY=easymanager", "--"}, argv...)
	jc.Logf("== %s", title)
	r, err := s.run.Run(ctx, Cmd{Name: "systemd-run", Args: args, Out: jc})
	if err != nil {
		return r.ExitCode, fmt.Errorf("%s failed (exit %d): %s", title, r.ExitCode, tail(r.Output, 6))
	}
	return 0, nil
}

// replaceAPI schedules the management API's own replacement, detached, because installing it restarts this process.
func (s *Server) replaceAPI(ctx context.Context, jc *JobCtx, sum string) {
	if _, err := s.run.Run(ctx, Cmd{Name: "systemd-run", Args: []string{"--on-active=3", "--unit=easyagw-api-upgrade", "-E", "EASYCORE_MANAGED_BY=easymanager",
		s.cfg.deploy("api.sh"), "--site", s.cfg.Site, "install", "--binary", s.cfg.KitState + "/builds/" + sum[:12] + "/easyagw-api"}, Managed: true}); err != nil {
		jc.Logf("the API could not schedule its own replacement: run deploy/api.sh install")
	} else {
		jc.Logf("== the management API is replaced in 3 s (detached)")
	}
}

func (s *Server) doUpgrade(ctx context.Context, jc *JobCtx, in upgradeIn) error {
	if st, _ := s.git(ctx, "status", "--porcelain", "--untracked-files=no"); st != "" {
		return errors.New("the kit checkout has local changes: refusing to move it (commit, stash or restore them)")
	}
	prev, _ := s.git(ctx, "rev-parse", "HEAD")
	jc.SetResult("previous_commit", prev)
	url, err := s.git(ctx, "remote", "get-url", "origin")
	if err != nil || strings.TrimSuffix(strings.TrimSuffix(url, "/"), ".git") != KitRepo {
		return errors.New("the checkout's origin is " + url + ", not " + KitRepo + ": refusing to fetch from it")
	}
	jc.Logf("== fetching %s from %s", in.Ref, KitRepo)
	if _, err := s.git(ctx, "fetch", "--quiet", "origin", in.Ref); err != nil {
		return err
	}
	sum, err := s.git(ctx, "rev-parse", "FETCH_HEAD^{commit}")
	if err != nil {
		return err
	}
	if in.ExpectedCommit != "" && sum != in.ExpectedCommit {
		return errors.New(in.Ref + " resolves to " + sum + ", not the expected " + in.ExpectedCommit + ": refusing")
	}
	if reCommit.MatchString(in.Ref) && sum != in.Ref {
		return errors.New(in.Ref + " resolved to " + sum + ": refusing")
	}
	jc.SetResult("target_commit", sum)
	if stat, _ := s.git(ctx, "diff", "--stat", prev, sum); stat != "" {
		jc.Logf("%s", tail(stat, 30))
	}
	if in.DryRun {
		jc.Logf("dry run: the checkout stays at %s", prev)
		return nil
	}
	if _, err := s.git(ctx, "checkout", "--quiet", "--detach", sum); err != nil {
		return err
	}
	jc.Logf("== the checkout is at %s", sum)
	site, _ := s.readSite()
	args := []string{s.cfg.deploy("install.sh"), "--site", s.cfg.Site, "--ref", sum, "--commit", sum, "--label", in.Ref, "--no-api"}
	if site["NODE_ID"] != "" {
		args = append(args, "--ha")
	}
	code, err := s.unitRun(ctx, jc, "install.sh: build, keep the previous build, install, restart", "easyagw-upgrade", args...)
	if err != nil {
		jc.Logf("the checkout stays at the new commit; to go back POST /api/v1/upgrade/rollback (or upgrade to %s)", prev)
		if code != 3 {
			return err
		}
		// Exit 3: the binaries built and installed, only the data-plane daemon did not come up. The management API is
		// how EasyManager owns, recovers and pairs this node, so it must not be stranded on the old binary: replace it
		// anyway, then report the daemon failure so the job is honest (the operator fixes the daemon, or pairs the node
		// — a standby's daemon is expected to be stopped and only runs on takeover).
		jc.SetResult("installed", buildInfo(s.cfg.root(s.cfg.KitState)+"/current.info"))
		jc.SetResult("daemon_unhealthy", true)
		s.replaceAPI(ctx, jc, sum)
		return fmt.Errorf("the new build is installed and the management API is being replaced, but the gateway daemon did not start: %w", err)
	}
	jc.SetResult("installed", buildInfo(s.cfg.root(s.cfg.KitState)+"/current.info"))
	s.replaceAPI(ctx, jc, sum)
	return nil
}

// rollback is POST /upgrade/rollback: the build kept by the last upgrade comes back.
func (s *Server) rollback(w http.ResponseWriter, r *http.Request, _ *Owner) {
	if buildInfo(s.cfg.root(s.cfg.KitState)+"/prev/build.info") == nil {
		s.problem(w, 409, "upgrade.no_previous", "there is no previous build (an upgrade keeps one)")
		return
	}
	j, err := s.jobs.Submit("upgrade.rollback", "Put the previous build back", func(ctx context.Context, jc *JobCtx) error {
		if _, err := s.unitRun(ctx, jc, "install.sh --rollback", "easyagw-rollback", s.cfg.deploy("install.sh"), "--rollback"); err != nil {
			return err
		}
		jc.SetResult("installed", buildInfo(s.cfg.root(s.cfg.KitState)+"/current.info"))
		return nil
	})
	if err != nil {
		s.problem(w, 429, "busy", err.Error())
		return
	}
	s.audit.Write(AuditEntry{Action: "upgrade.rollback", Target: j.ID, Result: "queued", Remote: clientIP(r)})
	s.json(w, 202, map[string]any{"job_id": j.ID})
}
