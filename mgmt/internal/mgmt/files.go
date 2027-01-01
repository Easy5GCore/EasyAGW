package mgmt

// The kit's managed files, by API. deploy/lib.sh `put` writes every file the kit renders and keeps, under
// $PREFIX/.base/<target>, the last version it wrote: a target that differs from its base was edited by hand, and a
// re-render then leaves it alone and writes the new version next to it as <target>.new. This file lists those targets
// (and only those: the allow-list is what has a base copy, plus a read-only extra), reads them, lets an admin hand
// edit the daemon's config, and resolves a kept <target>.new (adopt it, or discard it and keep the edit).
//
// Network files (networkd, FRR, sysctl) and units are read only here: changing them from a file would skip the
// confirm window of a network change (settings apply). Their kept .new files can be discarded, not adopted.
// The daemon's config has two owners (yamllive.go): its live keys are the daemon's, so they are no hand edit.

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
)

// FileInfo is one managed file.
type FileInfo struct {
	Path string `json:"path" doc:"absolute path on the node"`
	// Kind says what the file is: config, unit, network, frr, sysctl, modules, logrotate.
	Kind     string `json:"kind"`
	Language string `json:"language" doc:"editor language: yaml, ini, plaintext"`
	Exists   bool   `json:"exists"`
	Size     int64  `json:"size"`
	Mode     string `json:"mode,omitempty"`
	SHA256   string `json:"sha256" doc:"of the live file (raw, before the masking of secrets in the content)"`
	// Tracked: the kit wrote it (it has a base copy), so a hand edit is detected.
	Tracked    bool   `json:"tracked"`
	BaseSHA256 string `json:"base_sha256,omitempty"`
	// State: in_sync (the live file is what the kit last wrote), hand_edited (it differs: a re-render keeps it),
	// untracked (not written by the kit: a read-only extra), missing (the kit wrote it, it is gone).
	State string `json:"state" enum:"in_sync,hand_edited,untracked,missing"`
	// NewPending: a re-render wrote a newer version next to the kept one (<path>.new).
	NewPending bool   `json:"new_pending"`
	NewSHA256  string `json:"new_sha256,omitempty"`
	Writable   bool   `json:"writable" doc:"PUT /files/{path} may hand edit it"`
	Applies    string `json:"applies,omitempty" doc:"what to restart for an edit to take effect"`
}

// FileContent is a file with its text, the base and the kept new version (secrets masked).
type FileContent struct {
	FileInfo
	Content string  `json:"content"`
	Base    *string `json:"base,omitempty" doc:"the version the kit last wrote (a diff source)"`
	New     *string `json:"new,omitempty" doc:"the kept newer rendering (<path>.new)"`
}

type fileSpec struct {
	kind, language, applies string
	writable                bool
}

// classify decides what a managed target is. ok false: not an allow-listed kind of file.
func (s *Server) classify(p string) (fileSpec, bool) {
	switch {
	case p == s.cfg.Config:
		return fileSpec{"config", "yaml", "the gateway daemon (live keys: Config, no restart; site keys: restart)", true}, true
	case p == "/etc/nftables.d/easyagw.nft":
		return fileSpec{"firewall", "plaintext", "easyagw-fw.service (settings apply)", false}, true
	case p == "/etc/systemd/system/easyagw-fw.service":
		return fileSpec{"unit", "ini", "systemd (daemon-reload)", false}, true
	case p == "/etc/systemd/system/easyagw.service":
		return fileSpec{"unit", "ini", "systemd (daemon-reload)", false}, true
	case p == "/etc/modules-load.d/easyagw.conf":
		return fileSpec{"modules", "plaintext", "the next boot", false}, true
	case p == "/etc/logrotate.d/easyagw":
		return fileSpec{"logrotate", "plaintext", "", false}, true
	case p == "/etc/frr/frr.conf", p == "/etc/frr/daemons":
		return fileSpec{"frr", "plaintext", "FRR (settings apply)", false}, true
	case strings.HasPrefix(p, "/etc/systemd/network/"), strings.HasPrefix(p, "/etc/systemd/networkd.conf.d/"):
		return fileSpec{"network", "ini", "networkd (settings apply)", false}, true
	case strings.HasPrefix(p, "/etc/sysctl.d/"):
		return fileSpec{"sysctl", "ini", "sysctl --system", false}, true
	}
	return fileSpec{}, false
}

// baseOf is where lib.sh keeps the last written version of target.
func (s *Server) baseOf(target string) string {
	return filepath.Join(s.cfg.root(s.cfg.Prefix), ".base") + target
}

// extraFiles are read-only files the kit's host setup depends on but does not track.
var extraFiles = []string{"/etc/frr/daemons"}

// managedFiles lists the allow-listed targets: everything with a base copy, plus the extras.
func (s *Server) managedFiles() []string {
	seen := map[string]bool{}
	root := filepath.Join(s.cfg.root(s.cfg.Prefix), ".base")
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		t := strings.TrimPrefix(p, root)
		if _, ok := s.classify(t); ok {
			seen[t] = true
		}
		return nil
	})
	for _, t := range extraFiles {
		seen[t] = true
	}
	out := make([]string, 0, len(seen))
	for t := range seen {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

// cleanTarget turns a request path into an allow-listed absolute target ("" when it is none).
func (s *Server) cleanTarget(raw string) string {
	p := filepath.Clean("/" + strings.TrimPrefix(raw, "/"))
	for _, t := range s.managedFiles() {
		if t == p {
			return t
		}
	}
	return ""
}

// reControllerCost: the "ip ospf cost" line the HA controller writes under interface twag0 in frr.conf.
var reControllerCostIf = regexp.MustCompile(`^interface twag0$`)

// withoutControllerCosts is frr.conf without the HA controller's cost line.
func withoutControllerCosts(b []byte) []byte {
	var out strings.Builder
	in := false
	for _, l := range strings.SplitAfter(string(b), "\n") {
		t := strings.TrimRight(l, "\n")
		switch {
		case reControllerCostIf.MatchString(t):
			in = true
		case t == "exit":
			in = false
		case in && strings.HasPrefix(t, " ip ospf cost "):
			continue
		}
		out.WriteString(l)
	}
	return []byte(out.String())
}

// sameAsBase says whether the live file is what the kit wrote, allowing for what other owners change in it.
func (s *Server) sameAsBase(target string, base, live []byte) bool {
	if sha(base) == sha(live) {
		return true
	}
	switch target {
	case "/etc/frr/frr.conf":
		return string(withoutControllerCosts(base)) == string(withoutControllerCosts(live))
	case s.cfg.Config:
		a, e1 := LiveStrip(base)
		b, e2 := LiveStrip(live)
		return e1 == nil && e2 == nil && string(a) == string(b)
	}
	return false
}

func (s *Server) fileInfo(target string) FileInfo {
	spec, _ := s.classify(target)
	fi := FileInfo{Path: target, Kind: spec.kind, Language: spec.language, Applies: spec.applies}
	real := s.cfg.root(target)
	live, err := os.ReadFile(real)
	if err == nil {
		fi.Exists, fi.Size, fi.SHA256 = true, int64(len(live)), sha(live)
		if st, e := os.Stat(real); e == nil {
			fi.Mode = st.Mode().Perm().String()
		}
	}
	base, berr := os.ReadFile(s.baseOf(target))
	fi.Tracked = berr == nil
	switch {
	case !fi.Tracked:
		fi.State = "untracked"
	case !fi.Exists:
		fi.State = "missing"
	case s.sameAsBase(target, base, live):
		fi.State = "in_sync"
	default:
		fi.State = "hand_edited"
	}
	if fi.Tracked {
		fi.BaseSHA256 = sha(base)
	}
	if nb, e := os.ReadFile(real + ".new"); e == nil {
		fi.NewPending, fi.NewSHA256 = true, sha(nb)
	}
	fi.Writable = spec.writable && fi.Tracked && fi.Exists
	return fi
}

var reFileSecret = regexp.MustCompile(`(?m)((?:message-digest-key\s+\d+\s+md5|authentication-key|password)\s+)\S+`)

// maskFile hides the secrets a managed file can hold (an OSPF key in frr.conf, RADIUS secrets in the config).
func maskFile(s string) string {
	return maskSecrets(reFileSecret.ReplaceAllString(s, "${1}<redacted>"))
}

func (s *Server) listFiles(w http.ResponseWriter, _ *http.Request, _ *Owner) {
	out := []FileInfo{}
	for _, t := range s.managedFiles() {
		fi := s.fileInfo(t)
		if !fi.Exists && !fi.Tracked {
			continue
		}
		out = append(out, fi)
	}
	s.json(w, 200, map[string]any{"files": out, "kept_new_files": s.renderedConflicts()})
}

func (s *Server) fileOr404(w http.ResponseWriter, r *http.Request) string {
	t := s.cleanTarget(r.PathValue("path"))
	if t == "" {
		s.problem(w, 404, "files.unknown", "that is not a file the kit manages (GET /api/v1/files lists them)")
	}
	return t
}

func (s *Server) getFile(w http.ResponseWriter, r *http.Request, _ *Owner) {
	t := s.fileOr404(w, r)
	if t == "" {
		return
	}
	fi := s.fileInfo(t)
	if !fi.Exists && !fi.Tracked {
		s.problem(w, 404, "files.absent", t+" is not on this node")
		return
	}
	live, _ := os.ReadFile(s.cfg.root(t))
	fc := FileContent{FileInfo: fi, Content: maskFile(string(live))}
	if b, err := os.ReadFile(s.baseOf(t)); err == nil {
		m := maskFile(string(b))
		fc.Base = &m
	}
	if n, err := os.ReadFile(s.cfg.root(t) + ".new"); err == nil {
		m := maskFile(string(n))
		fc.New = &m
	}
	s.json(w, 200, fc)
}

type putFileIn struct {
	Content string `json:"content"`
	// Hash is the sha256 GET returned: the write is refused when the file changed since.
	Hash string `json:"hash"`
}

const maxFile = 1 << 20

func (s *Server) putFile(w http.ResponseWriter, r *http.Request, _ *Owner) {
	t := s.fileOr404(w, r)
	if t == "" {
		return
	}
	var in putFileIn
	if !s.decode(w, r, &in) {
		return
	}
	var status int
	var code, detail string
	var resp any
	_ = s.jobs.RunSync(func() error {
		resp, status, code, detail = s.writeManaged(r.Context(), t, in)
		return nil
	})
	if status != 200 {
		s.problem(w, status, code, detail)
		return
	}
	s.audit.Write(AuditEntry{Action: "files.put", Target: t, Result: "ok", Remote: clientIP(r)})
	s.json(w, 200, resp)
}

// validateManaged checks a hand edit: text only, and the daemon's own check for its config file.
func (s *Server) validateManaged(ctx context.Context, target, content string) []string {
	if strings.ContainsRune(content, 0) || len(content) > maxFile {
		return []string{"the file must be text of at most 1 MiB"}
	}
	if target == s.cfg.Config {
		if _, err := parseDoc([]byte(content)); err != nil {
			return []string{err.Error()}
		}
		tmp, err := s.scratch()
		if err != nil {
			return []string{err.Error()}
		}
		defer os.RemoveAll(tmp)
		f := filepath.Join(tmp, "config.yaml")
		if err := os.WriteFile(f, []byte(content), 0o600); err != nil {
			return []string{err.Error()}
		}
		res, err := s.run.Run(ctx, Cmd{Name: s.cfg.Bin, Args: []string{"-validate", "-c", f}})
		if err != nil {
			return []string{"the daemon refuses it: " + strings.TrimSpace(tail(maskSecrets(res.Output), 4))}
		}
	}
	return nil
}

func (s *Server) scratch() (string, error) {
	if err := os.MkdirAll(filepath.Join(s.cfg.State, "tmp"), 0o700); err != nil {
		return "", err
	}
	return os.MkdirTemp(filepath.Join(s.cfg.State, "tmp"), "op-")
}

func (s *Server) writeManaged(ctx context.Context, target string, in putFileIn) (any, int, string, string) {
	fi := s.fileInfo(target)
	if !fi.Writable {
		return nil, 405, "files.read_only", target + " is read only here: it is rendered from the settings (change them and apply), or it is not a file the kit wrote"
	}
	real := s.cfg.root(target)
	live, err := os.ReadFile(real)
	if err != nil {
		return nil, 404, "files.absent", err.Error()
	}
	if in.Hash != "" && in.Hash != sha(live) {
		return nil, 409, "files.changed", "the file changed since you read it: read it again"
	}
	if errs := s.validateManaged(ctx, target, in.Content); len(errs) > 0 {
		return nil, 422, "files.invalid", strings.Join(errs, "; ")
	}
	mode := os.FileMode(0o644)
	if st, e := os.Stat(real); e == nil {
		mode = st.Mode().Perm()
	}
	// The base copy stays what the kit last wrote: the file now differs from it, so a re-render keeps the edit.
	if err := writeFile(real, []byte(in.Content), mode); err != nil {
		return nil, 500, "internal", err.Error()
	}
	out := s.fileInfo(target)
	return map[string]any{"file": out, "applies": out.Applies,
		"note": "A hand edit: a re-render keeps it and writes its own version next to it (" + target + ".new). Restart or reload " + out.Applies + " for it to take effect."}, 200, "", ""
}

type keptIn struct {
	Action string `json:"action" enum:"adopt,discard" doc:"adopt: the kit's new version replaces the file (the hand edit is lost); discard: the hand edit stays and the .new file is removed"`
	// Hash is the new_sha256 GET /files returned: the call is refused when the kept file changed since.
	Hash string `json:"hash"`
}

func (s *Server) resolveKept(w http.ResponseWriter, r *http.Request, _ *Owner) {
	t := s.fileOr404(w, r)
	if t == "" {
		return
	}
	var in keptIn
	if !s.decode(w, r, &in) {
		return
	}
	var status int
	var code, detail string
	var resp any
	_ = s.jobs.RunSync(func() error {
		resp, status, code, detail = s.keptResolve(t, in)
		return nil
	})
	if status != 200 {
		s.problem(w, status, code, detail)
		return
	}
	s.audit.Write(AuditEntry{Action: "files.kept." + in.Action, Target: t, Result: "ok", Remote: clientIP(r)})
	s.json(w, 200, resp)
}

func (s *Server) keptResolve(target string, in keptIn) (any, int, string, string) {
	real := s.cfg.root(target)
	nb, err := os.ReadFile(real + ".new")
	if err != nil {
		return nil, 404, "files.no_new", "there is no kept new version of " + target
	}
	if in.Hash != "" && in.Hash != sha(nb) {
		return nil, 409, "files.changed", "the kept version changed since you read it: read it again"
	}
	switch in.Action {
	case "discard":
		if err := os.Remove(real + ".new"); err != nil {
			return nil, 500, "internal", err.Error()
		}
	case "adopt":
		fi := s.fileInfo(target)
		if !fi.Writable {
			return nil, 405, "files.read_only", target + " is a network, unit or system file: adopting it from here would skip its confirm; re-run the deployment (settings apply) instead, or discard the new version"
		}
		mode := os.FileMode(0o644)
		uid, gid := -1, -1
		if st, e := os.Stat(real); e == nil {
			mode = st.Mode().Perm()
			if sys, ok := st.Sys().(*syscall.Stat_t); ok {
				uid, gid = int(sys.Uid), int(sys.Gid)
			}
		}
		if err := writeFile(real, nb, mode); err != nil {
			return nil, 500, "internal", err.Error()
		}
		// Preserve the file's owner and group (for example root:easyagw):
		// writeFile creates it owned by this process (root), which would stop
		// the daemon's own user from reading its config.
		if uid >= 0 && gid >= 0 {
			_ = os.Chown(real, uid, gid)
		}
		// What the kit wrote is now what is on the host: the base follows, so the file is in sync again.
		if err := writeFile(s.baseOf(target), nb, 0o644); err != nil {
			return nil, 500, "internal", err.Error()
		}
		_ = os.Remove(real + ".new")
	default:
		return nil, 422, "files.action", "action is adopt or discard"
	}
	return map[string]any{"file": s.fileInfo(target), "kept_new_files": s.renderedConflicts()}, 200, "", ""
}
