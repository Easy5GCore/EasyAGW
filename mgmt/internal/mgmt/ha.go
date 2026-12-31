package mgmt

// What an HA pair needs from this node (the controller is EasyCore-HA's twag package; see the README, "HA pair"):
// the role file the daemon polls, the floating TWAG_IP on the dummy interface twag0, and a health answer. The
// controller writes the role file itself; this API lets EasyManager read the state and set the role through the
// daemon, and falls back to the file when the daemon is down.

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

// floatingState says whether TWAG_IP is on twag0 now.
func (s *Server) floatingState(ctx context.Context, site map[string]string) map[string]any {
	ip := site["TWAG_IP"]
	out := map[string]any{"address": ip, "interface": "twag0", "present": false}
	if ip == "" {
		return out
	}
	o, err := s.sh(ctx, "ip", "-4", "-o", "addr", "show", "dev", "twag0")
	if err != nil {
		out["error"] = "twag0 is not up"
		return out
	}
	out["present"] = strings.Contains(o, " "+ip+"/")
	return out
}

// roleFile is the role the file holds ("" when it is missing or holds something else).
func (s *Server) roleFile() string {
	b, err := os.ReadFile(s.cfg.root(s.cfg.RoleFile))
	if err != nil {
		return ""
	}
	r := strings.ToLower(strings.TrimSpace(string(b)))
	if r == "active" || r == "standby" {
		return r
	}
	return ""
}

func (s *Server) haGet(w http.ResponseWriter, r *http.Request, _ *Owner) {
	site, _ := s.readSite()
	out := map[string]any{
		"paired":    site["NODE_ID"] != "",
		"node":      map[string]any{"letter": site["NODE_ID"], "name": site["NODE_NAME"], "loopback": site["NODE_LOOPBACK"]},
		"role_file": map[string]any{"path": s.cfg.RoleFile, "role": s.roleFile()},
		"floating":  s.floatingState(r.Context(), site),
	}
	if site["NODE_ID"] != "" {
		out["peer"] = map[string]any{"name": site["PEER_NODE_NAME"], "management": site["PEER_MGMT_IP"], "loopback": site["PEER_LOOPBACK"]}
	}
	if st, b, _, err := s.daemon(r.Context(), "GET", "/api/v1/ha", nil); err == nil && st == 200 {
		var d map[string]any
		if json.Unmarshal(b, &d) == nil {
			out["daemon"], out["role"] = d, d["role"]
		}
	} else {
		out["daemon_error"] = "the gateway daemon does not answer"
		out["role"] = s.roleFile()
	}
	s.json(w, 200, out)
}

// haHealth is the answer the controller (or a load balancer) checks: the daemon's own health, with its status code.
func (s *Server) haHealth(w http.ResponseWriter, r *http.Request, _ *Owner) {
	st, b, _, err := s.daemon(r.Context(), "GET", "/api/v1/health", nil)
	if err != nil {
		s.json(w, 503, map[string]any{"ok": false, "error": "the gateway daemon does not answer", "checks": map[string]bool{"daemon": false}})
		return
	}
	var d map[string]any
	if json.Unmarshal(b, &d) != nil {
		s.problem(w, 502, "twag.error", "the daemon's health is not JSON")
		return
	}
	s.json(w, st, d)
}

// haSetRole is POST /ha/role {"role": "active"|"standby"}: through the daemon (which rewrites the role file), or, with the
// daemon down, the role file itself, so the role is right when the daemon starts.
func (s *Server) haSetRole(w http.ResponseWriter, r *http.Request, _ *Owner) {
	var in struct {
		Role string `json:"role"`
	}
	if !s.decode(w, r, &in) {
		return
	}
	if in.Role != "active" && in.Role != "standby" {
		s.problem(w, 422, "ha.role", "role is active or standby")
		return
	}
	via := "daemon"
	st, b, _, err := s.daemon(r.Context(), "POST", "/api/v1/ha/role", map[string]string{"role": in.Role})
	if err != nil {
		if werr := writeRoleFile(s.cfg.root(s.cfg.RoleFile), in.Role); werr != nil {
			s.problem(w, 503, "twag.down", err.Error()+"; the role file could not be written either: "+werr.Error())
			return
		}
		via = "role_file"
	} else if st != 200 {
		s.daemonErr(w, st, b)
		return
	}
	s.audit.Write(AuditEntry{Action: "ha.role", Target: in.Role, Result: "ok", Remote: clientIP(r), Detail: map[string]any{"via": via}})
	s.json(w, 200, map[string]any{"role": in.Role, "via": via})
}

// writeRoleFile writes the role the way the daemon does: atomically, so its 1 s poll never reads half a file.
func writeRoleFile(path, role string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return writeFile(path, []byte(role+"\n"), 0o644)
}
