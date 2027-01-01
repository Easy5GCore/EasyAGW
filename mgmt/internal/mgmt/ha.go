package mgmt

// What an HA pair needs from this node (see the README, "HA pair"): the role file the daemon polls, the floating
// TWAG_IP on the dummy interface twag0, and a health answer. The pair's status and switchover come from the HA
// controller (easyagw-api ha) over its control socket; the pairing is in hapairing.go.

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/Easy5GCore/EasyCore-HA/ha"
	"github.com/Easy5GCore/EasyCore-HA/hactl"
	"github.com/Easy5GCore/EasyCore-HA/hanode"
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

// haControl reaches this node's HA controller (under HostRoot in tests).
func (s *Server) haControl() hactl.Control {
	return hactl.Control{NodePath: s.cfg.root(hanode.Path), StatusPath: s.cfg.root(ha.StatusFile), Socket: s.cfg.root(hactl.ControlSocket)}
}

// haPeerView, haStatusView and haStatusAnswer are the shape EasyManager's gateway driver reads.
type haPeerView struct {
	Role       string `json:"role"`
	Management string `json:"management"`
	Eligible   bool   `json:"eligible"`
}

type haStatusView struct {
	Role        string     `json:"role"`
	Eligible    bool       `json:"eligible"`
	NotEligible string     `json:"not_eligible"`
	Peer        haPeerView `json:"peer"`
}

// haPeerNode is the peer as node.yaml records it (EasyManager's model of the gateway reads it).
type haPeerNode struct {
	Name       string `json:"name"`
	Management string `json:"management"`
	Loopback   string `json:"loopback"`
}

type haStatusAnswer struct {
	Paired bool          `json:"paired"`
	Stale  bool          `json:"stale"`
	Role   string        `json:"role"`
	Status *haStatusView `json:"status,omitempty"`
	Peer   *haPeerNode   `json:"peer,omitempty"`
	Error  string        `json:"error,omitempty"`
}

// haStatus is GET /ha/status and GET /ha: the controller's view (not the daemon's). A paired node whose controller
// does not answer is still "paired", stale and with no role, so a half-made pair can be seen and resumed.
func (s *Server) haStatus(w http.ResponseWriter, r *http.Request, _ *Owner) {
	c := s.haControl()
	if !c.Paired() {
		s.json(w, 200, map[string]any{"paired": false})
		return
	}
	out := haStatusAnswer{Paired: true, Status: &haStatusView{}}
	if n, err := hanode.Load(s.cfg.root(hanode.Path)); err == nil {
		p := n.Peer
		out.Peer = &haPeerNode{Name: p.Hostname, Management: addrText(p.Management), Loopback: addrText(p.Loopback)}
	}
	st, stale, err := c.Status(r.Context())
	if err != nil {
		out.Stale, out.Error = true, err.Error()
	} else {
		out.Stale, out.Role = stale, string(st.Role)
		out.Status = &haStatusView{Role: string(st.Role), Eligible: st.Eligible, NotEligible: st.NotEligible,
			Peer: haPeerView{Role: string(st.Peer.Role), Management: st.Peer.Management, Eligible: st.Peer.Eligible}}
	}
	s.json(w, 200, out)
}

func addrText(a netip.Addr) string {
	if a.IsValid() {
		return a.String()
	}
	return ""
}

// haRole is the public GET /ha/role: this node's role as its HA controller
// reports it, in the shape hapair.PeerAnswer reads. It holds no secret (the
// WireGuard key is a public key), so it needs no owner token: "ha leave" on
// the other node asks it over the management path to learn whether this node
// still counts it as its peer and still hears it.
func (s *Server) haRole(w http.ResponseWriter, _ *http.Request) {
	role := s.haControl().Role()
	s.json(w, 200, map[string]any{
		"paired":              role.Paired,
		"node":                role.Node,
		"role":                role.Role,
		"peer_wireguard_key":  role.PeerWireGuardKey,
		"peer_lost":           role.PeerLost,
		"peer_silent_seconds": role.PeerSilentSeconds,
	})
}

// haSwitchover is POST /ha/switchover ({"target": "a"|"b"}, optional): the controller hands the role over. A target
// that is active already changes nothing, so asking twice never hands the role back.
func (s *Server) haSwitchover(w http.ResponseWriter, r *http.Request, _ *Owner) {
	var in struct {
		Target string `json:"target"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&in); err != nil && !errors.Is(err, io.EOF) {
		s.problem(w, 400, "body", "the request body is not valid JSON: "+err.Error())
		return
	}
	in.Target = strings.ToLower(strings.TrimSpace(in.Target))
	if in.Target != "" && in.Target != "a" && in.Target != "b" {
		s.problem(w, 422, "ha.switchover", "target is a or b")
		return
	}
	c := s.haControl()
	if !c.Paired() {
		s.problem(w, 409, "ha.switchover", "this node is not part of a pair")
		return
	}
	if in.Target != "" {
		if st, stale, err := c.Status(r.Context()); err == nil && !stale {
			if (st.Node == in.Target && st.Role == ha.RoleActive) || (st.Peer.Node == in.Target && st.Peer.Role == ha.RoleActive) {
				s.json(w, 200, hactl.SwitchoverResult{Accepted: true, Reason: "node " + in.Target + " is active already"})
				return
			}
		}
	}
	res, err := c.Switchover(r.Context())
	entry := AuditEntry{Action: "ha.switchover", Target: in.Target, Result: "ok", Remote: clientIP(r)}
	switch {
	case err != nil:
		entry.Result, entry.Detail = "failed", map[string]any{"error": err.Error()}
		s.audit.Write(entry)
		s.problem(w, 503, "ha.controller", err.Error())
	case !res.Accepted:
		entry.Result, entry.Detail = "refused", map[string]any{"reason": res.Reason}
		s.audit.Write(entry)
		s.problem(w, 409, "ha.switchover", res.Reason)
	default:
		s.audit.Write(entry)
		s.json(w, 200, res)
	}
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
