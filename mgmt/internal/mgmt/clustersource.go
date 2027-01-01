package mgmt

// The core source for the cluster diagram: where this gateway reads the
// packet core's cluster model (internal/coresource). EasyManager sets it when
// it owns the gateway (it holds the core's address, CA and a read-only
// token); the operator can set it in the standalone UI. The token is a
// secret: stored mode 0600, never returned to a reader.

import (
	"encoding/json"
	"net/http"
	"os"

	"github.com/Easy5GCore/EasyAGW/mgmt/internal/coresource"
)

// clusterSource is the stored core source.
type clusterSource struct {
	Addresses    []string `json:"addresses"`
	CAPEM        string   `json:"ca_pem,omitempty"`
	Fingerprints []string `json:"fingerprints,omitempty"`
	Token        string   `json:"token,omitempty"`
}

func (s *Server) readClusterSource() clusterSource {
	var cs clusterSource
	if b, err := os.ReadFile(s.cfg.clusterSourceFile()); err == nil {
		_ = json.Unmarshal(b, &cs)
	}
	return cs
}

func (cs clusterSource) config() coresource.Config {
	return coresource.Config{Addresses: cs.Addresses, CAPEM: cs.CAPEM, Fingerprints: cs.Fingerprints, Token: cs.Token}
}

// clusterSourceView is GET /api/v1/cluster/source: the source without its
// secret (booleans say whether the CA and token are set).
func (s *Server) clusterSourceView(w http.ResponseWriter, _ *http.Request, _ *Owner) {
	s.json(w, 200, s.clusterSourceInfo())
}

// clusterSourceInfo is the source without its secret (booleans say whether
// the CA, fingerprint pin and token are set).
func (s *Server) clusterSourceInfo() map[string]any {
	cs := s.readClusterSource()
	return map[string]any{
		"addresses":       cs.Addresses,
		"ca_set":          cs.CAPEM != "",
		"fingerprint_set": len(cs.Fingerprints) > 0,
		"token_set":       cs.Token != "",
	}
}

// clusterSourcePut is PUT /api/v1/cluster/source: set where to read the
// core's cluster model. A field left out is cleared.
func (s *Server) clusterSourcePut(w http.ResponseWriter, r *http.Request, _ *Owner) {
	var in clusterSource
	if !s.decode(w, r, &in) {
		return
	}
	b, _ := json.MarshalIndent(in, "", "  ")
	if err := writeFile(s.cfg.clusterSourceFile(), append(b, '\n'), 0o600); err != nil {
		s.fail(w, err)
		return
	}
	s.invalidateCoreCache()
	s.audit.Write(AuditEntry{Action: "cluster.source.set", Result: "ok", Remote: clientIP(r), Detail: map[string]any{"addresses": in.Addresses}})
	s.json(w, 200, s.clusterSourceInfo())
}

// clusterSourceDelete is DELETE /api/v1/cluster/source: stop reading the core
// (the diagram then shows this gateway's own pair and the rest Not Known).
func (s *Server) clusterSourceDelete(w http.ResponseWriter, r *http.Request, _ *Owner) {
	if err := os.Remove(s.cfg.clusterSourceFile()); err != nil && !os.IsNotExist(err) {
		s.fail(w, err)
		return
	}
	s.invalidateCoreCache()
	s.audit.Write(AuditEntry{Action: "cluster.source.clear", Result: "ok", Remote: clientIP(r)})
	s.json(w, 200, map[string]any{"addresses": []string{}, "ca_set": false, "token_set": false})
}
