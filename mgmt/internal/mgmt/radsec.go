package mgmt

// The RadSec certificates (RADIUS over TLS, TCP 2083): the server certificate and key the daemon presents, and the CA bundle
// that must have signed the access points' (or the controller's) client certificates. Handled like the API's own
// certificate (tlspin.go): a change is staged first (nothing the daemon reads changes), shown with its fingerprint and
// expiry, and activated on purpose. Activation writes the files to the paths the daemon's config names (the site keys
// RADSEC_CERT, RADSEC_KEY and RADSEC_CLIENT_CA, always directly under /etc/easyagw/radsec/) and restarts the daemon: it reads
// the certificates when it starts (they are not live keys), so a restart is the only way a new file is used.
//
//	GET    /api/v1/radsec            the certificates in use, the staged ones, the paths, whether RadSec is on
//	POST   /api/v1/radsec/stage      {"server": {"source":"issue"|"upload", ...}, "client_ca": "<PEM bundle>"}: one or both
//	DELETE /api/v1/radsec/stage      throw the staged files away
//	POST   /api/v1/radsec/activate   {"server_fingerprint": "..."}: write the staged files, restart the daemon when RadSec is on

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// radsecPaths are the three files the daemon reads (the site's keys, with the kit's defaults).
type radsecPaths struct{ Cert, Key, ClientCA string }

func (s *Server) radsecSite() (map[string]string, radsecPaths) {
	raw, _ := s.readSite()
	v := withDefaults(raw)
	return v, radsecPaths{Cert: v["RADSEC_CERT"], Key: v["RADSEC_KEY"], ClientCA: v["RADSEC_CLIENT_CA"]}
}

func (s *Server) radsecStageDir() string { return filepath.Join(s.cfg.State, "radsec-stage") }

// colonFP is the SHA-256 of a DER certificate in colon-hex form (the form the other certificates of the product show).
func colonFP(der []byte) string {
	sum := sha256.Sum256(der)
	return fmtColon(sum[:])
}

// radsecCert describes one certificate.
type radsecCert struct {
	Subject     string    `json:"subject"`
	Issuer      string    `json:"issuer"`
	DNSNames    []string  `json:"dns_names,omitempty"`
	IPs         []string  `json:"ips,omitempty"`
	NotBefore   time.Time `json:"not_before"`
	NotAfter    time.Time `json:"not_after"`
	DaysLeft    int       `json:"days_left"`
	Fingerprint string    `json:"fingerprint"`
	IsCA        bool      `json:"is_ca"`
	SelfSigned  bool      `json:"self_signed"`
}

func describeCert(c *x509.Certificate, now time.Time) radsecCert {
	out := radsecCert{Subject: c.Subject.String(), Issuer: c.Issuer.String(), NotBefore: c.NotBefore.UTC(), NotAfter: c.NotAfter.UTC(),
		DaysLeft: int(c.NotAfter.Sub(now).Hours() / 24), Fingerprint: colonFP(c.Raw), IsCA: c.IsCA, SelfSigned: bytes.Equal(c.RawSubject, c.RawIssuer)}
	if len(c.DNSNames) > 0 {
		out.DNSNames = append([]string{}, c.DNSNames...)
	}
	for _, ip := range c.IPAddresses {
		out.IPs = append(out.IPs, ip.String())
	}
	return out
}

// parseCerts reads every CERTIFICATE block of a PEM bundle.
func parseCerts(pemData []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	rest := pemData
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("the bundle holds a %q block: certificates only (never a private key)", b.Type)
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, fmt.Errorf("a certificate of the bundle does not parse: %w", err)
		}
		out = append(out, c)
	}
	if len(bytes.TrimSpace(rest)) > 0 {
		return nil, errors.New("the bundle holds text that is not PEM")
	}
	if len(out) == 0 {
		return nil, errors.New("the bundle holds no certificate")
	}
	return out, nil
}

func readCerts(path string) ([]*x509.Certificate, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseCerts(b)
}

// radsecServerView / radsecCAView are one side of GET /radsec.
type radsecServerView struct {
	Path    string      `json:"path"`
	KeyPath string      `json:"key_path"`
	Present bool        `json:"present"`
	Cert    *radsecCert `json:"certificate,omitempty"`
	Error   string      `json:"error,omitempty"`
}

type radsecCAView struct {
	Path    string       `json:"path"`
	Present bool         `json:"present"`
	Certs   []radsecCert `json:"certificates"`
	Error   string       `json:"error,omitempty"`
}

type radsecStaged struct {
	StagedAt time.Time    `json:"staged_at"`
	Server   *radsecCert  `json:"server,omitempty"`
	Source   string       `json:"server_source,omitempty"`
	ClientCA []radsecCert `json:"client_ca,omitempty"`
	Warnings []string     `json:"warnings"`
}

type radsecView struct {
	Enabled           bool             `json:"enabled"`
	Listen            string           `json:"listen"`
	RequireClientCert bool             `json:"require_client_cert"`
	Server            radsecServerView `json:"server"`
	ClientCA          radsecCAView     `json:"client_ca"`
	Staged            *radsecStaged    `json:"staged"`
}

func (s *Server) radsecView() (*radsecView, error) {
	v, p := s.radsecSite()
	now := s.cfg.Now()
	out := &radsecView{Enabled: v["RADSEC_ENABLED"] == "yes", Listen: v["RADSEC_LISTEN"], RequireClientCert: v["RADSEC_REQUIRE_CLIENT_CERT"] != "no"}
	out.Server = radsecServerView{Path: p.Cert, KeyPath: p.Key}
	if _, err := os.Stat(s.cfg.root(p.Cert)); err == nil {
		out.Server.Present = true
		if cs, err := readCerts(s.cfg.root(p.Cert)); err != nil {
			out.Server.Error = err.Error()
		} else {
			d := describeCert(cs[0], now)
			out.Server.Cert = &d
		}
	}
	out.ClientCA = radsecCAView{Path: p.ClientCA, Certs: []radsecCert{}}
	if _, err := os.Stat(s.cfg.root(p.ClientCA)); err == nil {
		out.ClientCA.Present = true
		if cs, err := readCerts(s.cfg.root(p.ClientCA)); err != nil {
			out.ClientCA.Error = err.Error()
		} else {
			for _, c := range cs {
				out.ClientCA.Certs = append(out.ClientCA.Certs, describeCert(c, now))
			}
		}
	}
	st, err := s.loadRadsecStage()
	if err != nil {
		return nil, err
	}
	out.Staged = st
	return out, nil
}

func (s *Server) loadRadsecStage() (*radsecStaged, error) {
	b, err := os.ReadFile(filepath.Join(s.radsecStageDir(), "meta.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var st radsecStaged
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, fmt.Errorf("the staged RadSec record is damaged: %w", err)
	}
	if st.Warnings == nil {
		st.Warnings = []string{}
	}
	return &st, nil
}

func (s *Server) radsecGet(w http.ResponseWriter, _ *http.Request, _ *Owner) {
	v, err := s.radsecView()
	if err != nil {
		s.fail(w, err)
		return
	}
	s.json(w, 200, v)
}

type radsecServerIn struct {
	Source      string   `json:"source" doc:"issue (a new self-signed certificate and key) or upload"`
	DNSNames    []string `json:"dns_names"`
	IPs         []string `json:"ips"`
	Certificate string   `json:"certificate"`
	Key         string   `json:"key"`
}

type radsecStageIn struct {
	Server   *radsecServerIn `json:"server"`
	ClientCA string          `json:"client_ca" doc:"PEM bundle of the CA certificate(s) that signed the access points' certificates"`
}

// selfSignedServer makes a self-signed server certificate with a new P-256 key (ten years, like the API's own).
func selfSignedServer(cn string, dnsNames []string, ips []net.IP, now time.Time) (crt, key []byte, err error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: cn}, NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(10, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true,
		DNSNames: dnsNames, IPAddresses: ips}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		return nil, nil, err
	}
	kb, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), nil
}

// checkServerUsage refuses a certificate that says it is not for a TLS server.
func checkServerUsage(c *x509.Certificate) error {
	if len(c.ExtKeyUsage) == 0 {
		return nil
	}
	for _, u := range c.ExtKeyUsage {
		if u == x509.ExtKeyUsageServerAuth || u == x509.ExtKeyUsageAny {
			return nil
		}
	}
	return errors.New("the certificate's extended key usage does not include server authentication")
}

func (s *Server) radsecStage(w http.ResponseWriter, r *http.Request, _ *Owner) {
	var in radsecStageIn
	if !s.decode(w, r, &in) {
		return
	}
	if in.Server == nil && strings.TrimSpace(in.ClientCA) == "" {
		s.problem(w, 422, "radsec.empty", "send a server certificate (server) and/or the client CA bundle (client_ca)")
		return
	}
	now := s.cfg.Now()
	dir := s.radsecStageDir()
	prev, err := s.loadRadsecStage()
	if err != nil {
		s.fail(w, err)
		return
	}
	st := &radsecStaged{StagedAt: now.UTC(), Warnings: []string{}}
	if prev != nil {
		st.Server, st.Source, st.ClientCA = prev.Server, prev.Source, prev.ClientCA // staging one part keeps the other
	}
	var crtPEM, keyPEM, caPEM []byte
	if in.Server != nil {
		switch in.Server.Source {
		case "upload":
			crtPEM, keyPEM, err = checkTLSPair([]byte(in.Server.Certificate), []byte(in.Server.Key), now)
		case "", "issue":
			in.Server.Source = "issue"
			crtPEM, keyPEM, err = s.issueRadsecServer(in.Server, now)
		default:
			err = errors.New("source is issue or upload")
		}
		if err != nil {
			s.problem(w, 422, "radsec.invalid", "server: "+err.Error())
			return
		}
		pair, _ := tls.X509KeyPair(crtPEM, keyPEM)
		leaf, _ := x509.ParseCertificate(pair.Certificate[0])
		if err := checkServerUsage(leaf); err != nil {
			s.problem(w, 422, "radsec.invalid", "server: "+err.Error())
			return
		}
		d := describeCert(leaf, now)
		st.Server, st.Source = &d, in.Server.Source
		if d.SelfSigned {
			st.Warnings = append(st.Warnings, "the server certificate is self-signed: the access points must trust it (pin or import it) for RadSec to work")
		}
	}
	if strings.TrimSpace(in.ClientCA) != "" {
		cs, err := parseCerts([]byte(in.ClientCA))
		if err != nil {
			s.problem(w, 422, "radsec.invalid", "client_ca: "+err.Error())
			return
		}
		st.ClientCA = nil
		caPEM = nil
		for _, c := range cs {
			if now.After(c.NotAfter) {
				s.problem(w, 422, "radsec.invalid", "client_ca: "+c.Subject.String()+" expired on "+c.NotAfter.Format(time.DateOnly))
				return
			}
			d := describeCert(c, now)
			st.ClientCA = append(st.ClientCA, d)
			if !c.IsCA {
				st.Warnings = append(st.Warnings, "client_ca: "+c.Subject.String()+" is not a CA certificate (fine when it is the AP's own self-signed certificate used as the trust anchor)")
			}
			caPEM = append(caPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		s.fail(w, err)
		return
	}
	if crtPEM != nil {
		if err := writeFile(filepath.Join(dir, "server.key"), keyPEM, 0o600); err != nil {
			s.fail(w, err)
			return
		}
		if err := writeFile(filepath.Join(dir, "server.pem"), crtPEM, 0o600); err != nil {
			s.fail(w, err)
			return
		}
	}
	if caPEM != nil {
		if err := writeFile(filepath.Join(dir, "client-ca.pem"), caPEM, 0o600); err != nil {
			s.fail(w, err)
			return
		}
	}
	mb, _ := json.Marshal(st)
	if err := writeFile(filepath.Join(dir, "meta.json"), mb, 0o600); err != nil {
		s.fail(w, err)
		return
	}
	detail := map[string]any{"server": in.Server != nil, "client_ca": caPEM != nil}
	if st.Server != nil {
		detail["server_fingerprint"] = st.Server.Fingerprint
	}
	s.audit.Write(AuditEntry{Action: "radsec.stage", Result: "ok", Remote: clientIP(r), Detail: detail})
	v, err := s.radsecView()
	if err != nil {
		s.fail(w, err)
		return
	}
	s.json(w, 201, v)
}

// issueRadsecServer makes the self-signed server certificate: the names asked for, else the gateway service address and the
// host name.
func (s *Server) issueRadsecServer(in *radsecServerIn, now time.Time) ([]byte, []byte, error) {
	var ips []net.IP
	for _, x := range in.IPs {
		ip := net.ParseIP(strings.TrimSpace(x))
		if ip == nil {
			return nil, nil, fmt.Errorf("%s is not an IP address", x)
		}
		ips = append(ips, ip)
	}
	dns := in.DNSNames
	for _, d := range dns {
		if !reName.MatchString(d) {
			return nil, nil, fmt.Errorf("%q is not a host name", d)
		}
	}
	if len(dns) == 0 && len(ips) == 0 {
		site, _ := s.readSite()
		if ip := net.ParseIP(site["TWAG_IP"]); ip != nil {
			ips = append(ips, ip)
		}
		if h, err := os.Hostname(); err == nil && reName.MatchString(h) {
			dns = append(dns, h)
		}
		if len(dns) == 0 && len(ips) == 0 {
			return nil, nil, errors.New("give dns_names or ips (the site has no TWAG_IP to use)")
		}
	}
	return selfSignedServer("easyagw-radsec", dns, ips, now)
}

func (s *Server) radsecDiscard(w http.ResponseWriter, r *http.Request, _ *Owner) {
	_ = os.RemoveAll(s.radsecStageDir())
	s.audit.Write(AuditEntry{Action: "radsec.stage_discard", Result: "ok", Remote: clientIP(r)})
	s.radsecGet(w, r, nil)
}

type radsecActivateIn struct {
	// ServerFingerprint is the staged server certificate's fingerprint (GET /radsec shows it): required when one is staged,
	// so a server certificate is never switched without the caller having seen what it is.
	ServerFingerprint string `json:"server_fingerprint"`
	// NoRestart writes the files and leaves the daemon running (it keeps the old certificates until it restarts).
	NoRestart bool `json:"no_restart"`
}

func (s *Server) radsecActivate(w http.ResponseWriter, r *http.Request, _ *Owner) {
	var in radsecActivateIn
	if r.ContentLength != 0 && !s.decode(w, r, &in) {
		return
	}
	st, err := s.loadRadsecStage()
	if err != nil {
		s.fail(w, err)
		return
	}
	if st == nil {
		s.problem(w, 409, "radsec.not_staged", "nothing is staged: POST /api/v1/radsec/stage first")
		return
	}
	if st.Server != nil && normPin(in.ServerFingerprint) != normPin(st.Server.Fingerprint) {
		s.problem(w, 422, "radsec.fingerprint", "server_fingerprint must be the staged server certificate's fingerprint (GET /api/v1/radsec shows it)")
		return
	}
	site, p := s.radsecSite()
	dir := s.radsecStageDir()
	gid := lookupGID("easyagw")
	// write: the key first, then the certificate; a copy of what was there stays as <file>.prev
	put := func(src, dst string, mode os.FileMode) error {
		b, err := os.ReadFile(filepath.Join(dir, src))
		if err != nil {
			return err
		}
		target := s.cfg.root(dst)
		if old, err := os.ReadFile(target); err == nil {
			_ = writeFile(target+".prev", old, 0o600)
		}
		if err := writeFile(target, b, mode); err != nil {
			return err
		}
		if gid >= 0 {
			_ = os.Chown(target, -1, gid)
			_ = os.Chown(target+".prev", -1, gid)
		}
		return nil
	}
	if err := os.MkdirAll(s.cfg.root(filepath.Dir(p.Cert)), 0o750); err != nil {
		s.fail(w, err)
		return
	}
	if gid >= 0 {
		_ = os.Chown(s.cfg.root(filepath.Dir(p.Cert)), -1, gid)
	}
	var wrote []string
	if st.ClientCA != nil {
		if err := put("client-ca.pem", p.ClientCA, 0o640); err != nil {
			s.fail(w, err)
			return
		}
		wrote = append(wrote, p.ClientCA)
	}
	if st.Server != nil {
		if err := put("server.key", p.Key, 0o640); err != nil {
			s.fail(w, err)
			return
		}
		if err := put("server.pem", p.Cert, 0o640); err != nil {
			s.fail(w, err)
			return
		}
		wrote = append(wrote, p.Key, p.Cert)
	}
	_ = os.RemoveAll(dir)
	fp := ""
	if st.Server != nil {
		fp = st.Server.Fingerprint
	}
	s.audit.Write(AuditEntry{Action: "radsec.activate", Target: fp, Result: "ok", Remote: clientIP(r), Detail: map[string]any{"files": wrote, "no_restart": in.NoRestart}})
	resp := map[string]any{"activated": true, "files": wrote, "restart_needed": false, "job_id": ""}
	// the daemon reads the certificates when it starts; it is restarted only when RadSec is on (otherwise nothing reads them yet)
	if site["RADSEC_ENABLED"] == "yes" {
		resp["restart_needed"] = true
		if !in.NoRestart {
			j, err := s.jobs.Submit("radsec.activate", "Restart the gateway daemon (new RadSec certificates)", func(ctx context.Context, jc *JobCtx) error {
				return s.step(ctx, jc, "systemctl restart easyagw.service", Cmd{Name: "systemctl", Args: []string{"restart", "easyagw.service"}})
			})
			if err != nil {
				s.problem(w, 429, "busy", "the files are written, but the daemon was not restarted: "+err.Error())
				return
			}
			resp["job_id"] = j.ID
			resp["restart_needed"] = false
		}
	}
	v, err := s.radsecView()
	if err != nil {
		s.fail(w, err)
		return
	}
	resp["radsec"] = v
	s.json(w, 200, resp)
}

func lookupGID(name string) int {
	g, err := user.LookupGroup(name)
	if err != nil {
		return -1
	}
	n, err := strconv.Atoi(g.Gid)
	if err != nil {
		return -1
	}
	return n
}
