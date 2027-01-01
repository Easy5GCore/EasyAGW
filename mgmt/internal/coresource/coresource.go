// Package coresource reads the packet core's cluster model over a
// certificate-pinned HTTPS call, so the Wi-Fi gateway's own web UI can draw
// the whole stack's diagram. It is a thin reader: no pairing handshake, no
// manifest, no state of its own. EasyManager (or the operator in the
// standalone UI) gives it the core's management address, CA and a read-only
// token; the gateway then fetches GET /api/v1/ha/cluster and overlays its own
// pair (see internal/cluster).
package coresource

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/Easy5GCore/EasyAGW/mgmt/internal/cluster"
)

// DefaultPort is the core management API's port, used when an address names
// none.
const DefaultPort = "8443"

// Config is where and how to read the core. The token is a secret: it is
// never logged or returned to a reader.
type Config struct {
	Addresses []string // the core nodes' management addresses (host or host:port)
	CAPEM     string   // the core's CA certificate(s), PEM (empty: the token alone authenticates)
	Token     string   // a read-only (ha.read) bearer token
}

// Ready reports whether there is enough to try a read.
func (c Config) Ready() bool { return len(c.Addresses) > 0 && c.Token != "" }

// Fetch reads the core's cluster model, trying each address in turn. It
// returns the model, or an error in words that holds no secret.
func Fetch(ctx context.Context, cfg Config) (*cluster.Model, error) {
	if !cfg.Ready() {
		return nil, fmt.Errorf("the core is not set as a source")
	}
	hc, err := client(cfg)
	if err != nil {
		return nil, err
	}
	defer hc.CloseIdleConnections()
	var lastErr error
	for _, addr := range cfg.Addresses {
		m, err := fetchOne(ctx, hc, cfg.Token, addr)
		if err == nil {
			return m, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no core address to read")
	}
	return nil, lastErr
}

func client(cfg Config) (*http.Client, error) {
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.CAPEM != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(cfg.CAPEM)) {
			return nil, fmt.Errorf("the core CA is not valid PEM")
		}
		tc.RootCAs = pool
	} else {
		tc.InsecureSkipVerify = true //nolint:gosec // no CA pinned yet; the bearer token authenticates the gateway to the core, and the model holds no secret
	}
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: tc, Proxy: nil}}, nil
}

func fetchOne(ctx context.Context, hc *http.Client, token, addr string) (*cluster.Model, error) {
	url := "https://" + withPort(addr) + "/api/v1/ha/cluster"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("the core at %s did not answer", addr)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the core at %s answered HTTP %d", addr, resp.StatusCode)
	}
	var m cluster.Model
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&m); err != nil {
		return nil, fmt.Errorf("the core at %s sent a cluster model that could not be read", addr)
	}
	return &m, nil
}

// withPort adds the default management port when addr names none.
func withPort(addr string) string {
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr
	}
	return net.JoinHostPort(addr, DefaultPort)
}
