package radius

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"sync"
	"time"

	"github.com/vectorcore/twag/internal/config"
	"github.com/vectorcore/twag/internal/metrics"
	radiustransport "layeh.com/radius"
	"layeh.com/radius/rfc2865"
)

// radsecSecret is the fixed shared secret of RADIUS over TLS (RFC 6614 2.3):
// the TLS layer carries the authentication and the confidentiality.
const radsecSecret = "radsec"

// maxRadiusPacket is the RFC 2865 limit.
const maxRadiusPacket = 4096

// RadSecServer accepts RADIUS over TLS (RFC 6614) on TCP and feeds the packets
// to the same handlers as the UDP listeners. Access-Request and
// Accounting-Request share the connection. A connection is also the way back to
// an AP behind NAT or on the internet: Disconnect/CoA requests go down the
// connection the AP opened (RFC 6614 2.4, RFC 5176 over the same transport).
type RadSecServer struct {
	srv *Server
	cfg config.RadSecConfig
	log *slog.Logger

	mu    sync.Mutex
	ln    net.Listener
	conns map[string]*radsecConn // by remote IP
	wg    sync.WaitGroup
	done  chan struct{}
}

type radsecConn struct {
	c       net.Conn
	writeMu sync.Mutex
	mu      sync.Mutex
	pending map[uint8]chan *radiustransport.Packet
	nextID  uint8
	aliases []string // NAS-IP-Address values registered for this connection (guarded by RadSecServer.mu)
}

// NewRadSec builds the listener; Start binds it.
func NewRadSec(srv *Server, cfg config.RadSecConfig, log *slog.Logger) *RadSecServer {
	return &RadSecServer{srv: srv, cfg: cfg, log: log, conns: map[string]*radsecConn{}}
}

// TLSConfig builds the server TLS configuration from the key files.
func (r *RadSecServer) TLSConfig() (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(r.cfg.CertFile, r.cfg.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("radsec server certificate: %w", err)
	}
	tc := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	if r.cfg.ClientCertRequired() {
		pem, err := os.ReadFile(r.cfg.ClientCAFile)
		if err != nil {
			return nil, fmt.Errorf("radsec client CA: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("radsec client CA %s holds no certificate", r.cfg.ClientCAFile)
		}
		tc.ClientCAs = pool
		tc.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return tc, nil
}

// Start binds the TLS listener and serves in the background.
func (r *RadSecServer) Start(ctx context.Context) error {
	tc, err := r.TLSConfig()
	if err != nil {
		return err
	}
	ln, err := tls.Listen("tcp", r.cfg.ListenAddr, tc)
	if err != nil {
		return fmt.Errorf("start radsec listener: %w", err)
	}
	r.mu.Lock()
	r.ln = ln
	r.done = make(chan struct{})
	r.mu.Unlock()
	r.log.Info("RadSec listener started", "listen_addr", ln.Addr().String(), "client_cert_required", r.cfg.ClientCertRequired())
	r.wg.Add(1)
	go r.acceptLoop(ln)
	return nil
}

// Addr is the bound address (tests), "" before Start.
func (r *RadSecServer) Addr() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ln == nil {
		return ""
	}
	return r.ln.Addr().String()
}

// Stop closes the listener and every connection.
func (r *RadSecServer) Stop(ctx context.Context) error {
	r.mu.Lock()
	ln, done := r.ln, r.done
	r.ln = nil
	conns := make([]*radsecConn, 0, len(r.conns))
	for _, c := range r.conns {
		conns = append(conns, c)
	}
	r.mu.Unlock()
	if ln == nil {
		return nil
	}
	close(done)
	err := ln.Close()
	for _, c := range conns {
		_ = c.c.Close()
	}
	waited := make(chan struct{})
	go func() { r.wg.Wait(); close(waited) }()
	select {
	case <-waited:
	case <-ctx.Done():
		return ctx.Err()
	}
	r.log.Info("RadSec listener stopped")
	return err
}

func (r *RadSecServer) acceptLoop(ln net.Listener) {
	defer r.wg.Done()
	for {
		c, err := ln.Accept()
		if err != nil {
			select {
			case <-r.done:
				return
			default:
			}
			r.log.Warn("RadSec accept failed", "error", err)
			time.Sleep(50 * time.Millisecond)
			continue
		}
		r.wg.Add(1)
		go r.serve(c)
	}
}

func (r *RadSecServer) serve(c net.Conn) {
	defer r.wg.Done()
	defer c.Close()
	remote := radiusSourceIP(c.RemoteAddr())
	if tc, ok := c.(*tls.Conn); ok {
		_ = tc.SetDeadline(time.Now().Add(10 * time.Second))
		if err := tc.Handshake(); err != nil {
			metrics.RadSecConns.Inc("tls_error")
			r.log.Warn("RadSec TLS handshake failed", "remote", remote, "error", err)
			return
		}
		_ = tc.SetDeadline(time.Time{})
	}
	if !r.srv.sourceAllowed(c.RemoteAddr()) {
		metrics.RadSecConns.Inc("rejected")
		metrics.RadiusDropped.Inc("unauthorized_source")
		r.log.Warn("RadSec connection from unauthorized source closed", "remote", remote)
		return
	}
	metrics.RadSecConns.Inc("accepted")
	rc := &radsecConn{c: c, pending: map[uint8]chan *radiustransport.Packet{}}
	r.mu.Lock()
	r.conns[remote] = rc
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		if r.conns[remote] == rc {
			delete(r.conns, remote)
		}
		for _, a := range rc.aliases {
			if r.conns[a] == rc {
				delete(r.conns, a)
			}
		}
		r.mu.Unlock()
	}()
	r.log.Info("RadSec connection accepted", "remote", remote)
	for {
		pkt, err := readRadiusPacket(c)
		if err != nil {
			if !errors.Is(err, io.EOF) {
				select {
				case <-r.done:
				default:
					r.log.Info("RadSec connection closed", "remote", remote, "error", err)
				}
			}
			return
		}
		r.dispatch(rc, c, pkt)
	}
}

func (r *RadSecServer) dispatch(rc *radsecConn, c net.Conn, pkt *radiustransport.Packet) {
	req := &radiustransport.Request{LocalAddr: c.LocalAddr(), RemoteAddr: c.RemoteAddr(), Packet: pkt}
	// An AP behind NAT names itself with NAS-IP-Address; sessions record that
	// address, so a Disconnect for it must find this connection.
	if pkt.Code == radiustransport.CodeAccessRequest || pkt.Code == radiustransport.CodeAccountingRequest {
		if ip := rfc2865.NASIPAddress_Get(pkt); ip != nil && ip.To4() != nil && !ip.IsUnspecified() {
			r.mu.Lock()
			if _, taken := r.conns[ip.String()]; !taken {
				r.conns[ip.String()] = rc
				rc.aliases = append(rc.aliases, ip.String())
			}
			r.mu.Unlock()
		}
	}
	w := &radsecWriter{rc: rc}
	switch pkt.Code {
	case radiustransport.CodeAccessRequest:
		metrics.RadSecPackets.Inc("access_request")
		go r.srv.handle(w, req)
	case radiustransport.CodeAccountingRequest:
		metrics.RadSecPackets.Inc("accounting_request")
		go r.srv.handleAccounting(w, req)
	case radiustransport.CodeDisconnectACK, radiustransport.CodeDisconnectNAK, radiustransport.CodeCoAACK, radiustransport.CodeCoANAK:
		rc.mu.Lock()
		ch := rc.pending[pkt.Identifier]
		rc.mu.Unlock()
		if ch != nil {
			select {
			case ch <- pkt:
			default:
			}
		}
	default:
		metrics.RadSecPackets.Inc("malformed")
		r.log.Warn("RadSec packet of an unexpected code dropped", "code", pkt.Code.String(), "remote", radiusSourceIP(c.RemoteAddr()))
	}
}

type radsecWriter struct{ rc *radsecConn }

func (w *radsecWriter) Write(p *radiustransport.Packet) error {
	b, err := p.Encode()
	if err != nil {
		return err
	}
	w.rc.writeMu.Lock()
	defer w.rc.writeMu.Unlock()
	_, err = w.rc.c.Write(b)
	return err
}

// readRadiusPacket reads one length-framed RADIUS packet (RFC 6614 2.6).
func readRadiusPacket(r io.Reader) (*radiustransport.Packet, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[2:4]))
	if n < 20 || n > maxRadiusPacket {
		metrics.RadSecPackets.Inc("malformed")
		return nil, fmt.Errorf("radsec: bad packet length %d", n)
	}
	buf := make([]byte, n)
	copy(buf, hdr[:])
	if _, err := io.ReadFull(r, buf[4:]); err != nil {
		return nil, err
	}
	pkt, err := radiustransport.Parse(buf, []byte(radsecSecret))
	if err != nil {
		metrics.RadSecPackets.Inc("malformed")
		return nil, fmt.Errorf("radsec: %w", err)
	}
	return pkt, nil
}

// Has reports whether an AP at nasIP has a RadSec connection open.
func (r *RadSecServer) Has(nasIP string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.conns[nasIP]
	return ok
}

// Exchange sends a Disconnect/CoA request down the AP's RadSec connection and
// waits for the answer. The packet must have been built with the secret
// "radsec" (see Secret).
func (r *RadSecServer) Exchange(ctx context.Context, nasIP string, p *radiustransport.Packet) (*radiustransport.Packet, error) {
	r.mu.Lock()
	rc := r.conns[nasIP]
	r.mu.Unlock()
	if rc == nil {
		return nil, fmt.Errorf("no RadSec connection from %s", nasIP)
	}
	rc.mu.Lock()
	rc.nextID++
	p.Identifier = rc.nextID
	ch := make(chan *radiustransport.Packet, 1)
	rc.pending[p.Identifier] = ch
	rc.mu.Unlock()
	defer func() {
		rc.mu.Lock()
		delete(rc.pending, p.Identifier)
		rc.mu.Unlock()
	}()
	if err := (&radsecWriter{rc: rc}).Write(p); err != nil {
		return nil, err
	}
	select {
	case resp := <-ch:
		return resp, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// RadSecSecret is the shared secret to build Disconnect/CoA packets with for a RadSec peer.
const RadSecSecret = radsecSecret
