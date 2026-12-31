package radius

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/vectorcore/twag/internal/config"
	"github.com/vectorcore/twag/internal/lifecycle"
	radiustransport "layeh.com/radius"
	"layeh.com/radius/rfc2865"
	"layeh.com/radius/rfc2866"
	"layeh.com/radius/rfc2868"
	"layeh.com/radius/rfc2869"
	"layeh.com/radius/vendors/microsoft"
)

func acceptService() *fakeEAPService {
	msk := make([]byte, 64)
	for i := range msk {
		msk[i] = byte(i + 1)
	}
	return &fakeEAPService{resp: &lifecycle.EAPResponse{SessionID: "s-1", State: "success", IMSI: "311435300070580", APN: "internet",
		EAPPayload: []byte{3, 1, 0, 4}, MSK: msk}}
}

func hasVLANAttrs(p *radiustransport.Packet) bool {
	_, _, err := rfc2868.TunnelPrivateGroupID_Lookup(p)
	return err == nil
}

func TestAuthOnlyAcceptCarriesKeysButNoVLANAndNoAddress(t *testing.T) {
	svc := acceptService()
	s := New(config.RadiusConfig{VLANID: 37}, config.SubscriberConfig{DefaultAPN: "internet"}, svc, slog.New(slog.DiscardHandler))
	s.SetDefaultAccessMode(config.AccessModeAuthOnly)
	req, w := accessRequestPacket(t), &captureWriter{}
	s.handle(w, &radiustransport.Request{RemoteAddr: &net.UDPAddr{IP: net.ParseIP("192.0.2.10"), Port: 5000}, Packet: req})
	if w.packet == nil || w.packet.Code != radiustransport.CodeAccessAccept {
		t.Fatalf("response %v", w.packet)
	}
	if svc.last.AccessMode != config.AccessModeAuthOnly {
		t.Fatalf("access mode handed to the lifecycle = %q", svc.last.AccessMode)
	}
	if hasVLANAttrs(w.packet) {
		t.Fatal("auth_only Access-Accept carries a VLAN attribute: the AP must keep its own network")
	}
	if ip := rfc2865.FramedIPAddress_Get(w.packet); ip != nil && !ip.Equal(net.IPv4zero) {
		t.Fatalf("Framed-IP-Address %s in an auth_only accept", ip)
	}
	if _, err := microsoft.MSMPPERecvKey_Lookup(w.packet, req); err != nil {
		t.Fatalf("MS-MPPE-Recv-Key missing: %v", err)
	}
	if _, err := microsoft.MSMPPESendKey_Lookup(w.packet, req); err != nil {
		t.Fatalf("MS-MPPE-Send-Key missing: %v", err)
	}
	if !validMessageAuthenticator(t, w.packet) {
		t.Fatal("invalid Message-Authenticator")
	}
}

func TestTunnelAcceptHasNoVLANUnlessThePolicyNamesOne(t *testing.T) {
	for _, tc := range []struct {
		vlan     int
		wantVLAN bool
	}{{0, false}, {120, true}} {
		svc := acceptService()
		s := New(config.RadiusConfig{VLANID: 37}, config.SubscriberConfig{DefaultAPN: "internet"}, svc, slog.New(slog.DiscardHandler))
		s.SetSSIDPolicy([]config.SSIDPolicy{{SSID: "*", APN: "internet", WiFiMode: config.WiFiModeInternetViaEPDG, AccessMode: config.AccessModeTunnel, VLANID: tc.vlan}})
		w := &captureWriter{}
		s.handle(w, &radiustransport.Request{RemoteAddr: &net.UDPAddr{IP: net.ParseIP("192.0.2.10"), Port: 5000}, Packet: accessRequestPacket(t)})
		if got := hasVLANAttrs(w.packet); got != tc.wantVLAN {
			t.Fatalf("policy vlan %d: VLAN attribute present = %v, want %v", tc.vlan, got, tc.wantVLAN)
		}
	}
}

func TestVLANModeKeepsTheOriginalAccept(t *testing.T) {
	s := New(config.RadiusConfig{VLANID: 37}, config.SubscriberConfig{DefaultAPN: "internet"}, acceptService(), slog.New(slog.DiscardHandler))
	s.SetDefaultAccessMode(config.AccessModeVLAN)
	w := &captureWriter{}
	s.handle(w, &radiustransport.Request{RemoteAddr: &net.UDPAddr{IP: net.ParseIP("192.0.2.10"), Port: 5000}, Packet: accessRequestPacket(t)})
	if _, got := rfc2868.TunnelPrivateGroupID_GetString(w.packet); got != "37" {
		t.Fatalf("vlan = %q, want 37", got)
	}
}

func TestAccessModePrecedenceSSIDThenAPGroupThenDefault(t *testing.T) {
	s := New(config.RadiusConfig{Clients: []config.RadiusClient{
		{Name: "tun-aps", Source: "198.51.100.0/24", Secret: "a", AccessMode: config.AccessModeTunnel},
		{Name: "one-ap", Source: "198.51.100.9", Secret: "b", AccessMode: config.AccessModeVLAN},
		{Name: "plain", Source: "203.0.113.0/24", Secret: "c"},
	}}, config.SubscriberConfig{}, nil, slog.New(slog.DiscardHandler))
	s.SetDefaultAccessMode(config.AccessModeAuthOnly)
	s.SetSSIDPolicy([]config.SSIDPolicy{{SSID: "Guest", APN: "internet", AccessMode: config.AccessModeAuthOnly}, {SSID: "Cafe", APN: "internet"}})
	at := func(ip, ssid string) string { return s.AccessModeFor(&net.UDPAddr{IP: net.ParseIP(ip)}, ssid) }
	for _, c := range []struct{ ip, ssid, want string }{
		{"198.51.100.5", "Other", config.AccessModeTunnel},   // AP group
		{"198.51.100.9", "Other", config.AccessModeVLAN},     // most specific group
		{"198.51.100.5", "Guest", config.AccessModeAuthOnly}, // SSID beats the group
		{"198.51.100.5", "Cafe", config.AccessModeTunnel},    // SSID without a mode falls to the group
		{"203.0.113.7", "Other", config.AccessModeAuthOnly},  // group without a mode falls to the default
		{"192.0.2.1", "Other", config.AccessModeAuthOnly},    // unknown AP: default
	} {
		if got := at(c.ip, c.ssid); got != c.want {
			t.Errorf("%s/%s = %s, want %s", c.ip, c.ssid, got, c.want)
		}
	}
	// the live default survives a Reload
	s.Reload(config.RadiusConfig{}, config.SubscriberConfig{}, nil)
	if got := at("192.0.2.1", "x"); got != config.AccessModeAuthOnly {
		t.Fatalf("after Reload default = %s", got)
	}
}

// ---- RadSec ----

type pki struct {
	dir                                     string
	caPEM, srvCert, srvKey, cliCert, cliKey string
	otherCliCertPEM, otherCliKeyPEM         []byte
}

func mkCert(t *testing.T, tmpl, parent *x509.Certificate, pub *ecdsa.PublicKey, signer *ecdsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func keyPEM(t *testing.T, k *ecdsa.PrivateKey) []byte {
	t.Helper()
	b, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: b})
}

func newCA(t *testing.T, cn string) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	p := mkCert(t, tmpl, tmpl, &k.PublicKey, k)
	c, _ := x509.ParseCertificate(mustDER(p))
	return c, k, p
}

func mustDER(p []byte) []byte { b, _ := pem.Decode(p); return b.Bytes }

func leaf(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, cn string, server bool) (certPEM, keyP []byte) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	if server {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	} else {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	return mkCert(t, tmpl, ca, &k.PublicKey, caKey), keyPEM(t, k)
}

func newPKI(t *testing.T) (*pki, tls.Certificate, tls.Certificate) {
	t.Helper()
	dir := t.TempDir()
	ca, caKey, caPEM := newCA(t, "test-ca")
	srvC, srvK := leaf(t, ca, caKey, "gw", true)
	cliC, cliK := leaf(t, ca, caKey, "ap-1", false)
	oca, ocaKey, _ := newCA(t, "other-ca")
	oC, oK := leaf(t, oca, ocaKey, "rogue", false)
	w := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	p := &pki{dir: dir, caPEM: w("ca.pem", caPEM), srvCert: w("srv.pem", srvC), srvKey: w("srv.key", srvK), cliCert: w("cli.pem", cliC), cliKey: w("cli.key", cliK),
		otherCliCertPEM: oC, otherCliKeyPEM: oK}
	good, err := tls.X509KeyPair(cliC, cliK)
	if err != nil {
		t.Fatal(err)
	}
	rogue, err := tls.X509KeyPair(oC, oK)
	if err != nil {
		t.Fatal(err)
	}
	return p, good, rogue
}

func startRadSec(t *testing.T, svc *fakeEAPService, p *pki) (*RadSecServer, *Server) {
	t.Helper()
	srv := New(config.RadiusConfig{Enabled: true}, config.SubscriberConfig{DefaultAPN: "internet"}, svc, slog.New(slog.DiscardHandler))
	srv.SetDefaultAccessMode(config.AccessModeAuthOnly)
	srv.accounting = svc2acct{}
	rs := NewRadSec(srv, config.RadSecConfig{Enabled: true, ListenAddr: "127.0.0.1:0", CertFile: p.srvCert, KeyFile: p.srvKey, ClientCAFile: p.caPEM}, slog.New(slog.DiscardHandler))
	if err := rs.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rs.Stop(context.Background()) })
	return rs, srv
}

type svc2acct struct{}

func (svc2acct) HandleAccounting(context.Context, lifecycle.AccountingRequest) error { return nil }

func dialRadSec(t *testing.T, addr, caFile string, cert tls.Certificate) (*tls.Conn, error) {
	t.Helper()
	pem, _ := os.ReadFile(caFile)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	d := &net.Dialer{Timeout: 3 * time.Second}
	return tls.DialWithDialer(d, "tcp", addr, &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
}

func sendRecv(t *testing.T, c net.Conn, p *radiustransport.Packet) *radiustransport.Packet {
	t.Helper()
	b, err := p.Encode()
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write(b); err != nil {
		t.Fatal(err)
	}
	resp, err := readRadiusPacket(c)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	return resp
}

func TestRadSecAuthenticatesAnAPAndRelaysEAP(t *testing.T) {
	p, good, _ := newPKI(t)
	svc := acceptService()
	rs, _ := startRadSec(t, svc, p)
	c, err := dialRadSec(t, rs.Addr(), p.caPEM, good)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	req := radiustransport.New(radiustransport.CodeAccessRequest, []byte(RadSecSecret))
	_ = rfc2865.UserName_SetString(req, "0311435300070580@wlan.mnc435.mcc311.3gppnetwork.org")
	_ = rfc2865.CallingStationID_SetString(req, "AA-BB-CC-DD-EE-01")
	_ = rfc2865.NASIPAddress_Set(req, net.ParseIP("10.10.9.9"))
	_ = rfc2869.EAPMessage_Set(req, []byte{2, 1, 0, 10, 1, 'i', 'd', 'e', 'n', 't'})
	resp := sendRecv(t, c, req)
	if resp.Code != radiustransport.CodeAccessAccept {
		t.Fatalf("code %s", resp.Code)
	}
	if _, err := microsoft.MSMPPERecvKey_Lookup(resp, req); err != nil {
		t.Fatalf("MPPE keys missing over RadSec: %v", err)
	}
	if hasVLANAttrs(resp) {
		t.Fatal("VLAN attribute in an auth_only RadSec accept")
	}
	if svc.last.AccessMode != config.AccessModeAuthOnly {
		t.Fatalf("mode %q", svc.last.AccessMode)
	}
	// accounting shares the connection
	acct := radiustransport.New(radiustransport.CodeAccountingRequest, []byte(RadSecSecret))
	_ = rfc2866.AcctStatusType_Set(acct, rfc2866.AcctStatusType_Value_Start)
	_ = rfc2866.AcctSessionID_SetString(acct, "a1")
	if r := sendRecv(t, c, acct); r.Code != radiustransport.CodeAccountingResponse {
		t.Fatalf("accounting answer %s", r.Code)
	}
}

func TestRadSecRefusesAClientWithoutACertificateFromTheClientCA(t *testing.T) {
	p, _, rogue := newPKI(t)
	rs, _ := startRadSec(t, acceptService(), p)
	c, err := dialRadSec(t, rs.Addr(), p.caPEM, rogue)
	if err == nil {
		// TLS 1.3: the handshake completes client side; the server's alert shows on the first read.
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		_, err = io.ReadAll(c)
		c.Close()
		if err == nil {
			t.Fatal("a client certificate from another CA was accepted")
		}
	}
}

func TestRadSecDisconnectGoesDownTheAPsConnection(t *testing.T) {
	p, good, _ := newPKI(t)
	rs, _ := startRadSec(t, acceptService(), p)
	c, err := dialRadSec(t, rs.Addr(), p.caPEM, good)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// the AP identifies itself (NAS-IP-Address behind NAT) with its first request
	acct := radiustransport.New(radiustransport.CodeAccountingRequest, []byte(RadSecSecret))
	_ = rfc2866.AcctStatusType_Set(acct, rfc2866.AcctStatusType_Value_InterimUpdate)
	_ = rfc2865.NASIPAddress_Set(acct, net.ParseIP("10.10.9.9"))
	_ = sendRecv(t, c, acct)
	if !rs.Has("10.10.9.9") {
		t.Fatal("RadSec connection not found under its NAS-IP-Address")
	}
	go func() { // the AP side answers the Disconnect-Request with an ACK
		pkt, err := readRadiusPacket(c)
		if err != nil || pkt.Code != radiustransport.CodeDisconnectRequest {
			return
		}
		b, _ := pkt.Response(radiustransport.CodeDisconnectACK).Encode()
		_, _ = c.Write(b)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	resp, err := rs.Exchange(ctx, "10.10.9.9", radiustransport.New(radiustransport.CodeDisconnectRequest, []byte(RadSecSecret)))
	if err != nil || resp.Code != radiustransport.CodeDisconnectACK {
		t.Fatalf("resp=%v err=%v", resp, err)
	}
}
