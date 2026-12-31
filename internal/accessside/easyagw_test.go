package accessside

import (
	"bytes"
	"log/slog"
	"net"
	"testing"

	"github.com/vectorcore/twag/internal/config"
	"github.com/vectorcore/twag/internal/metrics"
	"github.com/vectorcore/twag/internal/session"
)

func TestGratuitousARPFrame(t *testing.T) {
	mac := mustMAC("02:00:00:00:00:01")
	f := buildGratuitousARP(mac, net.ParseIP("10.10.60.1"))
	if len(f) != 42 {
		t.Fatalf("len = %d", len(f))
	}
	if !bytes.Equal(f[0:6], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}) || !bytes.Equal(f[6:12], mac) {
		t.Fatal("ethernet header: broadcast destination and our source")
	}
	if f[12] != 0x08 || f[13] != 0x06 || f[20] != 0 || f[21] != 1 {
		t.Fatalf("ARP request opcode wrong: % x", f[12:22])
	}
	if !bytes.Equal(f[22:28], mac) || net.IP(f[28:32]).String() != "10.10.60.1" {
		t.Fatal("sender hardware/protocol address")
	}
	if !bytes.Equal(f[32:38], make([]byte, 6)) || net.IP(f[38:42]).String() != "10.10.60.1" {
		t.Fatal("gratuitous ARP: target protocol address equals the gateway, target hardware zero")
	}
}

type recordConn struct {
	frames [][]byte
	dsts   []net.HardwareAddr
}

func (r *recordConn) ReadFrame([]byte) (int, error) { return 0, nil }
func (r *recordConn) WriteFrame(f []byte, dst net.HardwareAddr) error {
	r.frames = append(r.frames, append([]byte(nil), f...))
	r.dsts = append(r.dsts, dst)
	return nil
}
func (r *recordConn) Close() error { return nil }

func TestAnnounceGatewaySendsCountFrames(t *testing.T) {
	p := NewARPProxy(config.ARPProxyConfig{Enabled: true, Interface: "eth1", GatewayIP: "10.10.60.1"}, session.NewManager(slog.New(slog.DiscardHandler)), slog.New(slog.DiscardHandler))
	if err := p.AnnounceGateway(1); err == nil {
		t.Fatal("not running must fail")
	}
	rc := &recordConn{}
	p.conn, p.ifaceMAC = rc, mustMAC("02:00:00:00:00:01")
	if err := p.AnnounceGateway(2); err != nil {
		t.Fatal(err)
	}
	if len(rc.frames) != 2 || rc.dsts[0].String() != "ff:ff:ff:ff:ff:ff" {
		t.Fatalf("frames=%d dsts=%v", len(rc.frames), rc.dsts)
	}
	p.cfg.GatewayIP = "bogus"
	if err := p.AnnounceGateway(1); err == nil {
		t.Fatal("bad gateway must fail")
	}
}

func TestManagerAnnounceGatewayDisabledIsNoop(t *testing.T) {
	cfg := config.Default()
	m := New(cfg, session.NewManager(slog.New(slog.DiscardHandler)), slog.New(slog.DiscardHandler))
	if err := m.AnnounceGateway(3); err != nil {
		t.Fatalf("ARP proxy disabled: %v", err)
	}
}

func TestSIPServersOptionEncoding(t *testing.T) {
	got := sipServersOption([]string{"10.10.1.5", "10.10.1.6", "bogus", "2001:db8::1"})
	want := []byte{1, 10, 10, 1, 5, 10, 10, 1, 6}
	if !bytes.Equal(got, want) {
		t.Fatalf("option 120 = % x, want % x", got, want)
	}
	if sipServersOption(nil) != nil || sipServersOption([]string{"2001:db8::1"}) != nil {
		t.Fatal("no IPv4 address means no option")
	}
}

func TestDHCPOption120OnlyWhenEnabledAndPCSCFKnown(t *testing.T) {
	mgr := session.NewManager(slog.New(slog.DiscardHandler))
	s := addActiveSession(t, mgr, "f0:5c:77:e8:72:9e", "100.64.0.204")
	if _, err := mgr.SetPCO(s.ID, []net.IP{net.ParseIP("10.10.1.5")}, []net.IP{net.ParseIP("10.10.0.53")}); err != nil {
		t.Fatal(err)
	}
	srv := testDHCPServer(mgr)
	discover := func() map[byte][]byte {
		reply := srv.HandleFrame(testDHCPClientFrame(t, dhcpDiscover, 0x2001, "f0:5c:77:e8:72:9e", nil))
		if len(reply) == 0 {
			t.Fatal("expected an offer")
		}
		return replyOptions(t, reply)
	}
	if _, ok := discover()[optSIPServers]; ok {
		t.Fatal("option 120 must be off by default")
	}
	srv.SetPCSCFOption120(true) // live switch
	opts := discover()
	if !bytes.Equal(opts[optSIPServers], []byte{1, 10, 10, 1, 5}) {
		t.Fatalf("option 120 = % x", opts[optSIPServers])
	}
	srv.SetPCSCFOption120(false)
	if _, ok := discover()[optSIPServers]; ok {
		t.Fatal("option 120 must switch off live")
	}
	// a session without P-CSCF gets no option even when enabled
	mgr2 := session.NewManager(slog.New(slog.DiscardHandler))
	addActiveSession(t, mgr2, "f0:5c:77:e8:72:9f", "100.64.0.205")
	srv2 := testDHCPServer(mgr2)
	srv2.SetPCSCFOption120(true)
	reply := srv2.HandleFrame(testDHCPClientFrame(t, dhcpDiscover, 0x2002, "f0:5c:77:e8:72:9f", nil))
	if _, ok := replyOptions(t, reply)[optSIPServers]; ok {
		t.Fatal("no P-CSCF, no option")
	}
}

func TestDHCPCountersAndConfigDefault(t *testing.T) {
	mgr := session.NewManager(slog.New(slog.DiscardHandler))
	addActiveSession(t, mgr, "f0:5c:77:e8:72:9e", "100.64.0.204")
	srv := testDHCPServer(mgr)
	snap := func(k string) float64 { return metrics.Default.Value("easyagw_dhcp_total", k) }
	d0, o0, r0, a0, i0 := snap("discover"), snap("offer"), snap("request"), snap("ack"), snap("ignored")
	srv.HandleFrame(testDHCPClientFrame(t, dhcpDiscover, 1, "f0:5c:77:e8:72:9e", nil))
	srv.HandleFrame(testDHCPClientFrame(t, dhcpRequest, 2, "f0:5c:77:e8:72:9e", net.ParseIP("100.64.0.204")))
	srv.HandleFrame(testDHCPClientFrame(t, dhcpDiscover, 3, "f0:5c:77:aa:bb:cc", nil)) // unauthorized
	if snap("discover") != d0+2 || snap("offer") != o0+1 || snap("request") != r0+1 || snap("ack") != a0+1 || snap("ignored") != i0+1 {
		t.Fatal("DHCP counters")
	}
	n0 := snap("nak")
	srv.HandleFrame(testDHCPClientFrame(t, dhcpRequest, 4, "f0:5c:77:e8:72:9e", net.ParseIP("100.64.0.99")))
	if snap("nak") != n0+1 {
		t.Fatal("nak counter")
	}
	cfg := testDHCPServer(mgr).cfg
	cfg.PCSCFOption120 = true
	if !NewDHCPServer(cfg, mgr, slog.New(slog.DiscardHandler)).pcscf120.Load() {
		t.Fatal("config pcscf_option_120 must set the initial state")
	}
}
