package radius

import (
	"context"
	"log/slog"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/vectorcore/twag/internal/config"
	"github.com/vectorcore/twag/internal/metrics"
	"github.com/vectorcore/twag/internal/session"
	radiustransport "layeh.com/radius"
	"layeh.com/radius/rfc2865"
)

// startFakeNAS answers Disconnect-Requests on 127.0.0.1 with the given code and
// reports the secret-verified request it saw.
func startFakeNAS(t *testing.T, secret string, reply radiustransport.Code) (int, <-chan *radiustransport.Packet) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	seen := make(chan *radiustransport.Packet, 4)
	srv := &radiustransport.PacketServer{
		SecretSource: radiustransport.StaticSecretSource([]byte(secret)),
		Handler: radiustransport.HandlerFunc(func(w radiustransport.ResponseWriter, r *radiustransport.Request) {
			seen <- r.Packet
			_ = w.Write(r.Response(reply))
		}),
	}
	go func() { _ = srv.Serve(pc) }()
	t.Cleanup(func() { _ = srv.Shutdown(context.Background()) })
	return pc.LocalAddr().(*net.UDPAddr).Port, seen
}

func testTombstone() *session.RecoveryTombstone {
	mac, _ := net.ParseMAC("aa:bb:cc:dd:ee:01")
	return &session.RecoveryTombstone{MAC: mac, IMSI: "001010000000001", NASIP: "127.0.0.1", OldSessionID: "s1", CalledStationID: "AA-BB-CC-00-00-01:Hotspot"}
}

func TestDisconnectUsesPerNASSecretAndCountsAck(t *testing.T) {
	port, seen := startFakeNAS(t, "ap-secret", radiustransport.CodeDisconnectACK)
	d := NewDynamicAuthorizer(config.RadiusDisconnectConfig{Enabled: false, NASPort: port, Secret: "wrong-global", TimeoutSeconds: 1, Retries: 0}, slog.New(slog.DiscardHandler))
	d.SetSecretResolver(func(ip net.IP) string {
		if ip.Equal(net.ParseIP("127.0.0.1")) {
			return "ap-secret"
		}
		return ""
	})
	before := metrics.Default.Value("easyagw_dm_total", "disconnect", "ack")
	// recovery-driven DisconnectOrCoA honours enabled=false; the operator Disconnect does not
	if err := d.DisconnectOrCoA(context.Background(), testTombstone()); err == nil {
		t.Fatal("DisconnectOrCoA must refuse when disabled")
	}
	if err := d.Disconnect(context.Background(), testTombstone()); err != nil {
		t.Fatalf("Disconnect: %v", err)
	}
	select {
	case p := <-seen:
		if rfc2865.CalledStationID_GetString(p) != "AA-BB-CC-00-00-01:Hotspot" || rfc2865.UserName_GetString(p) != "001010000000001" {
			t.Fatalf("DM attributes: %v", p)
		}
	case <-time.After(time.Second):
		t.Fatal("NAS saw no request")
	}
	if metrics.Default.Value("easyagw_dm_total", "disconnect", "ack") != before+1 {
		t.Fatal("ack not counted")
	}
}

func TestDisconnectNakAndTimeoutCounted(t *testing.T) {
	port, _ := startFakeNAS(t, "s", radiustransport.CodeDisconnectNAK)
	d := NewDynamicAuthorizer(config.RadiusDisconnectConfig{NASPort: port, Secret: "s", TimeoutSeconds: 1}, slog.New(slog.DiscardHandler))
	nak := metrics.Default.Value("easyagw_dm_total", "disconnect", "nak")
	if err := d.Disconnect(context.Background(), testTombstone()); err == nil {
		t.Fatal("NAK must be an error")
	}
	if metrics.Default.Value("easyagw_dm_total", "disconnect", "nak") != nak+1 {
		t.Fatal("nak not counted")
	}
	// nobody listening: timeout (UDP, short deadline)
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	dead := pc.LocalAddr().(*net.UDPAddr).Port
	defer pc.Close() //nolint:errcheck
	d2 := NewDynamicAuthorizer(config.RadiusDisconnectConfig{NASPort: dead, Secret: "s", TimeoutSeconds: 1}, slog.New(slog.DiscardHandler))
	to := metrics.Default.Value("easyagw_dm_total", "disconnect", "timeout")
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	if err := d2.Disconnect(ctx, testTombstone()); err == nil {
		t.Fatal("expected timeout")
	}
	if metrics.Default.Value("easyagw_dm_total", "disconnect", "timeout") != to+1 {
		t.Fatalf("timeout not counted (port %s)", strconv.Itoa(dead))
	}
}

func TestDisconnectWithoutNASAddress(t *testing.T) {
	d := NewDynamicAuthorizer(config.RadiusDisconnectConfig{NASPort: 3799, Secret: "s"}, slog.New(slog.DiscardHandler))
	tomb := testTombstone()
	tomb.NASIP = ""
	if err := d.Disconnect(context.Background(), tomb); err == nil {
		t.Fatal("no NAS address must fail")
	}
	if err := d.Disconnect(context.Background(), nil); err == nil {
		t.Fatal("nil tombstone must fail")
	}
}
