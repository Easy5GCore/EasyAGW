package pgw

import (
	"log/slog"
	"net"
	"testing"

	"github.com/vectorcore/twag/internal/config"
)

func TestNewClientCreatesGTPClient(t *testing.T) {
	client, err := NewClient(config.GTPConfig{
		LocalGTPCIP:     "127.0.0.1",
		LocalGTPCPort:   freeUDPPort(t),
		RemotePGWGTPCIP: "127.0.0.1",
	}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("NewClient() error = %v", err)
	}
	if client.Type() != ModeGTP {
		t.Fatalf("client type = %q", client.Type())
	}
	if closer, ok := client.(*GTPClient); ok {
		t.Cleanup(func() { _ = closer.Close() })
	}
}

// freeUDPPort asks the kernel for an unused UDP port on loopback, so the test
// does not collide with a GTP-C listener (2123) that runs on the host.
func freeUDPPort(t *testing.T) int {
	t.Helper()
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).Port
}
