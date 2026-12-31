package diameter

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/vectorcore/twag/internal/config"
)

func TestSTaClientSendsSTRForAnAuthOnlySession(t *testing.T) {
	addr, captured, done := startCapturingSTaAAA(t, 2001) // the fake answers whatever request comes first with 2001
	client := NewSTaClient(testSTaConfig(addr), slog.New(slog.DiscardHandler))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := client.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer client.Stop() //nolint:errcheck
	var _ STaTerminator = client
	tctx, tcancel := context.WithTimeout(ctx, 3*time.Second)
	defer tcancel()
	if err := client.TerminateSession(tctx, "twag.epc.example;123;4", "001010000000001"); err != nil {
		t.Fatalf("TerminateSession: %v", err)
	}
	select {
	case str := <-captured:
		if str.CommandCode != commandSTR || !str.isRequest() || str.AppID != config.STaAuthApplicationID {
			t.Fatalf("header command=%d request=%t app=%d", str.CommandCode, str.isRequest(), str.AppID)
		}
		assertAVPString(t, str.AVPs, avpSessionID, 0, "twag.epc.example;123;4")
		assertAVPString(t, str.AVPs, avpUserName, 0, "001010000000001")
		assertAVPString(t, str.AVPs, avpOriginHost, 0, "twag.epc.example")
		assertAVPString(t, str.AVPs, avpDestinationRealm, 0, "ims.example")
		assertAVPUint32(t, str.AVPs, avpTerminationCause, 0, diameterLogout)
		assertAVPUint32(t, str.AVPs, avpAuthApplicationID, 0, config.STaAuthApplicationID)
	case <-time.After(2 * time.Second):
		t.Fatal("no STR reached the AAA")
	}
	<-done
}

func TestSTaClientSTRTreatsUnknownSessionAsDone(t *testing.T) {
	addr, _, done := startCapturingSTaAAA(t, 5002) // DIAMETER_UNKNOWN_SESSION_ID
	client := NewSTaClient(testSTaConfig(addr), slog.New(slog.DiscardHandler))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := client.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer client.Stop() //nolint:errcheck
	tctx, tcancel := context.WithTimeout(ctx, 3*time.Second)
	defer tcancel()
	if err := client.TerminateSession(tctx, "s;1", "001010000000001"); err != nil {
		t.Fatalf("an STA with 5002 (session already gone at the AAA) is not an error: %v", err)
	}
	<-done
	if err := client.TerminateSession(tctx, "", "x"); err == nil {
		t.Fatal("empty session id accepted")
	}
}
