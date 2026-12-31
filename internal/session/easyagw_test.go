package session

import (
	"log/slog"
	"net"
	"testing"
)

func TestSetPCOStoresListsAndClonesThem(t *testing.T) {
	m := NewManager(slog.New(slog.DiscardHandler))
	s := m.Create(CreateInput{IMSI: "001010000000001", SSID: "IMS-WiFi", WiFiMode: "native_ims"})
	if s.SSID != "IMS-WiFi" || s.WiFiMode != "native_ims" {
		t.Fatalf("create: %+v", s)
	}
	got, err := m.SetPCO(s.ID, []net.IP{net.ParseIP("10.10.1.5"), nil, net.ParseIP("10.10.1.6")}, []net.IP{net.ParseIP("10.10.0.53")})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.PCSCF) != 2 || got.PCSCF[1] != "10.10.1.6" || len(got.PCODNS) != 1 {
		t.Fatalf("pco = %v / %v", got.PCSCF, got.PCODNS)
	}
	got.PCSCF[0] = "mutated"
	again, _ := m.Get(s.ID)
	if again.PCSCF[0] != "10.10.1.5" {
		t.Fatal("returned session shares the PCSCF slice with the store")
	}
	if _, err := m.SetPCO("nope", nil, nil); err == nil {
		t.Fatal("unknown session must fail")
	}
}
