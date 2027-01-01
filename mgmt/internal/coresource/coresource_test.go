package coresource

import "testing"

func TestNormFingerprint(t *testing.T) {
	cases := map[string]string{
		"AB:CD:ef:12":      "abcdef12",
		"  aa:bb  ":        "aabb",
		"3F9A0C51D2E4B876": "3f9a0c51d2e4b876",
		"zz:_-:tt":         "", // non-hex dropped
	}
	for in, want := range cases {
		if got := normFingerprint(in); got != want {
			t.Errorf("normFingerprint(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestWithPort(t *testing.T) {
	cases := map[string]string{
		"198.51.100.70":      "198.51.100.70:8443",
		"198.51.100.70:9443": "198.51.100.70:9443",
		"core.example":       "core.example:8443",
	}
	for in, want := range cases {
		if got := withPort(in); got != want {
			t.Errorf("withPort(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestReady(t *testing.T) {
	if (Config{Addresses: []string{"a"}}).Ready() {
		t.Error("no token should not be ready")
	}
	if (Config{Token: "t"}).Ready() {
		t.Error("no address should not be ready")
	}
	if !(Config{Addresses: []string{"a"}, Token: "t"}).Ready() {
		t.Error("address + token should be ready")
	}
}
