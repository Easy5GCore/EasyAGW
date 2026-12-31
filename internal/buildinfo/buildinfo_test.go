package buildinfo

import (
	"strings"
	"testing"
)

func TestString(t *testing.T) {
	old := Version
	Version = "v9.9.9"
	defer func() { Version = old }()
	s := String()
	for _, want := range []string{"EasyAGW v9.9.9", "commit:", "build_date:", "go:"} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %q in %q", want, s)
		}
	}
	if Get().Version != "v9.9.9" {
		t.Fatal("Get does not reflect Version")
	}
}
