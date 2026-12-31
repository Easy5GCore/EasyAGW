package ha

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/vectorcore/twag/internal/config"
)

func TestInitialRoleAndInvalidFallsBackToActive(t *testing.T) {
	if got := New("standby", "", nil).Role(); got != config.RoleStandby {
		t.Fatalf("role = %s", got)
	}
	if got := New("bogus", "", nil).Role(); got != config.RoleActive {
		t.Fatalf("role = %s", got)
	}
}

func TestRoleFileWinsOverInitialAndPollApplies(t *testing.T) {
	f := filepath.Join(t.TempDir(), "role")
	if err := os.WriteFile(f, []byte("Standby\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	m := New("active", f, nil)
	if m.Role() != config.RoleStandby {
		t.Fatalf("role = %s", m.Role())
	}
	if _, src, _ := m.Info(); src != "file" {
		t.Fatalf("source = %s", src)
	}
	var calls [][2]string
	m.OnChange(func(o, n string) { calls = append(calls, [2]string{o, n}) })
	m.Poll() // no change
	if len(calls) != 0 {
		t.Fatalf("unexpected calls %v", calls)
	}
	_ = os.WriteFile(f, []byte("active"), 0o644)
	m.Poll()
	if m.Role() != config.RoleActive || len(calls) != 1 || calls[0] != [2]string{"standby", "active"} {
		t.Fatalf("role=%s calls=%v", m.Role(), calls)
	}
	_ = os.WriteFile(f, []byte("garbage"), 0o644)
	m.Poll()
	if m.Role() != config.RoleActive || len(calls) != 1 {
		t.Fatal("invalid file content must be ignored")
	}
}

func TestSetWritesRoleFileAndNotifies(t *testing.T) {
	f := filepath.Join(t.TempDir(), "sub", "role")
	m := New("active", f, nil)
	n := 0
	m.OnChange(func(o, nw string) { n++ })
	if err := m.Set("standby", "api"); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(f)
	if string(b) != "standby\n" || n != 1 {
		t.Fatalf("file=%q calls=%d", b, n)
	}
	if err := m.Set("standby", "api"); err != nil || n != 1 {
		t.Fatalf("idempotent set: err=%v calls=%d", err, n)
	}
	if err := m.Set("primary", "api"); err == nil {
		t.Fatal("invalid role must fail")
	}
}
