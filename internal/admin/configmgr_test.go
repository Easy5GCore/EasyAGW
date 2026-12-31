package admin

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/vectorcore/twag/internal/config"
)

// A config directory the daemon cannot write to (the kit once made /etc/easyagw root-only when the site file lived
// there) must fail the apply with the reason, change nothing live, and leave the file as it was.
func TestApplyReportsAnUnwritableConfigDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes into a read-only directory")
	}
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(testCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	applied := 0
	m := NewConfigManager(cfgPath, loaded, func(*config.Config) error { applied++; return nil })
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	p, err := m.Apply([]byte(testCfg))
	if err == nil {
		t.Fatal("apply into a read-only directory succeeded")
	}
	if p.Applied || p.Error == "" {
		t.Fatalf("plan %+v: want applied=false and the reason in error", p)
	}
	if applied != 0 {
		t.Fatalf("live keys applied %d times after a failed write", applied)
	}
}
