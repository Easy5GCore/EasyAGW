// Package ha holds the active/standby role of this node. The role comes from
// a role file (written by the HA controller), the admin API, or the configured
// initial role. Role changes are delivered to one callback, serially.
package ha

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/vectorcore/twag/internal/config"
	"github.com/vectorcore/twag/internal/events"
	"github.com/vectorcore/twag/internal/metrics"
)

// ChangeFunc is called after the role changed (old != new). It must be idempotent.
type ChangeFunc func(oldRole, newRole string)

// Manager tracks the node role.
type Manager struct {
	mu       sync.Mutex
	role     string
	source   string
	since    time.Time
	roleFile string
	onChange ChangeFunc
	log      *slog.Logger
}

// ValidRole reports whether r is active or standby.
func ValidRole(r string) bool { return r == config.RoleActive || r == config.RoleStandby }

// New builds a manager. The role file, when present and valid, wins over initial.
func New(initial, roleFile string, log *slog.Logger) *Manager {
	m := &Manager{role: initial, source: "initial", since: time.Now().UTC(), roleFile: roleFile, log: log}
	if !ValidRole(m.role) {
		m.role = config.RoleActive
	}
	if r, ok := m.readFile(); ok {
		m.role, m.source = r, "file"
	}
	m.publish()
	return m
}

// OnChange installs the change callback (call before Run).
func (m *Manager) OnChange(fn ChangeFunc) {
	m.mu.Lock()
	m.onChange = fn
	m.mu.Unlock()
}

// Role returns the current role.
func (m *Manager) Role() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.role
}

// Info returns role, where it came from, and since when.
func (m *Manager) Info() (role, source string, since time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.role, m.source, m.since
}

func (m *Manager) readFile() (string, bool) {
	if m.roleFile == "" {
		return "", false
	}
	b, err := os.ReadFile(m.roleFile)
	if err != nil {
		return "", false
	}
	r := strings.ToLower(strings.TrimSpace(string(b)))
	if !ValidRole(r) {
		if m.log != nil {
			m.log.Warn("ignoring invalid role file content", "file", m.roleFile)
		}
		return "", false
	}
	return r, true
}

func (m *Manager) publish() {
	for _, r := range []string{config.RoleActive, config.RoleStandby} {
		v := 0.0
		if r == m.role {
			v = 1
		}
		metrics.HARole.Set(v, r)
	}
}

// Set changes the role (admin API / controller call). When a role file is
// configured it is rewritten atomically so the file and the daemon agree.
func (m *Manager) Set(role, source string) error {
	role = strings.ToLower(strings.TrimSpace(role))
	if !ValidRole(role) {
		return fmt.Errorf("role must be active or standby")
	}
	if m.roleFile != "" {
		if err := writeAtomic(m.roleFile, []byte(role+"\n")); err != nil {
			return fmt.Errorf("write role file: %w", err)
		}
	}
	m.apply(role, source)
	return nil
}

func (m *Manager) apply(role, source string) {
	m.mu.Lock()
	old := m.role
	if old == role {
		m.mu.Unlock()
		return
	}
	m.role, m.source, m.since = role, source, time.Now().UTC()
	fn := m.onChange
	m.publish()
	m.mu.Unlock()
	events.Default.Add(events.Event{Type: events.TypeHA, Result: role, Detail: fmt.Sprintf("role %s -> %s (%s)", old, role, source)})
	if m.log != nil {
		m.log.Info("HA role changed", "old", old, "new", role, "source", source)
	}
	if fn != nil {
		fn(old, role)
	}
}

// Poll checks the role file once and applies a change.
func (m *Manager) Poll() {
	if r, ok := m.readFile(); ok {
		m.apply(r, "file")
	}
}

// Run polls the role file until ctx is done.
func (m *Manager) Run(ctx context.Context, every time.Duration) {
	if m.roleFile == "" {
		return
	}
	if every <= 0 {
		every = time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.Poll()
		}
	}
}

func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".role-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Chmod(name, 0o644); err != nil {
		_ = os.Remove(name)
		return err
	}
	return os.Rename(name, path)
}
