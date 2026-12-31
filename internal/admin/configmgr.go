package admin

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/vectorcore/twag/internal/config"
)

// ApplyLiveFunc applies the live keys of a new configuration to the running daemon.
type ApplyLiveFunc func(*config.Config) error

// ConfigManager owns the config file: it validates candidate documents,
// classifies changes as live or site (restart required), writes the file
// atomically and applies live keys.
type ConfigManager struct {
	path      string
	applyLive ApplyLiveFunc

	mu     sync.Mutex
	loaded *config.Config // what the process started with (site keys in force)
	file   *config.Config // latest valid file content
}

// NewConfigManager wraps the loaded configuration. applyLive may be nil.
func NewConfigManager(path string, loaded *config.Config, applyLive ApplyLiveFunc) *ConfigManager {
	return &ConfigManager{path: path, loaded: loaded, file: loaded, applyLive: applyLive}
}

// Path is the config file path.
func (m *ConfigManager) Path() string { return m.path }

// Raw returns the config file content.
func (m *ConfigManager) Raw() ([]byte, error) { return os.ReadFile(m.path) }

// Plan is the result of validating or applying a candidate configuration.
type Plan struct {
	Valid           bool     `json:"valid"`
	Error           string   `json:"error,omitempty"`
	Warnings        []string `json:"warnings,omitempty"`
	Live            []string `json:"live"`
	RestartRequired []string `json:"restart_required"`
	Applied         bool     `json:"applied"`
}

func (m *ConfigManager) plan(yamlDoc []byte) (*config.Config, Plan) {
	cand, err := config.Parse(yamlDoc)
	if err != nil {
		return nil, Plan{Error: err.Error(), Live: []string{}, RestartRequired: []string{}}
	}
	cand.Admin.ConfigPath = m.path
	m.mu.Lock()
	current := m.file
	m.mu.Unlock()
	ch, err := config.Diff(current, cand)
	if err != nil {
		return nil, Plan{Error: err.Error(), Live: []string{}, RestartRequired: []string{}}
	}
	// restart_required is reported relative to the running process, not the file.
	m.mu.Lock()
	run, derr := config.Diff(m.loaded, cand)
	m.mu.Unlock()
	if derr == nil {
		ch.RestartRequired = run.RestartRequired
	}
	return cand, Plan{Valid: true, Warnings: cand.Warnings, Live: nonNil(ch.Live), RestartRequired: nonNil(ch.RestartRequired)}
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// Validate checks a candidate document without changing anything.
func (m *ConfigManager) Validate(yamlDoc []byte) Plan {
	_, p := m.plan(yamlDoc)
	return p
}

// Apply validates, writes the file (keeping <file>.bak) and applies live keys.
// Site keys are written but need a restart; they are listed in the plan.
func (m *ConfigManager) Apply(yamlDoc []byte) (Plan, error) {
	cand, p := m.plan(yamlDoc)
	if !p.Valid {
		return p, fmt.Errorf("invalid configuration: %s", p.Error)
	}
	if err := m.writeFile(yamlDoc); err != nil {
		// The caller sees why nothing was applied (the live keys are untouched).
		p.Error = err.Error()
		return p, err
	}
	return m.commit(cand, p)
}

// Reload re-reads the file from disk (SIGHUP) and applies live keys.
func (m *ConfigManager) Reload() (Plan, error) {
	b, err := os.ReadFile(m.path)
	if err != nil {
		return Plan{Error: err.Error()}, err
	}
	cand, p := m.plan(b)
	if !p.Valid {
		return p, fmt.Errorf("invalid configuration: %s", p.Error)
	}
	return m.commit(cand, p)
}

func (m *ConfigManager) commit(cand *config.Config, p Plan) (Plan, error) {
	if m.applyLive != nil {
		if err := m.applyLive(cand); err != nil {
			p.Error = err.Error()
			return p, fmt.Errorf("apply live keys: %w", err)
		}
	}
	m.mu.Lock()
	m.file = cand
	m.mu.Unlock()
	p.Applied = true
	return p, nil
}

// PendingRestart lists site keys that differ between the running process and the file.
func (m *ConfigManager) PendingRestart() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	ch, err := config.Diff(m.loaded, m.file)
	if err != nil {
		return []string{}
	}
	return nonNil(ch.RestartRequired)
}

// Current returns the latest valid file configuration.
func (m *ConfigManager) Current() *config.Config {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.file
}

func (m *ConfigManager) writeFile(doc []byte) error {
	if old, err := os.ReadFile(m.path); err == nil {
		if err := os.WriteFile(m.path+".bak", old, 0o600); err != nil {
			return fmt.Errorf("write backup: %w", err)
		}
	}
	dir := filepath.Dir(m.path)
	tmp, err := os.CreateTemp(dir, ".config-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	mode := os.FileMode(0o600)
	if st, err := os.Stat(m.path); err == nil {
		mode = st.Mode().Perm()
	}
	if _, err := tmp.Write(doc); err != nil {
		_ = tmp.Close()
		_ = os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Chmod(name, mode); err != nil {
		_ = os.Remove(name)
		return err
	}
	return os.Rename(name, m.path)
}
