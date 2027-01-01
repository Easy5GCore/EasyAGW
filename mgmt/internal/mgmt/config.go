// Package mgmt is the EasyAGW management API: the daemon easyagw-api.
// It is owned by one EasyManager (the same owner claim the packet core, EasyIMS and the ePDG use, EasyCore-HA's
// ownerclaim) and drives the kit's own scripts (deploy/*.sh) as serialised, audited jobs. It wraps the gateway
// daemon's loopback admin API. It has no web UI and no users: the owner token is the only credential, and the
// one-use owner code is made on the node by root.
//
// The structure, the envelopes and the error shapes follow Easy5GCore/EasyCore-ePDG mgmt (same owner), so that
// EasyManager's client code for the ePDG's API works here unchanged.
package mgmt

import (
	"os"
	"path/filepath"
	"time"
)

// Version is set at build time (-ldflags -X).
var Version = "dev"

// Config is where the daemon finds the kit and keeps its state. The zero value of each field takes the default
// (Defaults).
type Config struct {
	Listen string // management address and port ("192.0.2.101:8443")
	Kit    string // the checkout of EasyAGW whose deploy/*.sh are run
	Etc    string // /etc/easyagw-api: owner.json, offer.json, tls
	State  string // /var/lib/easyagw-api: jobs, settings bases, pending revert, backups scratch
	Prefix string // /opt/easyagw (the kit's .base copies)
	Site   string // /etc/easyagw-kit/site.env
	// Config is the daemon's config file; Token its admin token file. AdminBase is the daemon's admin API base URL
	// (empty: derived from the config's admin.listen_addr, default http://127.0.0.1:8085).
	Config    string
	Token     string
	AdminBase string
	// KitState is the kit's state directory (/var/lib/easyagw-kit): the builds, the previous build, current.info.
	KitState string
	// RoleFile is the HA role file the daemon polls (default /run/easyagw/role); Bin the installed daemon binary.
	RoleFile string
	Bin      string
	// NodeExporter is the URL of the host's node-exporter (default http://127.0.0.1:9100/metrics); tests point it at a stub.
	NodeExporter string
	AuditLog     string // /var/log/easyagw/api-audit.jsonl
	// ConfirmWindow is how long a network change waits for a confirm.
	ConfirmWindow time.Duration
	// LocalSock is the root-only unix socket that makes owner codes (default /run/easyagw-api/local.sock).
	LocalSock string
	// Preseed is the owner preseed the manager put in the node's seed (default <Etc>/owner-preseed.json), and
	// PreseedExtra the copies of it to shred with it (cloud-init's user data).
	Preseed      string
	PreseedExtra []string
	// HostRoot is put in front of every live path the API reads or writes outside its own directories (tests).
	HostRoot string
	Now      func() time.Time
}

// Defaults fills what is empty.
func (c Config) Defaults() Config {
	d := func(p *string, v string) {
		if *p == "" {
			*p = v
		}
	}
	d(&c.Etc, "/etc/easyagw-api")
	d(&c.State, "/var/lib/easyagw-api")
	d(&c.Prefix, "/opt/easyagw")
	d(&c.Site, "/etc/easyagw-kit/site.env")
	d(&c.Config, "/etc/easyagw/config.yaml")
	d(&c.Token, "/etc/easyagw/admin.token")
	d(&c.KitState, "/var/lib/easyagw-kit")
	d(&c.RoleFile, "/run/easyagw/role")
	d(&c.Bin, "/usr/local/bin/easyagw")
	d(&c.NodeExporter, "http://127.0.0.1:9100/metrics")
	d(&c.AuditLog, "/var/log/easyagw/api-audit.jsonl")
	d(&c.LocalSock, "/run/easyagw-api/local.sock")
	d(&c.Preseed, filepath.Join(c.Etc, "owner-preseed.json"))
	if c.PreseedExtra == nil {
		c.PreseedExtra = []string{"/var/lib/cloud/instance/user-data.txt*", "/var/lib/cloud/instances/*/user-data.txt*"}
	}
	if c.ConfirmWindow == 0 {
		c.ConfirmWindow = 120 * time.Second
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	return c
}

func (c Config) deploy(script string) string { return filepath.Join(c.Kit, "deploy", script) }
func (c Config) ownerFile() string           { return filepath.Join(c.Etc, "owner.json") }
func (c Config) authFile() string            { return filepath.Join(c.Etc, "auth.json") }
func (c Config) clusterSourceFile() string   { return filepath.Join(c.Etc, "cluster-source.json") }
func (c Config) offerFile() string           { return filepath.Join(c.Etc, "offer.json") }
func (c Config) certFile() string            { return filepath.Join(c.Etc, "tls", "api.crt") }
func (c Config) keyFile() string             { return filepath.Join(c.Etc, "tls", "api.key") }

// writeFile writes atomically with the mode.
func writeFile(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// orStr is a, or b when a is empty.
func orStr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// root puts HostRoot in front of a live path.
func (c Config) root(p string) string { return filepath.Join(c.HostRoot, p) }
