package mgmt

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/Easy5GCore/EasyAGW/mgmt/internal/hapair"
	_ "github.com/Easy5GCore/EasyAGW/mgmt/internal/haprod" // names the shared HA module (EasyCore-HA) for EasyAGW
	"github.com/Easy5GCore/EasyCore-HA/hanode"
)

// newHAEnv builds the pairing engine's environment for this host. EasyAGW is
// DB-less, so the data side is a no-op and there is no network model to check
// (the addressing is fixed: the single floating TWAG_IP/32 over OSPF, always
// pairable). Everything else (local addresses, the controller's status over
// the control socket, the peer's role over HTTP) comes from NewEnv's defaults.
func newHAEnv(out io.Writer, dry bool) *hapair.Env {
	env := hapair.NewEnv(out, dry,
		func(hanode.Node) hapair.DataSetup { return noDB{} },
		&fileKEK{path: filepath.Join(filepath.Dir(hanode.Path), "ha", "kek")}, // /etc/easyagw/ha/kek
	)
	env.Model = nil
	return env
}

// noDB is the database side of a DB-less product: every step is a no-op. The
// file sync the standby needs is the controller's (filedata), not this.
type noDB struct{}

func (noDB) EnsureSecrets(context.Context) error   { return nil }
func (noDB) Install(context.Context) (bool, error) { return false, nil }
func (noDB) ProvisionUsers(context.Context) error  { return nil }
func (noDB) Promote(context.Context, bool) error   { return nil }
func (noDB) Release(context.Context) error          { return nil }

// fileKEK stores the key-encryption key as 64 hex characters in a root-only
// file, generating one on first read. EasyAGW has no replicated secret store,
// so the KEK only rides in the pair bundle to keep the shared machinery happy;
// both nodes end up with the same value through the bundle.
type fileKEK struct {
	path string
	mu   sync.Mutex
}

func (f *fileKEK) Read(context.Context) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if b, err := os.ReadFile(f.path); err == nil {
		if k, err := hex.DecodeString(strings.TrimSpace(string(b))); err == nil && len(k) == 32 {
			return k, nil
		}
	}
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	if err := f.write(k); err != nil {
		return nil, err
	}
	return k, nil
}

func (f *fileKEK) Write(_ context.Context, kek []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.write(kek)
}

func (f *fileKEK) write(kek []byte) error {
	if err := os.MkdirAll(filepath.Dir(f.path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(f.path, []byte(hex.EncodeToString(kek)+"\n"), 0o600)
}
