// easyagw-api is the EasyAGW gateway's management API (see internal/mgmt).
//
//	easyagw-api serve [-listen ADDR:PORT] [-kit DIR]   run the API (the systemd service)
//	easyagw-api owner-code [-json]                      make the one-use owner code (root, 1 h); -json: code, expires, address, fingerprint
//	easyagw-api owner-show                              who owns this node
//	easyagw-api owner-release                           take the node back (root, audited)
//	easyagw-api fingerprint                             the API certificate's SHA-256 fingerprint
//	easyagw-api yaml-live merge RENDERED INSTALLED      the rendered config with the daemon's live keys of the installed one (install.sh)
//	easyagw-api yaml-live strip FILE                    a config without the live keys (install.sh)
//	easyagw-api version
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Easy5GCore/EasyAGW/mgmt/internal/mgmt"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: easyagw-api serve|owner-code|owner-show|owner-release|fingerprint|yaml-live|version")
		os.Exit(2)
	}
	cmd := os.Args[1]
	if cmd == "version" {
		fmt.Println(mgmt.Version)
		return
	}
	if cmd == "yaml-live" {
		yamlLive(os.Args[2:])
		return
	}
	if cmd == "ha" {
		if err := haRun(os.Args[2:]); err != nil {
			fatal(err.Error())
		}
		return
	}
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	var cfg mgmt.Config
	env := installedEnv(envFile)
	fs.StringVar(&cfg.Listen, "listen", env("EASYAGW_API_LISTEN"), "management address and port (192.0.2.101:8443)")
	fs.StringVar(&cfg.Kit, "kit", env("EASYAGW_KIT"), "the EasyAGW checkout")
	fs.StringVar(&cfg.Etc, "etc", "", "state directory of the owner record (default /etc/easyagw-api)")
	fs.StringVar(&cfg.Site, "site", "", "the site file (default /etc/easyagw-kit/site.env)")
	fs.StringVar(&cfg.LocalSock, "socket", "", "the root socket (default /run/easyagw-api/local.sock)")
	asJSON := fs.Bool("json", false, "owner-code: print the code, its expiry, the node's address and its certificate fingerprint as JSON")
	_ = fs.Parse(os.Args[2:])
	s := mgmt.New(cfg, nil, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	switch cmd {
	case "serve":
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if cfg.Listen == "" || cfg.Kit == "" {
			fatal("serve needs -listen and -kit (or EASYAGW_API_LISTEN and EASYAGW_KIT)")
		}
		if err := s.Serve(ctx); err != nil {
			fatal(err.Error())
		}
	case "owner-code":
		if os.Geteuid() != 0 {
			fatal("run as root")
		}
		ci, err := ownerCode(s, cfg)
		if err != nil {
			fatal(err.Error())
		}
		if *asJSON {
			b, _ := json.Marshal(ci)
			fmt.Println(string(b))
			return
		}
		fmt.Printf("%s\n\nOne use, valid until %s. Give it to EasyManager (Cluster, Adopt and Own, TWAG).\n", ci.Code, ci.Expires.Local().Format("2006-01-02 15:04:05 MST"))
	case "owner-show":
		fmt.Println(s.OwnerSummary())
	case "owner-release":
		if os.Geteuid() != 0 {
			fatal("run as root")
		}
		if err := s.ReleaseOwner("root (easyagw-api owner-release)"); err != nil {
			fatal(err.Error())
		}
		fmt.Println("released: the kit's scripts are free again")
	case "fingerprint":
		fp, err := s.Fingerprint()
		if err != nil {
			fatal(err.Error())
		}
		fmt.Println(fp)
	default:
		fatal("unknown command " + cmd)
	}
}

// yamlLive is the helper install.sh calls to keep the daemon's own config keys over a re-render.
func yamlLive(args []string) {
	switch {
	case len(args) == 3 && args[0] == "merge":
		r, err1 := os.ReadFile(args[1])
		i, err2 := os.ReadFile(args[2])
		if err := errors.Join(err1, err2); err != nil {
			fatal(err.Error())
		}
		out, err := mgmt.LiveMerge(r, i)
		if err != nil {
			fatal(err.Error())
		}
		_, _ = os.Stdout.Write(out)
	case len(args) == 2 && args[0] == "strip":
		b, err := os.ReadFile(args[1])
		if err != nil {
			fatal(err.Error())
		}
		out, err := mgmt.LiveStrip(b)
		if err != nil {
			fatal(err.Error())
		}
		_, _ = os.Stdout.Write(out)
	default:
		fatal("usage: yaml-live merge RENDERED INSTALLED | yaml-live strip FILE")
	}
}

// ownerCode asks the running API through the root socket (one writer of the offer), and makes the code itself when
// the API is not running.
func ownerCode(s *mgmt.Server, cfg mgmt.Config) (mgmt.CodeInfo, error) {
	sock := cfg.LocalSock
	if sock == "" {
		sock = mgmt.Config{}.Defaults().LocalSock
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	ci, err := mgmt.LocalOwnerCode(ctx, sock)
	if err == nil || errors.Is(err, mgmt.ErrOwnedAlready) {
		return ci, err
	}
	return s.MakeCodeInfo()
}

func fatal(m string) { fmt.Fprintln(os.Stderr, "easyagw-api:", m); os.Exit(1) }

// envFile is the environment deploy/api.sh writes for the service.
var envFile = "/etc/easyagw-api/api.env"

// installedEnv returns a lookup that prefers the process environment and falls back to the installed api.env, so the
// root commands run by hand (owner-code, owner-show, owner-release, fingerprint) know the listen address and kit the
// service uses without repeating them as flags.
func installedEnv(path string) func(string) string {
	file := map[string]string{}
	if f, err := os.Open(path); err == nil {
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			file[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	return func(key string) string {
		if v := os.Getenv(key); v != "" {
			return v
		}
		return file[key]
	}
}
