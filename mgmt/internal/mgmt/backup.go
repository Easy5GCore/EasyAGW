package mgmt

// Backups: the node's configuration and state as one age-encrypted (passphrase) tar.gz, downloaded from the API, and the
// restore of such a file. Saved: the site file, the daemon's config, its admin token and GTP restart counter, the kit's
// .base copies (so a hand edit is still known as one), the build record, the API's own files (owner.json with the hash
// of the owner token, api.env, the TLS key and certificate: a restored node keeps its owner and its pin) and the
// settings bases. Not saved: an open owner code or preseed (offer.json, owner-preseed.json), logs, the binaries (the
// restore on a new host builds them from the pinned ref) and the daemon's sessions (in memory by design).

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"filippo.io/age"
)

const maxUpload = 256 << 20

// scryptWork is age's scrypt cost (2^N); tests lower it.
var scryptWork = 18

// backupEntry is one saved file.
type backupEntry struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Mode   uint32 `json:"mode"`
	Size   int    `json:"size"`
	Group  string `json:"group,omitempty"`
}

// backupManifest is manifest.json, the first entry of the archive.
type backupManifest struct {
	Product string            `json:"product"`
	Format  int               `json:"format"`
	Created time.Time         `json:"created"`
	Host    string            `json:"host"`
	Node    string            `json:"node"`
	API     string            `json:"api"`
	Kit     map[string]string `json:"kit,omitempty"`
	Files   []backupEntry     `json:"files"`
}

// backupPaths are the logical paths saved (a directory is saved whole, below it).
func (s *Server) backupPaths() []string {
	return []string{
		s.cfg.Site, s.cfg.Config, s.cfg.Token, "/var/lib/easyagw/restart-counter",
		filepath.Join(s.cfg.Prefix, ".base"),
		filepath.Join(s.cfg.Etc, "owner.json"), filepath.Join(s.cfg.Etc, "api.env"), filepath.Join(s.cfg.Etc, "tls"),
		filepath.Join(s.cfg.KitState, "current.info"),
		filepath.Join(s.cfg.State, "site.env.base"), filepath.Join(s.cfg.State, "site.env.applied"),
	}
}

// restorable says whether a path of a backup may be written back, and where from the look of it it belongs.
func (s *Server) restorable(p string) bool {
	if p != filepath.Clean(p) || !filepath.IsAbs(p) {
		return false
	}
	for _, ok := range s.backupPaths() {
		if p == ok || strings.HasPrefix(p, ok+"/") {
			return true
		}
	}
	return false
}

func (s *Server) collect() ([]backupEntry, map[string][]byte, error) {
	data := map[string][]byte{}
	var entries []backupEntry
	add := func(logical string, st os.FileInfo) error {
		b, err := os.ReadFile(s.cfg.root(logical))
		if err != nil {
			return err
		}
		e := backupEntry{Path: logical, SHA256: sha(b), Mode: uint32(st.Mode().Perm()), Size: len(b)}
		if logical == s.cfg.Config || logical == s.cfg.Token {
			e.Group = "easyagw"
		}
		data[logical] = b
		entries = append(entries, e)
		return nil
	}
	for _, p := range s.backupPaths() {
		real := s.cfg.root(p)
		st, err := os.Stat(real)
		if err != nil {
			continue
		}
		if !st.IsDir() {
			if err := add(p, st); err != nil {
				return nil, nil, err
			}
			continue
		}
		err = filepath.WalkDir(real, func(q string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || !d.Type().IsRegular() {
				return nil
			}
			info, ierr := d.Info()
			if ierr != nil {
				return nil
			}
			logical := strings.TrimPrefix(q, s.cfg.HostRoot)
			return add(logical, info)
		})
		if err != nil {
			return nil, nil, err
		}
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
	return entries, data, nil
}

// makeBackup is the encrypted archive.
func (s *Server) makeBackup(pass string) ([]byte, error) {
	entries, data, err := s.collect()
	if err != nil {
		return nil, err
	}
	site, _ := s.readSite()
	host, _ := os.Hostname()
	man := backupManifest{Product: Spec.Product, Format: 1, Created: s.cfg.Now().UTC(), Host: host, Node: site["NODE_NAME"], API: Version,
		Kit: buildInfo(filepath.Join(s.cfg.root(s.cfg.KitState), "current.info")), Files: entries}
	mb, _ := json.MarshalIndent(man, "", "  ")
	var out bytes.Buffer
	rec, err := age.NewScryptRecipient(pass)
	if err != nil {
		return nil, err
	}
	rec.SetWorkFactor(scryptWork)
	aw, err := age.Encrypt(&out, rec)
	if err != nil {
		return nil, err
	}
	gz := gzip.NewWriter(aw)
	tw := tar.NewWriter(gz)
	put := func(name string, b []byte, mode int64) error {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: mode, Size: int64(len(b)), ModTime: man.Created}); err != nil {
			return err
		}
		_, err := tw.Write(b)
		return err
	}
	if err := put("manifest.json", mb, 0o600); err != nil {
		return nil, err
	}
	for _, e := range entries {
		if err := put(strings.TrimPrefix(e.Path, "/"), data[e.Path], int64(e.Mode)); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	if err := aw.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// backup is POST /backups/full {"passphrase": "..."}: the encrypted file as a download.
func (s *Server) backup(w http.ResponseWriter, r *http.Request, _ *Owner) {
	var in struct {
		Passphrase string `json:"passphrase"`
		// Store keeps the file on the node (GET /backups lists it, GET /backups/{name} downloads it) and answers its
		// description instead of the file.
		Store bool `json:"store"`
	}
	if !s.decode(w, r, &in) {
		return
	}
	if len(in.Passphrase) < 12 {
		s.problem(w, 422, "backup.passphrase", "the passphrase needs at least 12 characters (the backup holds secrets; there is no unencrypted backup)")
		return
	}
	var b []byte
	var err error
	_ = s.jobs.RunSync(func() error { b, err = s.makeBackup(in.Passphrase); return nil })
	if err != nil {
		s.audit.Write(AuditEntry{Action: "backup.full", Result: "failed", Remote: clientIP(r)})
		s.problem(w, 500, "backup.failed", err.Error())
		return
	}
	site, _ := s.readSite()
	name := fmt.Sprintf("easyagw-%s-%s.age", orStr(site["NODE_NAME"], "node"), s.cfg.Now().UTC().Format("20060102-150405"))
	sum := sha256.Sum256(b)
	if in.Store {
		if err := s.storeBackup(name, b); err != nil {
			s.problem(w, 500, "backup.store", err.Error())
			return
		}
		s.audit.Write(AuditEntry{Action: "backup.store", Target: name, Result: "ok", Remote: clientIP(r), Detail: map[string]any{"bytes": len(b)}})
		s.json(w, 201, map[string]any{"name": name, "bytes": len(b), "sha256": hex.EncodeToString(sum[:]), "created": s.cfg.Now().UTC()})
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("X-Backup-SHA256", hex.EncodeToString(sum[:]))
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	s.audit.Write(AuditEntry{Action: "backup.full", Target: name, Result: "ok", Remote: clientIP(r), Detail: map[string]any{"bytes": len(b)}})
	_, _ = w.Write(b)
}

// openBackup decrypts and reads the archive, and checks every checksum against the manifest.
func openBackup(b []byte, pass string) (*backupManifest, map[string][]byte, error) {
	id, err := age.NewScryptIdentity(pass)
	if err != nil {
		return nil, nil, err
	}
	ar, err := age.Decrypt(bytes.NewReader(b), id)
	if err != nil {
		return nil, nil, errors.New("the file cannot be decrypted: wrong passphrase, or not a backup of this API")
	}
	gz, err := gzip.NewReader(ar)
	if err != nil {
		return nil, nil, errors.New("the backup is damaged: " + err.Error())
	}
	tr := tar.NewReader(gz)
	files := map[string][]byte{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, nil, errors.New("the backup is damaged: " + err.Error())
		}
		if h.Size > maxUpload {
			return nil, nil, errors.New("the backup holds a file that is too large")
		}
		b, err := io.ReadAll(io.LimitReader(tr, h.Size+1))
		if err != nil {
			return nil, nil, errors.New("the backup is damaged: " + err.Error())
		}
		files[h.Name] = b
	}
	mb, ok := files["manifest.json"]
	if !ok {
		return nil, nil, errors.New("the backup has no manifest")
	}
	var man backupManifest
	if err := json.Unmarshal(mb, &man); err != nil || man.Product != Spec.Product {
		return nil, nil, errors.New("this is not a backup of an EasyAGW node")
	}
	for _, e := range man.Files {
		d, ok := files[strings.TrimPrefix(e.Path, "/")]
		if !ok || sha(d) != e.SHA256 {
			return nil, nil, fmt.Errorf("the backup is damaged: %s is missing or its checksum is wrong", e.Path)
		}
	}
	return &man, files, nil
}

// restore is POST /restore (multipart: file, passphrase, optionally apply=true, or dry_run=true for the mock restore that
// writes nothing): the files go back, and with apply the
// daemon's config is rendered again and the daemon restarted. Files the backup holds outside the saved set are refused.
func (s *Server) restore(w http.ResponseWriter, r *http.Request, _ *Owner) {
	r.Body = http.MaxBytesReader(w, r.Body, maxUpload)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		s.problem(w, 400, "restore.form", "send multipart/form-data with file and passphrase: "+err.Error())
		return
	}
	pass := r.FormValue("passphrase")
	if pass == "" {
		s.problem(w, 422, "restore.passphrase", "the backup's passphrase is required")
		return
	}
	f, _, err := r.FormFile("file")
	if err != nil {
		s.problem(w, 422, "restore.file", "the backup file is required (field file)")
		return
	}
	defer f.Close()
	raw, err := io.ReadAll(f)
	if err != nil {
		s.problem(w, 400, "restore.file", err.Error())
		return
	}
	man, files, err := openBackup(raw, pass)
	if err != nil {
		s.problem(w, 422, "restore.invalid", err.Error())
		return
	}
	for _, e := range man.Files {
		if !s.restorable(e.Path) {
			s.problem(w, 422, "restore.path", "the backup holds a path this API does not restore: "+e.Path)
			return
		}
	}
	if r.FormValue("dry_run") == "true" {
		s.json(w, 200, s.mockRestore(man, files))
		return
	}
	var restored []string
	var werr error
	_ = s.jobs.RunSync(func() error {
		for _, e := range man.Files {
			real := s.cfg.root(e.Path)
			if werr = writeFile(real, files[strings.TrimPrefix(e.Path, "/")], os.FileMode(e.Mode&0o777)); werr != nil {
				return nil
			}
			if e.Group != "" {
				if g, err := user.LookupGroup(e.Group); err == nil {
					if gid, err := strconv.Atoi(g.Gid); err == nil {
						_ = os.Chown(real, 0, gid)
					}
				}
			}
			restored = append(restored, e.Path)
		}
		return nil
	})
	if werr != nil {
		s.audit.Write(AuditEntry{Action: "restore", Result: "failed", Remote: clientIP(r)})
		s.problem(w, 500, "restore.failed", werr.Error())
		return
	}
	resp := map[string]any{"restored": restored, "created": man.Created, "node": man.Node, "kit": man.Kit,
		"next": "Run the install with the kit's pinned ref (deploy/install.sh --ref TAG --commit SHA) on a new host, then apply the settings."}
	if r.FormValue("apply") == "true" {
		j, err := s.jobs.Submit("restore.apply", "Render the config from the restored settings", func(ctx context.Context, jc *JobCtx) error {
			ha := s.siteVal("NODE_ID") != ""
			if err := s.step(ctx, jc, "install.sh: the daemon's config", s.kitCmd("install.sh", ha, "--config-only")); err != nil {
				return err
			}
			return s.step(ctx, jc, "systemctl restart easyagw.service", Cmd{Name: "systemctl", Args: []string{"restart", "easyagw.service"}})
		})
		if err == nil {
			resp["job_id"] = j.ID
		}
	}
	s.audit.Write(AuditEntry{Action: "restore", Target: man.Node, Result: "ok", Remote: clientIP(r), Detail: map[string]any{"files": len(restored)}})
	s.json(w, 200, resp)
}

func (s *Server) siteVal(k string) string { v, _ := s.readSite(); return v[k] }

// mockRestore says what a restore would do, writing nothing: per file whether it is new, the same or different from what
// is installed now, and whether this API would restore it. The archive has been decrypted and every checksum verified.
func (s *Server) mockRestore(man *backupManifest, files map[string][]byte) map[string]any {
	type item struct {
		Path   string `json:"path"`
		Bytes  int    `json:"bytes"`
		Status string `json:"status"` // new, same, differs
		OK     bool   `json:"restorable"`
	}
	items := []item{}
	ok := true
	for _, e := range man.Files {
		it := item{Path: e.Path, Bytes: e.Size, OK: s.restorable(e.Path)}
		cur, err := os.ReadFile(s.cfg.root(e.Path))
		switch {
		case err != nil:
			it.Status = "new"
		case sha(cur) == sha(files[strings.TrimPrefix(e.Path, "/")]):
			it.Status = "same"
		default:
			it.Status = "differs"
		}
		ok = ok && it.OK
		items = append(items, it)
	}
	return map[string]any{"dry_run": true, "valid": true, "restorable": ok, "created": man.Created, "node": man.Node, "kit": man.Kit, "files": items}
}

// ---- backups kept on the node

var reBackupName = regexp.MustCompile(`^easyagw-[A-Za-z0-9._-]{1,64}-[0-9]{8}-[0-9]{6}\.age$`)

const keepBackups = 10

func (s *Server) backupDir() string { return filepath.Join(s.cfg.State, "backups") }

func (s *Server) storeBackup(name string, b []byte) error {
	if !reBackupName.MatchString(name) {
		return fmt.Errorf("the backup name %q is not a name this API keeps", name)
	}
	if err := os.MkdirAll(s.backupDir(), 0o700); err != nil {
		return err
	}
	if err := writeFile(filepath.Join(s.backupDir(), name), b, 0o600); err != nil {
		return err
	}
	// keep the newest keepBackups (the names sort by their timestamp for one node)
	list := s.listBackups()
	for i := keepBackups; i < len(list); i++ {
		_ = os.Remove(filepath.Join(s.backupDir(), list[i].Name))
	}
	return nil
}

type storedBackup struct {
	Name    string    `json:"name"`
	Bytes   int64     `json:"bytes"`
	Created time.Time `json:"created"`
}

// listBackups is the kept backups, newest first.
func (s *Server) listBackups() []storedBackup {
	out := []storedBackup{}
	ents, _ := os.ReadDir(s.backupDir())
	for _, e := range ents {
		if !reBackupName.MatchString(e.Name()) {
			continue
		}
		if info, err := e.Info(); err == nil && info.Mode().IsRegular() {
			out = append(out, storedBackup{Name: e.Name(), Bytes: info.Size(), Created: info.ModTime().UTC()})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Created.After(out[j].Created) || (out[i].Created.Equal(out[j].Created) && out[i].Name > out[j].Name)
	})
	return out
}

// backupList is GET /backups.
func (s *Server) backupList(w http.ResponseWriter, _ *http.Request, _ *Owner) {
	s.json(w, 200, map[string]any{"backups": s.listBackups(), "keep": keepBackups})
}

// backupGet is GET /backups/{name}: the kept file as a download.
func (s *Server) backupGet(w http.ResponseWriter, r *http.Request, _ *Owner) {
	name := r.PathValue("name")
	if !reBackupName.MatchString(name) {
		s.problem(w, 404, "backup.none", "no such backup")
		return
	}
	b, err := os.ReadFile(filepath.Join(s.backupDir(), name))
	if err != nil {
		s.problem(w, 404, "backup.none", "no such backup")
		return
	}
	sum := sha256.Sum256(b)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("X-Backup-SHA256", hex.EncodeToString(sum[:]))
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	_, _ = w.Write(b)
}

// backupDelete is DELETE /backups/{name}.
func (s *Server) backupDelete(w http.ResponseWriter, r *http.Request, _ *Owner) {
	name := r.PathValue("name")
	if !reBackupName.MatchString(name) || os.Remove(filepath.Join(s.backupDir(), name)) != nil {
		s.problem(w, 404, "backup.none", "no such backup")
		return
	}
	s.audit.Write(AuditEntry{Action: "backup.delete", Target: name, Result: "ok", Remote: clientIP(r)})
	s.json(w, 200, map[string]any{"deleted": name})
}

// backupInspect is POST /backups/inspect (multipart: file, passphrase): the mock restore, the same as POST /restore with dry_run.
func (s *Server) backupInspect(w http.ResponseWriter, r *http.Request, o *Owner) {
	r.Form = nil
	q := r.URL.Query()
	q.Set("dry_run", "true")
	r.URL.RawQuery = q.Encode()
	s.restore(w, r, o)
}
