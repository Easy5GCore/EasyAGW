package mgmt

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
)

// Admin accounts (auth.go) give a person a username-and-password login to the
// node's own web UI, the way the packet core, EasyIMS and EasyDNS nodes have.
// It sits beside the owner token, it does not replace it: the owner token stays
// the machine path (EasyManager, the join-code pairing), and a login is the
// human path. A login mints a session bearer token that the web stores and
// sends as Authorization, exactly as it already sent the owner token, so the
// whole rest of the UI is unchanged. Sessions live in memory only (a restart
// asks people to sign in again); nothing about a password or a live token is
// written except the account's argon2id hash, in a root-only file.

// Roles, lowest to highest reach. Enforcement today: a login of any role may do
// what the owner token may do (the node's single level until now); only account
// management is admin-only. Finer per-route read/write gating can come later
// without changing the stored shape.
const (
	roleViewer   = "viewer"
	roleOperator = "operator"
	roleAdmin    = "admin"
)

func validRole(r string) bool { return r == roleViewer || r == roleOperator || r == roleAdmin }

// sessionPrefix marks a session bearer token (an owner token is eagw_, so the
// two never collide and a glance tells them apart).
const sessionPrefix = "eags_"

// sessionTTL is how long a login lasts without use before it must sign in again.
const sessionTTL = 12 * time.Hour

var (
	errNoSuchUser   = errors.New("no such user")
	errLastAdmin    = errors.New("the last active administrator cannot be removed or demoted")
	errWeakPassword = errors.New("the password must be at least 12 characters")
	errUserExists   = errors.New("a user with that name already exists")
)

// authUser is one account.
type authUser struct {
	Username   string    `json:"username"`
	Hash       string    `json:"hash"` // argon2id PHC string; never the password
	Role       string    `json:"role"`
	Disabled   bool      `json:"disabled"`
	MustChange bool      `json:"must_change"` // set for the seeded admin until it picks its own password
	Created    time.Time `json:"created"`
	PasswordAt time.Time `json:"password_at"`
}

// authDB is the accounts file (root-only JSON under Etc).
type authDB struct {
	Users    map[string]*authUser `json:"users"` // keyed by lowercase username
	Revision int                  `json:"revision"`
}

// authSession is one live login, kept in memory and keyed by the token's hash.
type authSession struct {
	Username string
	Role     string
	Expires  time.Time
}

// Principal is who a request is, once authenticated: an owner-token request is
// an admin "via owner"; a session request carries the account's role.
type Principal struct {
	Username string
	Role     string
	Via      string // "owner" or "session"
}

func (p *Principal) isAdmin() bool { return p != nil && p.Role == roleAdmin }

// ---- password hashing: argon2id, the same family the other nodes use ----

const (
	argonTime    = 1
	argonMemory  = 64 * 1024
	argonThreads = 4
	argonKeyLen  = 32
	argonSaltLen = 16
)

func hashPassword(pw string) (string, error) {
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(pw), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, argonMemory, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
}

// verifyPassword is constant-time in the hash comparison; a malformed stored
// hash verifies false rather than erroring, so a corrupt record cannot be a
// skeleton key.
func verifyPassword(pw, phc string) bool {
	parts := strings.Split(phc, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	var ver, mem, tm, par int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &ver); err != nil {
		return false
	}
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &mem, &tm, &par); err != nil {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false
	}
	got := argon2.IDKey([]byte(pw), salt, uint32(tm), uint32(mem), uint8(par), uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1
}

// ---- accounts store ----

func (s *Server) loadAuthDB() (*authDB, error) {
	b, err := os.ReadFile(s.cfg.authFile())
	if errors.Is(err, os.ErrNotExist) {
		return &authDB{Users: map[string]*authUser{}}, nil
	}
	if err != nil {
		return nil, err
	}
	var db authDB
	if err := json.Unmarshal(b, &db); err != nil {
		return nil, err
	}
	if db.Users == nil {
		db.Users = map[string]*authUser{}
	}
	return &db, nil
}

func (s *Server) saveAuthDB(db *authDB) error {
	db.Revision++
	b, err := json.MarshalIndent(db, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(s.cfg.authFile(), b, 0o600)
}

// seedAdmin creates the first administrator when the node has no accounts yet,
// so a person can sign in immediately. It is admin/admin with the change flag
// set: the first login is refused its usual run of the UI until the password is
// changed. It never overwrites or resets an account that already exists.
func (s *Server) seedAdmin() error {
	return s.mutateAuthDB(func(db *authDB) (bool, error) {
		if len(db.Users) > 0 {
			return false, nil
		}
		h, err := hashPassword("admin")
		if err != nil {
			return false, err
		}
		now := s.cfg.Now()
		db.Users["admin"] = &authUser{Username: "admin", Hash: h, Role: roleAdmin, MustChange: true, Created: now, PasswordAt: now}
		return true, nil
	})
}

// mutateAuthDB reads the accounts file, applies f under the accounts lock, and
// writes it back only when f returns true (and no error). On any error nothing
// is saved.
func (s *Server) mutateAuthDB(f func(*authDB) (bool, error)) error {
	s.authMu.Lock()
	defer s.authMu.Unlock()
	db, err := s.loadAuthDB()
	if err != nil {
		return err
	}
	save, err := f(db)
	if err != nil {
		return err
	}
	if !save {
		return nil
	}
	return s.saveAuthDB(db)
}

// ---- sessions (in memory) ----

func (s *Server) newLoginSession(u *authUser) (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	tok := sessionPrefix + hex.EncodeToString(raw)
	s.sessMu.Lock()
	defer s.sessMu.Unlock()
	if s.sess == nil {
		s.sess = map[string]authSession{}
	}
	s.sweepLocked()
	s.sess[hashToken(tok)] = authSession{Username: u.Username, Role: u.Role, Expires: s.cfg.Now().Add(sessionTTL)}
	return tok, nil
}

// sessionPrincipal returns the account behind a live session token, sliding its
// expiry forward on use; nil when the token is unknown or expired.
func (s *Server) sessionPrincipal(tok string) *Principal {
	if !strings.HasPrefix(tok, sessionPrefix) {
		return nil
	}
	s.sessMu.Lock()
	defer s.sessMu.Unlock()
	h := hashToken(tok)
	se, ok := s.sess[h]
	if !ok {
		return nil
	}
	if s.cfg.Now().After(se.Expires) {
		delete(s.sess, h)
		return nil
	}
	se.Expires = s.cfg.Now().Add(sessionTTL)
	s.sess[h] = se
	return &Principal{Username: se.Username, Role: se.Role, Via: "session"}
}

func (s *Server) dropSession(tok string) {
	s.sessMu.Lock()
	defer s.sessMu.Unlock()
	delete(s.sess, hashToken(tok))
}

// dropUserSessions ends every live login of one account (on disable, delete,
// role change or a password reset by an administrator).
func (s *Server) dropUserSessions(username string) {
	s.sessMu.Lock()
	defer s.sessMu.Unlock()
	for h, se := range s.sess {
		if strings.EqualFold(se.Username, username) {
			delete(s.sess, h)
		}
	}
}

func (s *Server) sweepLocked() {
	now := s.cfg.Now()
	for h, se := range s.sess {
		if now.After(se.Expires) {
			delete(s.sess, h)
		}
	}
}

// adminCount counts the accounts that can still administer (admin role, not
// disabled): the guard against locking everyone out.
func adminCount(db *authDB) int {
	n := 0
	for _, u := range db.Users {
		if u.Role == roleAdmin && !u.Disabled {
			n++
		}
	}
	return n
}
