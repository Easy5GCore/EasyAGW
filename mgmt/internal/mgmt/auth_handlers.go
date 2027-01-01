package mgmt

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"strings"
	"time"
)

// dummyHash equalises login timing: when the username is unknown there is no
// stored hash to check, so a wrong guess would return faster and leak which
// names exist. Verifying against this throwaway hash keeps the two paths even.
var dummyHash = func() string { h, _ := hashPassword("not-a-real-password"); return h }()

func bearer(r *http.Request) string {
	return strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
}

// principalOf resolves who a request is without writing any response: a valid
// session bearer, else the owner token, else nil.
func (s *Server) principalOf(r *http.Request) *Principal {
	tok := bearer(r)
	if tok == "" {
		return nil
	}
	if p := s.sessionPrincipal(tok); p != nil {
		return p
	}
	if o, err := s.loadOwner(); err == nil && o != nil &&
		subtle.ConstantTimeCompare([]byte(hashToken(tok)), []byte(o.TokenHash)) == 1 {
		return &Principal{Username: "owner", Role: roleAdmin, Via: "owner"}
	}
	return nil
}

// requirePrincipal writes 429/401 and returns nil when the request is not a
// live login or the owner token.
func (s *Server) requirePrincipal(w http.ResponseWriter, r *http.Request) *Principal {
	if !s.allowAuth(r) {
		s.problem(w, 429, "auth.rate", "too many attempts from this address: wait a minute")
		return nil
	}
	p := s.principalOf(r)
	if p == nil {
		s.noteAuthFail(r)
		s.problem(w, 401, "auth.none", "sign in, or use the owner token")
		return nil
	}
	return p
}

// requireAdmin is requirePrincipal plus the admin role (account management).
func (s *Server) requireAdmin(w http.ResponseWriter, r *http.Request) *Principal {
	p := s.requirePrincipal(w, r)
	if p == nil {
		return nil
	}
	if !p.isAdmin() {
		s.problem(w, 403, "auth.forbidden", "only an administrator may manage accounts")
		return nil
	}
	return p
}

type meView struct {
	Username   string `json:"username"`
	Role       string `json:"role"`
	Via        string `json:"via"`
	MustChange bool   `json:"must_change"`
}

type userView struct {
	Username   string    `json:"username"`
	Role       string    `json:"role"`
	Disabled   bool      `json:"disabled"`
	MustChange bool      `json:"must_change"`
	Created    time.Time `json:"created"`
	PasswordAt time.Time `json:"password_at"`
}

func viewOf(u *authUser) userView {
	return userView{Username: u.Username, Role: u.Role, Disabled: u.Disabled, MustChange: u.MustChange, Created: u.Created, PasswordAt: u.PasswordAt}
}

type loginIn struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type loginOut struct {
	Status string `json:"status"`
	Token  string `json:"token"`
	Me     meView `json:"me"`
}

// authLogin mints a session for a correct username and password. It is public
// and rate-limited by source address like the owner-token check.
func (s *Server) authLogin(w http.ResponseWriter, r *http.Request) {
	if !s.allowAuth(r) {
		s.problem(w, 429, "auth.rate", "too many attempts from this address: wait a minute")
		return
	}
	var in loginIn
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		s.problem(w, 400, "auth.body", "the request body is not valid JSON")
		return
	}
	s.authMu.Lock()
	db, err := s.loadAuthDB()
	s.authMu.Unlock()
	if err != nil {
		s.fail(w, err)
		return
	}
	u := db.Users[strings.ToLower(strings.TrimSpace(in.Username))]
	ok := u != nil && !u.Disabled
	if ok {
		ok = verifyPassword(in.Password, u.Hash)
	} else {
		verifyPassword(in.Password, dummyHash) // equalise timing for unknown users
	}
	if !ok {
		s.noteAuthFail(r)
		s.audit.Write(AuditEntry{Action: "auth.login", Target: in.Username, Result: "deny", Remote: clientIP(r)})
		s.problem(w, 401, "auth.credentials", "the username or password is wrong")
		return
	}
	tok, err := s.newLoginSession(u)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.audit.Write(AuditEntry{Action: "auth.login", Target: u.Username, Result: "ok", Remote: clientIP(r)})
	s.json(w, 200, loginOut{Status: "signed_in", Token: tok,
		Me: meView{Username: u.Username, Role: u.Role, Via: "session", MustChange: u.MustChange}})
}

// authLogout ends the caller's own session. Dropping an unknown token is a
// no-op, so it needs no gate.
func (s *Server) authLogout(w http.ResponseWriter, r *http.Request) {
	s.dropSession(bearer(r))
	s.json(w, 200, map[string]bool{"ok": true})
}

// authMe reports who the caller is. The web polls it to know it is signed in.
func (s *Server) authMe(w http.ResponseWriter, r *http.Request) {
	p := s.requirePrincipal(w, r)
	if p == nil {
		return
	}
	mv := meView{Username: p.Username, Role: p.Role, Via: p.Via}
	if p.Via == "session" {
		s.authMu.Lock()
		db, err := s.loadAuthDB()
		s.authMu.Unlock()
		if err == nil {
			if u := db.Users[strings.ToLower(p.Username)]; u != nil {
				mv.MustChange = u.MustChange
			}
		}
	}
	s.json(w, 200, mv)
}

type passwordIn struct {
	Current string `json:"current"`
	New     string `json:"new"`
}

// authPassword changes the signed-in account's own password (and clears the
// must-change flag). The owner token has no password.
func (s *Server) authPassword(w http.ResponseWriter, r *http.Request) {
	p := s.requirePrincipal(w, r)
	if p == nil {
		return
	}
	if p.Via != "session" {
		s.problem(w, 400, "auth.owner", "the owner token has no password to change")
		return
	}
	var in passwordIn
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		s.problem(w, 400, "auth.body", "the request body is not valid JSON")
		return
	}
	if len(in.New) < 12 {
		s.problem(w, 400, "auth.weak", errWeakPassword.Error())
		return
	}
	h, err := hashPassword(in.New)
	if err != nil {
		s.fail(w, err)
		return
	}
	var bad bool
	err = s.mutateAuthDB(func(db *authDB) (bool, error) {
		u := db.Users[strings.ToLower(p.Username)]
		if u == nil {
			bad = true
			return false, nil
		}
		if !verifyPassword(in.Current, u.Hash) {
			bad = true
			return false, nil
		}
		u.Hash, u.MustChange, u.PasswordAt = h, false, s.cfg.Now()
		return true, nil
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	if bad {
		s.noteAuthFail(r)
		s.problem(w, 401, "auth.credentials", "the current password is wrong")
		return
	}
	s.audit.Write(AuditEntry{Action: "auth.password", Target: p.Username, Result: "ok", Remote: clientIP(r)})
	s.json(w, 200, map[string]bool{"ok": true})
}

// listUsers lists the accounts (admin only).
func (s *Server) listUsers(w http.ResponseWriter, r *http.Request) {
	if s.requireAdmin(w, r) == nil {
		return
	}
	s.authMu.Lock()
	db, err := s.loadAuthDB()
	s.authMu.Unlock()
	if err != nil {
		s.fail(w, err)
		return
	}
	out := []userView{}
	for _, u := range db.Users {
		out = append(out, viewOf(u))
	}
	s.json(w, 200, map[string]any{"users": out})
}

type createUserIn struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Role     string `json:"role"`
}

// createUser adds an account (admin only).
func (s *Server) createUser(w http.ResponseWriter, r *http.Request) {
	if s.requireAdmin(w, r) == nil {
		return
	}
	var in createUserIn
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		s.problem(w, 400, "auth.body", "the request body is not valid JSON")
		return
	}
	name := strings.TrimSpace(in.Username)
	if name == "" || strings.ToLower(name) == "owner" {
		s.problem(w, 400, "auth.username", "the username is empty or reserved")
		return
	}
	if !validRole(in.Role) {
		s.problem(w, 400, "auth.role", "the role must be admin, operator or viewer")
		return
	}
	if len(in.Password) < 12 {
		s.problem(w, 400, "auth.weak", errWeakPassword.Error())
		return
	}
	h, err := hashPassword(in.Password)
	if err != nil {
		s.fail(w, err)
		return
	}
	var exists bool
	err = s.mutateAuthDB(func(db *authDB) (bool, error) {
		if db.Users[strings.ToLower(name)] != nil {
			exists = true
			return false, nil
		}
		now := s.cfg.Now()
		db.Users[strings.ToLower(name)] = &authUser{Username: name, Hash: h, Role: in.Role, Created: now, PasswordAt: now}
		return true, nil
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	if exists {
		s.problem(w, 409, "auth.exists", errUserExists.Error())
		return
	}
	s.audit.Write(AuditEntry{Action: "auth.user.create", Target: name, Result: "ok", Remote: clientIP(r)})
	s.json(w, 200, map[string]bool{"ok": true})
}

type patchUserIn struct {
	Role     *string `json:"role"`
	Disabled *bool   `json:"disabled"`
	Password *string `json:"password"`
}

// patchUser changes a user's role, enabled state or password (admin only). It
// refuses to remove or demote the last active administrator, and ends that
// user's live sessions when it changes their role, disables them or resets
// their password.
func (s *Server) patchUser(w http.ResponseWriter, r *http.Request) {
	if s.requireAdmin(w, r) == nil {
		return
	}
	name := r.PathValue("name")
	var in patchUserIn
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		s.problem(w, 400, "auth.body", "the request body is not valid JSON")
		return
	}
	if in.Role != nil && !validRole(*in.Role) {
		s.problem(w, 400, "auth.role", "the role must be admin, operator or viewer")
		return
	}
	if in.Password != nil && len(*in.Password) < 12 {
		s.problem(w, 400, "auth.weak", errWeakPassword.Error())
		return
	}
	var notFound, last, dropSessions bool
	err := s.mutateAuthDB(func(db *authDB) (bool, error) {
		u := db.Users[strings.ToLower(name)]
		if u == nil {
			notFound = true
			return false, nil
		}
		losesAdmin := (in.Role != nil && *in.Role != roleAdmin && u.Role == roleAdmin) ||
			(in.Disabled != nil && *in.Disabled && u.Role == roleAdmin && !u.Disabled)
		if losesAdmin && adminCount(db) <= 1 {
			last = true
			return false, nil
		}
		if in.Role != nil && *in.Role != u.Role {
			u.Role, dropSessions = *in.Role, true
		}
		if in.Disabled != nil && *in.Disabled != u.Disabled {
			u.Disabled = *in.Disabled
			if u.Disabled {
				dropSessions = true
			}
		}
		if in.Password != nil {
			h, err := hashPassword(*in.Password)
			if err != nil {
				return false, err
			}
			u.Hash, u.MustChange, u.PasswordAt, dropSessions = h, false, s.cfg.Now(), true
		}
		return true, nil
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	if notFound {
		s.problem(w, 404, "auth.nouser", errNoSuchUser.Error())
		return
	}
	if last {
		s.problem(w, 409, "auth.lastadmin", errLastAdmin.Error())
		return
	}
	if dropSessions {
		s.dropUserSessions(name)
	}
	s.audit.Write(AuditEntry{Action: "auth.user.update", Target: name, Result: "ok", Remote: clientIP(r)})
	s.json(w, 200, map[string]bool{"ok": true})
}

// deleteUser removes an account (admin only), never the last administrator and
// never the caller's own account.
func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request) {
	p := s.requireAdmin(w, r)
	if p == nil {
		return
	}
	name := r.PathValue("name")
	if p.Via == "session" && strings.EqualFold(p.Username, name) {
		s.problem(w, 409, "auth.self", "you cannot delete the account you are signed in as")
		return
	}
	var notFound, last bool
	err := s.mutateAuthDB(func(db *authDB) (bool, error) {
		u := db.Users[strings.ToLower(name)]
		if u == nil {
			notFound = true
			return false, nil
		}
		if u.Role == roleAdmin && !u.Disabled && adminCount(db) <= 1 {
			last = true
			return false, nil
		}
		delete(db.Users, strings.ToLower(name))
		return true, nil
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	if notFound {
		s.problem(w, 404, "auth.nouser", errNoSuchUser.Error())
		return
	}
	if last {
		s.problem(w, 409, "auth.lastadmin", errLastAdmin.Error())
		return
	}
	s.dropUserSessions(name)
	s.audit.Write(AuditEntry{Action: "auth.user.delete", Target: name, Result: "ok", Remote: clientIP(r)})
	s.json(w, 200, map[string]bool{"ok": true})
}
