package mgmt

import (
	"encoding/json"
	"testing"
)

// login signs in and returns the session token, failing the test if the login
// is refused.
func login(t *testing.T, e *env, user, pass string) string {
	t.Helper()
	code, body := e.do(t, "POST", "/api/v1/auth/login", "", map[string]string{"username": user, "password": pass})
	if code != 200 {
		t.Fatalf("login %s: want 200, got %d: %s", user, code, body)
	}
	var out loginOut
	if err := json.Unmarshal(body, &out); err != nil || out.Token == "" {
		t.Fatalf("login %s: bad body %s (%v)", user, body, err)
	}
	return out.Token
}

func TestSeedAdminAndLogin(t *testing.T) {
	e := newEnv(t)

	// The node seeds admin/admin (an administrator, no forced password change).
	db, err := e.s.loadAuthDB()
	if err != nil || db.Users["admin"] == nil {
		t.Fatalf("no seeded admin: %v", err)
	}
	if db.Users["admin"].Role != roleAdmin || db.Users["admin"].MustChange {
		t.Fatalf("seeded admin wrong: %+v", db.Users["admin"])
	}

	// Wrong password is refused; the right one signs in.
	if code, _ := e.do(t, "POST", "/api/v1/auth/login", "", map[string]string{"username": "admin", "password": "wrong"}); code != 401 {
		t.Fatalf("wrong password: want 401, got %d", code)
	}
	tok := login(t, e, "admin", "admin")

	// The session authorises /auth/me and an owner-gated route, even though
	// this node has no owner claim.
	code, body := e.do(t, "GET", "/api/v1/auth/me", tok, nil)
	if code != 200 {
		t.Fatalf("me: want 200, got %d: %s", code, body)
	}
	var me meView
	_ = json.Unmarshal(body, &me)
	if me.Username != "admin" || me.Via != "session" || me.MustChange {
		t.Fatalf("me: %+v", me)
	}
	if code, body := e.do(t, "GET", "/api/v1/status", tok, nil); code != 200 {
		t.Fatalf("session on /status: want 200, got %d: %s", code, body)
	}

	// A bad session token is refused.
	if code, _ := e.do(t, "GET", "/api/v1/auth/me", "eags_deadbeef", nil); code != 401 {
		t.Fatalf("bad token: want 401, got %d", code)
	}
}

func TestChangePasswordClearsMustChange(t *testing.T) {
	e := newEnv(t)
	tok := login(t, e, "admin", "admin")
	if code, body := e.do(t, "POST", "/api/v1/auth/password", tok, map[string]string{"current": "admin", "new": "a-better-password"}); code != 200 {
		t.Fatalf("password change: want 200, got %d: %s", code, body)
	}
	// Old password no longer works; new one does and no longer must-change.
	if code, _ := e.do(t, "POST", "/api/v1/auth/login", "", map[string]string{"username": "admin", "password": "admin"}); code != 401 {
		t.Fatalf("old password still works: %d", code)
	}
	tok2 := login(t, e, "admin", "a-better-password")
	_, body := e.do(t, "GET", "/api/v1/auth/me", tok2, nil)
	var me meView
	_ = json.Unmarshal(body, &me)
	if me.MustChange {
		t.Fatalf("must-change not cleared")
	}
	// Too-short password is refused.
	if code, _ := e.do(t, "POST", "/api/v1/auth/password", tok2, map[string]string{"current": "a-better-password", "new": "short"}); code != 400 {
		t.Fatalf("weak password: want 400, got %d", code)
	}
}

func TestUserManagementAndGuards(t *testing.T) {
	e := newEnv(t)
	admin := login(t, e, "admin", "admin")

	// Create a viewer.
	if code, body := e.do(t, "POST", "/api/v1/users", admin, map[string]string{"username": "eve", "password": "viewer-password-1", "role": "viewer"}); code != 200 {
		t.Fatalf("create viewer: want 200, got %d: %s", code, body)
	}
	// A viewer may sign in but may not manage accounts.
	viewer := login(t, e, "eve", "viewer-password-1")
	if code, _ := e.do(t, "GET", "/api/v1/users", viewer, nil); code != 403 {
		t.Fatalf("viewer listing users: want 403, got %d", code)
	}
	if code, _ := e.do(t, "GET", "/api/v1/users", admin, nil); code != 200 {
		t.Fatalf("admin listing users: want 200, got %d", code)
	}

	// The last administrator cannot be deleted or demoted.
	if code, _ := e.do(t, "DELETE", "/api/v1/users/admin", admin, nil); code != 409 {
		t.Fatalf("delete last admin: want 409, got %d", code)
	}
	if code, _ := e.do(t, "PATCH", "/api/v1/users/admin", admin, map[string]string{"role": "viewer"}); code != 409 {
		t.Fatalf("demote last admin: want 409, got %d", code)
	}

	// Deleting the viewer is fine, and ends its session.
	if code, _ := e.do(t, "DELETE", "/api/v1/users/eve", admin, nil); code != 200 {
		t.Fatalf("delete viewer: want 200, got %d", code)
	}
	if code, _ := e.do(t, "GET", "/api/v1/auth/me", viewer, nil); code != 401 {
		t.Fatalf("deleted user's session still live: %d", code)
	}
}
