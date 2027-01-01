package mgmt

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func TestStatic(t *testing.T) {
	h := staticFrom(fstest.MapFS{
		"index.html":  {Data: []byte(`<html><head><script src="./assets/a.js"></script></head></html>`)},
		"assets/a.js": {Data: []byte("1")},
	})
	get := func(path, prefix string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		if prefix != "" {
			r.Header.Set("X-Forwarded-Prefix", prefix)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	for _, p := range []string{"/", "/ha", "/login"} {
		if w := get(p, ""); w.Code != 200 || !strings.Contains(w.Body.String(), `src="/assets/a.js"`) || w.Header().Get("Content-Security-Policy") == "" {
			t.Fatalf("%s: %d %s", p, w.Code, w.Body)
		}
	}
	if w := get("/ha", "/p/agw"); !strings.Contains(w.Body.String(), `src="/p/agw/assets/a.js"`) {
		t.Fatalf("prefix: %s", w.Body)
	}
	if w := get("/assets/a.js", ""); w.Code != 200 || !strings.Contains(w.Header().Get("Cache-Control"), "immutable") {
		t.Fatalf("asset: %d %v", w.Code, w.Header())
	}
	for _, p := range []string{"/api/v1/nothing", "/assets/gone.js"} {
		if w := get(p, ""); w.Code != 404 {
			t.Fatalf("%s: %d", p, w.Code)
		}
	}
}
