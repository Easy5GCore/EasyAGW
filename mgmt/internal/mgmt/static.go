package mgmt

// The web UI (mgmt/web, React), served by this binary at / from the copy embedded at build time. Ported from EasyIMS
// (internal/api/static.go): unknown paths fall back to index.html for client-side routing, hashed assets are cached
// for good, and index.html is told how it is served (EasyManager's proxy) through window.__EASY__. The files are
// public: every call they make to /api/v1 needs the owner token.

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io/fs"
	"net/http"
	"path"
	"regexp"
	"strings"

	"github.com/Easy5GCore/EasyAGW/mgmt/web"
)

const noUI = "The EasyAGW web UI was not included in this build (npm ci && npm run build in mgmt/web, then rebuild). The API is under /api/v1.\n"

func (s *Server) staticHandler() http.Handler {
	root, err := fs.Sub(web.Dist, "dist")
	if err != nil {
		return http.NotFoundHandler()
	}
	return staticFrom(root)
}

func staticFrom(root fs.FS) http.Handler {
	files := http.FileServerFS(root)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api" || strings.HasPrefix(r.URL.Path, "/api/") {
			http.NotFound(w, r)
			return
		}
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		if r.Header.Get("X-Easy-Embed") == "1" { // EasyManager frames the pages through its own proxy (same origin)
			h.Set("X-Frame-Options", "SAMEORIGIN")
		} else {
			h.Set("X-Frame-Options", "DENY")
		}
		p := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if p == "" {
			p = "index.html"
		}
		st, err := fs.Stat(root, p)
		switch {
		case p == "index.html" || err != nil || st.IsDir():
			// A missing asset is a 404, never the page (an old tab after an upgrade would run HTML as a script).
			if strings.HasPrefix(p, "assets/") {
				http.NotFound(w, r)
				return
			}
			serveIndex(w, r, root)
			return
		case strings.HasPrefix(p, "assets/"):
			h.Set("Cache-Control", "public, max-age=31536000, immutable")
		}
		files.ServeHTTP(w, r)
	})
}

// prefixRe is what X-Forwarded-Prefix may hold: EasyManager's reverse proxy serves this app under /p/<name>.
var prefixRe = regexp.MustCompile(`^/[A-Za-z0-9/_-]{1,64}$`)

// easyEnv is window.__EASY__: the proxy's base path and whether the page is embedded in EasyManager's console.
type easyEnv struct {
	Base  string `json:"base"`
	Embed bool   `json:"embed"`
}

func easyEnvOf(r *http.Request) easyEnv {
	var e easyEnv
	if p := strings.TrimRight(r.Header.Get("X-Forwarded-Prefix"), "/"); prefixRe.MatchString(p) && !strings.Contains(p, "//") {
		e.Base = p
	}
	e.Embed = r.Header.Get("X-Easy-Embed") == "1"
	return e
}

var relAssetRe = regexp.MustCompile(`(src|href)="\./`)

// renderIndex makes the page for env: the built index.html has relative asset URLs (Vite base ./); they become
// absolute under the base path, and window.__EASY__ is injected before the first script. It returns the page and the
// CSP source of the injected inline script.
func renderIndex(index []byte, env easyEnv) ([]byte, string) {
	b, _ := json.Marshal(env)
	inline := "window.__EASY__=" + string(b) + ";"
	sum := sha256.Sum256([]byte(inline))
	src := "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
	out := relAssetRe.ReplaceAll(index, []byte(`$1="`+env.Base+`/`))
	tag := []byte("<script>" + inline + "</script>")
	if i := bytes.Index(out, []byte("<head>")); i >= 0 {
		i += len("<head>")
		out = append(out[:i:i], append(tag, out[i:]...)...)
	} else {
		out = append(tag, out...)
	}
	return out, src
}

// contentSecurityPolicy is EasyIMS's: Monaco needs blob: workers and inline styles.
func contentSecurityPolicy(scriptExtra string, embed bool) string {
	ancestors := "'none'"
	if embed {
		ancestors = "'self'"
	}
	return "default-src 'self'; script-src 'self' " + scriptExtra + "; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; worker-src 'self' blob:; frame-ancestors " + ancestors + "; base-uri 'self'; form-action 'self'"
}

// serveIndex answers a client-side route (and /) with the page.
func serveIndex(w http.ResponseWriter, r *http.Request, root fs.FS) {
	index, err := fs.ReadFile(root, "index.html")
	if err != nil {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(noUI))
		return
	}
	env := easyEnvOf(r)
	page, hash := renderIndex(index, env)
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-cache")
	h.Set("Vary", "X-Forwarded-Prefix, X-Easy-Embed")
	h.Set("Content-Security-Policy", contentSecurityPolicy(hash, env.Embed))
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(page)
}
