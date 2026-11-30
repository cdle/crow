package dashboard

import (
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"net/http"
)

//go:embed assets/index.html assets/app.js assets/style.css
var assets embed.FS

// Handler serves only authenticated, read-only resources. Deploy behind TLS
// termination when making it accessible outside the loopback interface.
func (m *Monitor) Handler() http.Handler {
	userHash := sha256.Sum256([]byte("admin"))
	passwordHash := sha256.Sum256([]byte(m.options.Password))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		username, credential, valid := r.BasicAuth()
		actualUser := sha256.Sum256([]byte(username))
		actualPassword := sha256.Sum256([]byte(credential))
		userMatch := subtle.ConstantTimeCompare(userHash[:], actualUser[:])
		passwordMatch := subtle.ConstantTimeCompare(passwordHash[:], actualPassword[:])
		if !valid || userMatch&passwordMatch != 1 {
			w.Header().Set("WWW-Authenticate", `Basic realm="Crow B", charset="UTF-8"`)
			http.Error(w, "需要管理员认证", http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "只读控制面板", http.StatusMethodNotAllowed)
			return
		}
		if r.URL.Path == "/api/status" {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			if r.Method != http.MethodHead {
				_ = json.NewEncoder(w).Encode(m.Snapshot())
			}
			return
		}
		var file, contentType string
		switch r.URL.Path {
		case "/":
			file, contentType = "assets/index.html", "text/html; charset=utf-8"
		case "/app.js":
			file, contentType = "assets/app.js", "text/javascript; charset=utf-8"
		case "/style.css":
			file, contentType = "assets/style.css", "text/css; charset=utf-8"
		default:
			http.NotFound(w, r)
			return
		}
		body, err := assets.ReadFile(file)
		if err != nil {
			http.Error(w, "页面资源不可用", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", contentType)
		if r.Method != http.MethodHead {
			_, _ = w.Write(body)
		}
	})
}
