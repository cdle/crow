package dashboard

import (
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"

	"crow/internal/wire"
)

//go:embed assets/index.html assets/app.js assets/shell.js assets/style.css assets/vendor/*
var assets embed.FS

// Handler serves authenticated status and node SSH management. Deploy behind TLS
// termination when making it accessible outside the loopback interface.
func (m *Monitor) Handler() http.Handler {
	userHash := sha256.Sum256([]byte("admin"))
	passwordHash := sha256.Sum256([]byte(m.options.Password))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		// xterm creates scoped style elements and updates geometry through inline
		// styles. Scripts remain self-only; terminal data never becomes markup.
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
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
		if strings.HasPrefix(r.URL.Path, "/api/nodes/") && strings.HasSuffix(r.URL.Path, "/shell") {
			m.handleShell(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/nodes/") && strings.HasSuffix(r.URL.Path, "/note") {
			m.handleNodeNote(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/nodes/") && strings.HasSuffix(r.URL.Path, "/upgrade") {
			m.handleUpgrade(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/nodes/") && strings.HasSuffix(r.URL.Path, "/ssh") {
			m.handleSSH(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/nodes/") {
			m.handleDeleteNode(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "此资源只支持读取", http.StatusMethodNotAllowed)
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
		case "/shell.js", "/vendor/xterm.js", "/vendor/addon-fit.js":
			file, contentType = "assets"+r.URL.Path, "text/javascript; charset=utf-8"
		case "/vendor/xterm.css":
			file, contentType = "assets/vendor/xterm.css", "text/css; charset=utf-8"
		case "/vendor/xterm.LICENSE", "/vendor/addon-fit.LICENSE", "/vendor/SHA256SUMS":
			file, contentType = "assets"+r.URL.Path, "text/plain; charset=utf-8"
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

// Browser Basic authentication is ambient authority. Requiring JSON plus a
// custom header prevents simple cross-site requests; cross-origin requests and
// preflights are rejected, with no CORS headers emitted.
func validSSHWriteRequest(r *http.Request) bool {
	if r.Header.Get("X-Crow-Request") != "1" {
		return false
	}
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
		return false
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		u, err := url.Parse(origin)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host != r.Host || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
			return false
		}
		if u.Scheme == "http" && (r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https") {
			return false
		}
	}
	return true
}

func (m *Monitor) handleSSH(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		w.Header().Set("Allow", "PUT")
		http.Error(w, "此资源只支持 PUT", http.StatusMethodNotAllowed)
		return
	}
	if !validSSHWriteRequest(r) {
		http.Error(w, "拒绝跨站或缺少请求标记的设置请求", http.StatusForbidden)
		return
	}
	contentType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || contentType != "application/json" {
		http.Error(w, "需要 application/json", http.StatusUnsupportedMediaType)
		return
	}
	id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/nodes/"), "/ssh")
	if parsed, err := wire.ParseUUID(id); err != nil || parsed.String() != id {
		http.NotFound(w, r)
		return
	}
	var input *struct {
		Enabled        bool     `json:"enabled"`
		Port           uint16   `json:"port"`
		AuthorizedKeys []string `json:"authorized_keys"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil || input == nil {
		http.Error(w, "SSH 设置不是有效的 JSON 对象", http.StatusBadRequest)
		return
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		http.Error(w, "只允许一个 JSON 对象", http.StatusBadRequest)
		return
	}
	policy := SSHPolicy{Enabled: input.Enabled, Port: input.Port, AuthorizedKeys: input.AuthorizedKeys}
	if _, err := normalizeSSHPolicy(policy); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := m.SetSSHPolicy(id, policy); err != nil {
		if errors.Is(err, ErrUnknownNode) {
			http.NotFound(w, r)
		} else {
			http.Error(w, "SSH 设置未保存，请检查 B 端状态目录和日志", http.StatusInternalServerError)
		}
		return
	}
	stored, _ := m.SSHPolicy(id)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(stored)
}
