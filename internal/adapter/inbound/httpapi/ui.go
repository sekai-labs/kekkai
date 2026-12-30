package httpapi

import (
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"html/template"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sekai-labs/kekkai/internal/core/domain"
)

//go:embed assets/htmx.min.js assets/style.css
var uiAssets embed.FS

const uiSessionCookie = "kekkai_ui_session"

type uiSession struct {
	keyHash   string
	expiresAt time.Time
}

type uiSessionStore struct {
	mu       sync.RWMutex
	ttl      time.Duration
	sessions map[string]uiSession
}

func newUISessionStore(ttl time.Duration) *uiSessionStore {
	return &uiSessionStore{
		ttl:      ttl,
		sessions: make(map[string]uiSession),
	}
}

func (st *uiSessionStore) create(keyHash string) (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	id := hex.EncodeToString(raw[:])
	now := time.Now().UTC()
	st.mu.Lock()
	if len(st.sessions) > 1024 {
		for k, v := range st.sessions {
			if !now.Before(v.expiresAt) {
				delete(st.sessions, k)
			}
		}
	}
	st.sessions[id] = uiSession{
		keyHash:   keyHash,
		expiresAt: now.Add(st.ttl),
	}
	st.mu.Unlock()
	return id, nil
}

func (st *uiSessionStore) lookup(id string) (string, bool) {
	if id == "" {
		return "", false
	}
	now := time.Now().UTC()
	st.mu.RLock()
	sess, ok := st.sessions[id]
	st.mu.RUnlock()
	if !ok || !now.Before(sess.expiresAt) {
		if ok {
			st.delete(id)
		}
		return "", false
	}
	return sess.keyHash, true
}

func (st *uiSessionStore) delete(id string) {
	if id == "" {
		return
	}
	st.mu.Lock()
	delete(st.sessions, id)
	st.mu.Unlock()
}

var uiFuncMap = template.FuncMap{
	"join": strings.Join,
	"pct": func(r float64) string {
		if r < 0 {
			r = 0
		}
		if r > 1 {
			r = 1
		}
		return fmt.Sprintf("%.1f%%", r*100)
	},
	"bytes": func(b uint64) string {
		const (
			kib = 1024
			mib = 1024 * kib
			gib = 1024 * mib
		)
		switch {
		case b >= gib:
			return fmt.Sprintf("%.1f GiB", float64(b)/float64(gib))
		case b >= mib:
			return fmt.Sprintf("%.1f MiB", float64(b)/float64(mib))
		case b >= kib:
			return fmt.Sprintf("%.1f KiB", float64(b)/float64(kib))
		default:
			return fmt.Sprintf("%d B", b)
		}
	},
	"scale": func(v float64) string {
		return fmt.Sprintf("%.2fx", v)
	},
	"hasWrite": func(rec domain.KeyRecord) bool {
		return rec.HasScope(domain.ScopeWrite)
	},
	"scopesList": func(rec domain.KeyRecord) string {
		parts := make([]string, len(rec.Scopes))
		for i, sc := range rec.Scopes {
			parts[i] = string(sc)
		}
		return strings.Join(parts, ",")
	},
}

var uiTemplates = template.Must(template.New("ui").Funcs(uiFuncMap).Parse(`
{{define "head"}}
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="htmx-config" content='{"responseHandling":[{"code":"204","swap":false},{"code":"[23]..","swap":true},{"code":"422","swap":true},{"code":"403","swap":true},{"code":"429","swap":true},{"code":"[45]..","swap":false,"error":true}]}'>
  <title>kekkai admin</title>
  <link rel="stylesheet" href="{{.Base}}/assets/style.css">
  <script src="{{.Base}}/assets/htmx.min.js" defer></script>
</head>
<body>
{{end}}

{{define "login"}}
{{template "head" .}}
<div class="login-shell">
  <div class="login-card">
    <div class="brand">
      <span class="brand-mark">K</span>
      <span>kekkai</span>
      {{if .PathPrefix}}<span class="badge">{{.PathPrefix}}</span>{{end}}
    </div>
    <div>
      <h1 class="login-title">Control API Sign In</h1>
      <p class="login-desc">Enter an active API key to manage sites, L4 streams, and runtime health.</p>
    </div>
    {{if .Error}}
      <div class="banner banner-err">{{.Error}}</div>
    {{end}}
    <form method="post" action="{{.Base}}/login" class="field" style="gap: 12px;">
      <div class="field">
        <label for="api_key">API Key</label>
        <input id="api_key" name="api_key" type="password" placeholder="kk_..." autocomplete="current-password" required autofocus>
      </div>
      <button type="submit" class="btn btn-primary" style="width: 100%; padding: 8px 12px;">Sign in</button>
    </form>
  </div>
</div>
</body>
</html>
{{end}}

{{define "index"}}
{{template "head" .}}
<header class="topbar">
  <div class="topbar-inner">
    <div class="brand">
      <span class="brand-mark">K</span>
      <span>kekkai</span>
      {{if .PathPrefix}}<span class="badge">{{.PathPrefix}}</span>{{end}}
    </div>
    <div class="topbar-meta">
      <span class="badge">{{.Key.Name}} · {{scopesList .Key}}</span>
      {{if hasWrite .Key}}
        <button class="btn btn-primary"
                hx-post="{{.Base}}/apply"
                hx-target="#flash"
                hx-swap="innerHTML">
          Re-apply
        </button>
      {{end}}
      <form method="post" action="{{.Base}}/logout" class="inline-form">
        <button type="submit" class="btn">Sign out</button>
      </form>
    </div>
  </div>
</header>

<main class="container">
  <div id="flash"></div>

  <section class="card">
    <div class="card-header">
      <div>
        <h2 class="card-title">System Health</h2>
        <span class="card-subtitle">Live snapshot · refreshes every 5s</span>
      </div>
      <button class="btn btn-sm"
              hx-get="{{.Base}}/partials/system"
              hx-target="#system-panel"
              hx-swap="innerHTML">Refresh</button>
    </div>
    <div id="system-panel"
         hx-get="{{.Base}}/partials/system"
         hx-trigger="load, every 5s"
         hx-swap="innerHTML">
      {{template "system_partial" .SystemData}}
    </div>
  </section>

  <section class="card">
    <div class="card-header">
      <div>
        <h2 class="card-title">Sites</h2>
        <span class="card-subtitle">HTTP / gRPC reverse proxy routes</span>
      </div>
      <button class="btn btn-sm"
              hx-get="{{.Base}}/partials/sites"
              hx-target="#sites-panel"
              hx-swap="innerHTML">Refresh</button>
    </div>
    <div id="sites-panel">
      {{template "sites_partial" .SitesData}}
    </div>
    {{if hasWrite .Key}}
    <details class="drawer">
      <summary>+ Add or update site</summary>
      <div class="drawer-body">
        <form hx-post="{{.Base}}/sites"
              hx-target="#sites-panel"
              hx-swap="innerHTML"
              class="form-grid">
          <div class="field">
            <label for="site-id">ID</label>
            <input id="site-id" name="id" placeholder="app1" required>
          </div>
          <div class="field">
            <label for="site-host">Host</label>
            <input id="site-host" name="host" placeholder="app.example.com" required>
          </div>
          <div class="field">
            <label for="site-proto">Protocol</label>
            <select id="site-proto" name="protocol">
              <option value="http">http</option>
              <option value="grpc">grpc</option>
              <option value="grpcs">grpcs</option>
            </select>
          </div>
          <div class="field">
            <label for="site-upstreams">Upstreams (comma-separated)</label>
            <input id="site-upstreams" name="upstreams" placeholder="10.0.0.10:8080" required>
          </div>
          <div class="field">
            <label for="site-tls">TLS</label>
            <select id="site-tls" name="tls">
              <option value="auto">auto</option>
              <option value="off">off</option>
            </select>
          </div>
          <div>
            <button type="submit" class="btn btn-primary" style="width: 100%;">Save site</button>
          </div>
        </form>
      </div>
    </details>
    {{end}}
  </section>

  <section class="card">
    <div class="card-header">
      <div>
        <h2 class="card-title">L4 Streams</h2>
        <span class="card-subtitle">TCP / UDP / TLS passthrough listeners</span>
      </div>
      <button class="btn btn-sm"
              hx-get="{{.Base}}/partials/streams"
              hx-target="#streams-panel"
              hx-swap="innerHTML">Refresh</button>
    </div>
    <div id="streams-panel">
      {{template "streams_partial" .StreamsData}}
    </div>
    {{if hasWrite .Key}}
    <details class="drawer">
      <summary>+ Add or update stream</summary>
      <div class="drawer-body">
        <form hx-post="{{.Base}}/streams"
              hx-target="#streams-panel"
              hx-swap="innerHTML"
              class="form-grid">
          <div class="field">
            <label for="stream-id">ID</label>
            <input id="stream-id" name="id" placeholder="pg-proxy" required>
          </div>
          <div class="field">
            <label for="stream-proto">Protocol</label>
            <select id="stream-proto" name="protocol">
              <option value="tcp">tcp</option>
              <option value="udp">udp</option>
              <option value="tls_passthrough">tls_passthrough</option>
            </select>
          </div>
          <div class="field">
            <label for="stream-port">Listen Port</label>
            <input id="stream-port" name="listen_port" type="number" min="1" max="65535" placeholder="15432" required>
          </div>
          <div class="field">
            <label for="stream-sni">SNI (optional, comma-separated)</label>
            <input id="stream-sni" name="sni" placeholder="db.example.com">
          </div>
          <div class="field">
            <label for="stream-upstreams">Upstreams (comma-separated)</label>
            <input id="stream-upstreams" name="upstreams" placeholder="10.0.0.20:5432" required>
          </div>
          <div>
            <button type="submit" class="btn btn-primary" style="width: 100%;">Save stream</button>
          </div>
        </form>
      </div>
    </details>
    {{end}}
  </section>
</main>
</body>
</html>
{{end}}

{{define "system_partial"}}
<div class="metrics-grid">
  <div class="metric">
    <div class="metric-label">Status</div>
    <div class="metric-value">
      {{if eq .Review.Status "ok"}}
        <span class="badge badge-ok">ok</span>
      {{else}}
        <span class="badge badge-warn">{{.Review.Status}}</span>
      {{end}}
    </div>
  </div>
  <div class="metric">
    <div class="metric-label">CPU</div>
    <div class="metric-value">{{pct .Review.Snapshot.CPURatio}}</div>
  </div>
  <div class="metric">
    <div class="metric-label">Memory</div>
    <div class="metric-value">{{pct .Review.Snapshot.MemRatio}}</div>
  </div>
  <div class="metric">
    <div class="metric-label">Process RSS</div>
    <div class="metric-value">{{bytes .Review.Snapshot.ProcessRSSBytes}}</div>
  </div>
  <div class="metric">
    <div class="metric-label">Sites</div>
    <div class="metric-value">{{.Review.ActiveSites}} / {{.Review.MaxSites}}</div>
  </div>
  <div class="metric">
    <div class="metric-label">Traffic Keys</div>
    <div class="metric-value">{{.Review.ActiveKeys}} / {{.Review.MaxKeys}}</div>
  </div>
  <div class="metric">
    <div class="metric-label">Adaptive Scale</div>
    <div class="metric-value">{{scale .Review.AdaptiveScale}}</div>
  </div>
  <div class="metric">
    <div class="metric-label">Goroutines</div>
    <div class="metric-value">{{.Review.Snapshot.Goroutines}}</div>
  </div>
</div>
{{if .Review.Warnings}}
<div class="warnings">
  {{range .Review.Warnings}}
    <div class="banner banner-warn">{{.}}</div>
  {{end}}
</div>
{{end}}
{{end}}

{{define "sites_partial"}}
{{if .Message}}
  <div class="inline-feedback" style="padding-top: 12px;">
    <div class="banner {{if .IsError}}banner-err{{else}}banner-ok{{end}}">{{.Message}}</div>
  </div>
{{end}}
{{if not .Sites}}
  <div class="empty-state">No sites configured yet.</div>
{{else}}
<div class="table-wrap">
  <table>
    <thead>
      <tr>
        <th>ID</th>
        <th>Host</th>
        <th>Protocol</th>
        <th>Upstreams</th>
        <th>TLS</th>
        <th>Source</th>
        {{if .CanWrite}}<th class="actions-col">Actions</th>{{end}}
      </tr>
    </thead>
    <tbody>
      {{range .Sites}}
      <tr>
        <td class="mono">{{.ID}}</td>
        <td class="mono">{{.Host}}</td>
        <td><span class="badge">{{.EffectiveProtocol}}</span></td>
        <td class="mono">{{join .Upstreams ", "}}</td>
        <td>
          {{if eq .TLS "auto"}}
            <span class="badge badge-ok">auto</span>
          {{else}}
            <span class="badge">{{.TLS}}</span>
          {{end}}
        </td>
        <td><span class="badge">{{.EffectiveSource}}</span></td>
        {{if $.CanWrite}}
        <td class="actions-col">
          <button class="btn btn-danger btn-sm"
                  hx-delete="{{$.Base}}/sites/{{.ID}}"
                  hx-target="#sites-panel"
                  hx-swap="innerHTML"
                  hx-confirm="Delete site '{{.ID}}'?">Delete</button>
        </td>
        {{end}}
      </tr>
      {{end}}
    </tbody>
  </table>
</div>
{{end}}
{{end}}

{{define "streams_partial"}}
{{if .Message}}
  <div class="inline-feedback" style="padding-top: 12px;">
    <div class="banner {{if .IsError}}banner-err{{else}}banner-ok{{end}}">{{.Message}}</div>
  </div>
{{end}}
{{if not .Streams}}
  <div class="empty-state">No L4 streams configured yet.</div>
{{else}}
<div class="table-wrap">
  <table>
    <thead>
      <tr>
        <th>ID</th>
        <th>Protocol</th>
        <th>Port</th>
        <th>SNI</th>
        <th>Upstreams</th>
        <th>Source</th>
        {{if .CanWrite}}<th class="actions-col">Actions</th>{{end}}
      </tr>
    </thead>
    <tbody>
      {{range .Streams}}
      <tr>
        <td class="mono">{{.ID}}</td>
        <td><span class="badge">{{.Protocol}}</span></td>
        <td class="mono">{{.ListenPort}}</td>
        <td class="mono">{{if .SNI}}{{join .SNI ", "}}{{else}}<span class="muted">-</span>{{end}}</td>
        <td class="mono">{{join .Upstreams ", "}}</td>
        <td><span class="badge">{{.EffectiveSource}}</span></td>
        {{if $.CanWrite}}
        <td class="actions-col">
          <button class="btn btn-danger btn-sm"
                  hx-delete="{{$.Base}}/streams/{{.ID}}"
                  hx-target="#streams-panel"
                  hx-swap="innerHTML"
                  hx-confirm="Delete stream '{{.ID}}'?">Delete</button>
        </td>
        {{end}}
      </tr>
      {{end}}
    </tbody>
  </table>
</div>
{{end}}
{{end}}

{{define "flash_partial"}}
<div class="banner {{if .IsError}}banner-err{{else}}banner-ok{{end}}">{{.Message}}</div>
{{end}}
`))

func (s *Server) uiBase() string {
	return s.pathPrefix + "/ui"
}

func (s *Server) registerUIRoutes(mux *http.ServeMux) {
	p := s.pathPrefix
	base := s.uiBase()

	if p != "" {
		mux.HandleFunc("GET "+p, s.handleUIRedirect)
		mux.HandleFunc("GET "+p+"/{$}", s.handleUIRedirect)
	} else {
		mux.HandleFunc("GET /{$}", s.handleUIRedirect)
	}

	mux.HandleFunc("GET "+base, s.handleUIRedirect)
	mux.HandleFunc("GET "+base+"/{$}", s.handleUIIndex)
	mux.HandleFunc("GET "+base+"/login", s.handleUILoginPage)
	mux.HandleFunc("POST "+base+"/login", s.handleUILoginSubmit)
	mux.HandleFunc("POST "+base+"/logout", s.handleUILogout)

	mux.HandleFunc("GET "+base+"/assets/style.css", s.handleUIAsset("assets/style.css", "text/css; charset=utf-8"))
	mux.HandleFunc("GET "+base+"/assets/htmx.min.js", s.handleUIAsset("assets/htmx.min.js", "application/javascript; charset=utf-8"))

	mux.HandleFunc("GET "+base+"/partials/system", s.withUIAuth(domain.ScopeRead, s.handleUISystemPartial))
	mux.HandleFunc("GET "+base+"/partials/sites", s.withUIAuth(domain.ScopeRead, s.handleUISitesPartial))
	mux.HandleFunc("POST "+base+"/sites", s.withUIAuth(domain.ScopeWrite, s.handleUISaveSite))
	mux.HandleFunc("DELETE "+base+"/sites/{id}", s.withUIAuth(domain.ScopeWrite, s.handleUIDeleteSite))
	mux.HandleFunc("GET "+base+"/partials/streams", s.withUIAuth(domain.ScopeRead, s.handleUIStreamsPartial))
	mux.HandleFunc("POST "+base+"/streams", s.withUIAuth(domain.ScopeWrite, s.handleUISaveStream))
	mux.HandleFunc("DELETE "+base+"/streams/{id}", s.withUIAuth(domain.ScopeWrite, s.handleUIDeleteStream))
	mux.HandleFunc("POST "+base+"/apply", s.withUIAuth(domain.ScopeWrite, s.handleUIApply))
}

func setUISecurityHeaders(w http.ResponseWriter, cacheControl string) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'")
	if cacheControl != "" {
		w.Header().Set("Cache-Control", cacheControl)
	}
}

func (s *Server) renderUITemplate(w http.ResponseWriter, status int, name string, data any) {
	setUISecurityHeaders(w, "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := uiTemplates.ExecuteTemplate(w, name, data); err != nil {
		s.logger.Error("ui template render failed", "template", name, "error", err)
	}
}

func (s *Server) handleUIRedirect(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, s.uiBase()+"/", http.StatusFound)
}

func (s *Server) handleUIAsset(assetPath, contentType string) http.HandlerFunc {
	data, err := uiAssets.ReadFile(assetPath)
	if err != nil {
		panic("missing embedded UI asset: " + assetPath)
	}
	return func(w http.ResponseWriter, _ *http.Request) {
		setUISecurityHeaders(w, "public, max-age=3600")
		w.Header().Set("Content-Type", contentType)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(data)
	}
}

func (s *Server) authenticateUISession(r *http.Request) (domain.KeyRecord, bool) {
	c, err := r.Cookie(uiSessionCookie)
	if err != nil || c.Value == "" {
		return domain.KeyRecord{}, false
	}
	keyHash, ok := s.uiSessions.lookup(c.Value)
	if !ok {
		return domain.KeyRecord{}, false
	}
	rec, ok := s.keys.GetByHash(keyHash)
	if !ok || !rec.IsActive(time.Now().UTC()) {
		s.uiSessions.delete(c.Value)
		return domain.KeyRecord{}, false
	}
	return rec, true
}

func (s *Server) withUIAuth(required domain.Scope, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rec, ok := s.authenticateUISession(r)
		if !ok {
			if r.Header.Get("HX-Request") == "true" {
				w.Header().Set("HX-Redirect", s.uiBase()+"/login")
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			http.Redirect(w, r, s.uiBase()+"/login", http.StatusFound)
			return
		}
		if !s.keyLimiter.allow(rec.Name) {
			if s.metrics != nil {
				s.metrics.RecordRateLimitRejection("key")
			}
			s.renderUITemplate(w, http.StatusTooManyRequests, "flash_partial", map[string]any{
				"IsError": true,
				"Message": "API key rate limit exceeded",
			})
			return
		}
		if !rec.HasScope(required) {
			s.renderUITemplate(w, http.StatusForbidden, "flash_partial", map[string]any{
				"IsError": true,
				"Message": "Insufficient scope: requires " + string(required),
			})
			return
		}
		next.ServeHTTP(w, r)
	}
}

func (s *Server) handleUILoginPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.authenticateUISession(r); ok {
		http.Redirect(w, r, s.uiBase()+"/", http.StatusFound)
		return
	}
	s.renderUITemplate(w, http.StatusOK, "login", map[string]any{
		"Base":       s.uiBase(),
		"PathPrefix": s.pathPrefix,
	})
}

func (s *Server) handleUILoginSubmit(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		s.renderUITemplate(w, http.StatusBadRequest, "login", map[string]any{
			"Base":       s.uiBase(),
			"PathPrefix": s.pathPrefix,
			"Error":      "Invalid form submission.",
		})
		return
	}
	rawKey := strings.TrimSpace(r.FormValue("api_key"))
	rec, ok := s.authenticateKey(rawKey)
	if !ok {
		s.logAudit(domain.AuditEvent{
			Action: "ui.auth.fail",
			Result: "denied",
			Error:  "invalid, expired, or revoked key",
		})
		s.renderUITemplate(w, http.StatusUnauthorized, "login", map[string]any{
			"Base":       s.uiBase(),
			"PathPrefix": s.pathPrefix,
			"Error":      "Invalid, expired, or revoked API key.",
		})
		return
	}

	sum := sha256.Sum256([]byte(rawKey))
	sessID, err := s.uiSessions.create(hex.EncodeToString(sum[:]))
	if err != nil {
		s.renderUITemplate(w, http.StatusInternalServerError, "login", map[string]any{
			"Base":       s.uiBase(),
			"PathPrefix": s.pathPrefix,
			"Error":      "Failed to create session.",
		})
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     uiSessionCookie,
		Value:    sessID,
		Path:     s.uiBase(),
		HttpOnly: true,
		Secure:   r.TLS != nil,
		SameSite: http.SameSiteStrictMode,
	})
	s.logAudit(domain.AuditEvent{
		KeyName: rec.Name,
		Action:  "ui.auth.login",
		Result:  "ok",
	})
	http.Redirect(w, r, s.uiBase()+"/", http.StatusFound)
}

func (s *Server) handleUILogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(uiSessionCookie); err == nil && c.Value != "" {
		s.uiSessions.delete(c.Value)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     uiSessionCookie,
		Value:    "",
		Path:     s.uiBase(),
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   r.TLS != nil,
		SameSite: http.SameSiteStrictMode,
	})
	http.Redirect(w, r, s.uiBase()+"/login", http.StatusFound)
}

func (s *Server) handleUIIndex(w http.ResponseWriter, r *http.Request) {
	rec, ok := s.authenticateUISession(r)
	if !ok {
		s.renderUITemplate(w, http.StatusOK, "login", map[string]any{
			"Base":       s.uiBase(),
			"PathPrefix": s.pathPrefix,
		})
		return
	}
	canWrite := rec.HasScope(domain.ScopeWrite)
	s.renderUITemplate(w, http.StatusOK, "index", map[string]any{
		"Base":       s.uiBase(),
		"PathPrefix": s.pathPrefix,
		"Key":        rec,
		"SystemData": map[string]any{
			"Review": s.sites.ReviewResources(),
		},
		"SitesData": map[string]any{
			"Base":     s.uiBase(),
			"Sites":    s.sites.ListSites(),
			"CanWrite": canWrite,
		},
		"StreamsData": map[string]any{
			"Base":     s.uiBase(),
			"Streams":  s.sites.ListStreams(),
			"CanWrite": canWrite,
		},
	})
}

func (s *Server) handleUISystemPartial(w http.ResponseWriter, _ *http.Request) {
	s.renderUITemplate(w, http.StatusOK, "system_partial", map[string]any{
		"Review": s.sites.ReviewResources(),
	})
}

func (s *Server) handleUISitesPartial(w http.ResponseWriter, r *http.Request) {
	rec, _ := s.authenticateUISession(r)
	s.renderUITemplate(w, http.StatusOK, "sites_partial", map[string]any{
		"Base":     s.uiBase(),
		"Sites":    s.sites.ListSites(),
		"CanWrite": rec.HasScope(domain.ScopeWrite),
	})
}

func (s *Server) handleUISaveSite(w http.ResponseWriter, r *http.Request) {
	rec, _ := s.authenticateUISession(r)
	if err := r.ParseForm(); err != nil {
		s.renderSitesWithMsg(w, rec, true, "Invalid form submission.")
		return
	}
	id := strings.TrimSpace(r.FormValue("id"))
	site := domain.Site{ID: id}
	if existing, err := s.sites.GetSite(id); err == nil {
		site = existing
	}
	site.ID = id
	site.Host = strings.TrimSpace(r.FormValue("host"))
	site.Protocol = domain.SiteProtocol(strings.TrimSpace(r.FormValue("protocol")))
	site.Upstreams = splitCSV(r.FormValue("upstreams"))
	site.TLS = domain.TLSMode(strings.TrimSpace(r.FormValue("tls")))
	hash, err := s.sites.PutSite(r.Context(), rec.Name, site)
	if err != nil {
		s.renderSitesWithMsg(w, rec, true, err.Error())
		return
	}
	s.renderSitesWithMsg(w, rec, false, fmt.Sprintf("Saved site %q (hash %s).", site.ID, hash))
}

func (s *Server) handleUIDeleteSite(w http.ResponseWriter, r *http.Request) {
	rec, _ := s.authenticateUISession(r)
	id := r.PathValue("id")
	hash, err := s.sites.DeleteSite(r.Context(), rec.Name, id)
	if err != nil {
		s.renderSitesWithMsg(w, rec, true, err.Error())
		return
	}
	s.renderSitesWithMsg(w, rec, false, fmt.Sprintf("Deleted site %q (hash %s).", id, hash))
}

func (s *Server) renderSitesWithMsg(w http.ResponseWriter, rec domain.KeyRecord, isErr bool, msg string) {
	status := http.StatusOK
	if isErr {
		status = http.StatusUnprocessableEntity
	}
	s.renderUITemplate(w, status, "sites_partial", map[string]any{
		"Base":     s.uiBase(),
		"Sites":    s.sites.ListSites(),
		"CanWrite": rec.HasScope(domain.ScopeWrite),
		"IsError":  isErr,
		"Message":  msg,
	})
}

func (s *Server) handleUIStreamsPartial(w http.ResponseWriter, r *http.Request) {
	rec, _ := s.authenticateUISession(r)
	s.renderUITemplate(w, http.StatusOK, "streams_partial", map[string]any{
		"Base":     s.uiBase(),
		"Streams":  s.sites.ListStreams(),
		"CanWrite": rec.HasScope(domain.ScopeWrite),
	})
}

func (s *Server) handleUISaveStream(w http.ResponseWriter, r *http.Request) {
	rec, _ := s.authenticateUISession(r)
	if err := r.ParseForm(); err != nil {
		s.renderStreamsWithMsg(w, rec, true, "Invalid form submission.")
		return
	}
	port, err := strconv.Atoi(strings.TrimSpace(r.FormValue("listen_port")))
	if err != nil {
		s.renderStreamsWithMsg(w, rec, true, "listen_port must be a valid integer.")
		return
	}
	stream := domain.Stream{
		ID:         strings.TrimSpace(r.FormValue("id")),
		Protocol:   domain.StreamProtocol(strings.TrimSpace(r.FormValue("protocol"))),
		ListenPort: port,
		SNI:        splitCSV(r.FormValue("sni")),
		Upstreams:  splitCSV(r.FormValue("upstreams")),
		Source:     domain.SourceAPI,
	}
	hash, err := s.sites.PutStream(r.Context(), rec.Name, stream)
	if err != nil {
		s.renderStreamsWithMsg(w, rec, true, err.Error())
		return
	}
	s.renderStreamsWithMsg(w, rec, false, fmt.Sprintf("Saved stream %q (hash %s).", stream.ID, hash))
}

func (s *Server) handleUIDeleteStream(w http.ResponseWriter, r *http.Request) {
	rec, _ := s.authenticateUISession(r)
	id := r.PathValue("id")
	hash, err := s.sites.DeleteStream(r.Context(), rec.Name, id)
	if err != nil {
		s.renderStreamsWithMsg(w, rec, true, err.Error())
		return
	}
	s.renderStreamsWithMsg(w, rec, false, fmt.Sprintf("Deleted stream %q (hash %s).", id, hash))
}

func (s *Server) renderStreamsWithMsg(w http.ResponseWriter, rec domain.KeyRecord, isErr bool, msg string) {
	status := http.StatusOK
	if isErr {
		status = http.StatusUnprocessableEntity
	}
	s.renderUITemplate(w, status, "streams_partial", map[string]any{
		"Base":     s.uiBase(),
		"Streams":  s.sites.ListStreams(),
		"CanWrite": rec.HasScope(domain.ScopeWrite),
		"IsError":  isErr,
		"Message":  msg,
	})
}

func (s *Server) handleUIApply(w http.ResponseWriter, r *http.Request) {
	rec, _ := s.authenticateUISession(r)
	hash, err := s.sites.ApplySites(r.Context(), rec.Name, s.sites.ListSites())
	if err != nil {
		s.renderUITemplate(w, http.StatusUnprocessableEntity, "flash_partial", map[string]any{
			"IsError": true,
			"Message": "Re-apply failed: " + err.Error(),
		})
		return
	}
	s.renderUITemplate(w, http.StatusOK, "flash_partial", map[string]any{
		"IsError": false,
		"Message": fmt.Sprintf("Configuration re-applied (hash %s).", hash),
	})
}

func splitCSV(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		p := strings.TrimSpace(part)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}
