package caddy

import (
	"net/http"

	caddyv2 "github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/sekai-labs/kekkai/internal/adapter/outbound/traffic"
)

func init() {
	caddyv2.RegisterModule(CookieGate{})
}

type CookieGate struct {
	SiteID       string   `json:"site_id,omitempty"`
	RuntimeID    string   `json:"runtime_id,omitempty"`
	CookieName   string   `json:"cookie_name,omitempty"`
	Paths        []string `json:"paths,omitempty"`
	ExcludePaths []string `json:"exclude_paths,omitempty"`
	BindIP       bool     `json:"bind_ip,omitempty"`
	RejectStatus int      `json:"reject_status,omitempty"`
}

func (CookieGate) CaddyModule() caddyv2.ModuleInfo {
	return caddyv2.ModuleInfo{
		ID:  "http.handlers.kekkai_cookie_gate",
		New: func() caddyv2.Module { return new(CookieGate) },
	}
}

func (m *CookieGate) Provision(ctx caddyv2.Context) error {
	recordCaddyRegistry(m.RuntimeID, ctx)
	if m.CookieName == "" {
		m.CookieName = "kekkai_gate"
	}
	if m.RejectStatus <= 0 {
		m.RejectStatus = http.StatusForbidden
	}
	return nil
}

func (m CookieGate) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	if len(m.ExcludePaths) > 0 && traffic.MatchRequest(r, m.ExcludePaths, nil) {
		return next.ServeHTTP(w, r)
	}
	if len(m.Paths) > 0 && !traffic.MatchRequest(r, m.Paths, nil) {
		return next.ServeHTTP(w, r)
	}

	rt := LookupRuntime(m.RuntimeID)
	if rt == nil || rt.Cookies == nil {
		w.WriteHeader(m.rejectStatus())
		return nil
	}

	cookieName := m.CookieName
	if cookieName == "" {
		cookieName = "kekkai_gate"
	}
	c, err := r.Cookie(cookieName)
	if err != nil || c == nil || c.Value == "" {
		if rt.Metrics != nil {
			rt.Metrics.RecordTrafficDecision("cookie_gate", "reject")
		}
		w.WriteHeader(m.rejectStatus())
		return nil
	}

	ip := traffic.ExtractClientIP(r, false)
	if _, ok := rt.Cookies.Verify(c.Value, ip, m.BindIP); !ok {
		if rt.Metrics != nil {
			rt.Metrics.RecordTrafficDecision("cookie_gate", "reject")
		}
		w.WriteHeader(m.rejectStatus())
		return nil
	}

	if rt.Metrics != nil {
		rt.Metrics.RecordTrafficDecision("cookie_gate", "allow")
	}
	return next.ServeHTTP(w, r)
}

func (m CookieGate) rejectStatus() int {
	if m.RejectStatus <= 0 {
		return http.StatusForbidden
	}
	return m.RejectStatus
}

var (
	_ caddyv2.Provisioner         = (*CookieGate)(nil)
	_ caddyhttp.MiddlewareHandler = (*CookieGate)(nil)
)
