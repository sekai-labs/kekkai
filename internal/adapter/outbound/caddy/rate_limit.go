package caddy

import (
	"math"
	"net/http"
	"strconv"
	"time"

	caddyv2 "github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/sekai-labs/kekkai/internal/adapter/outbound/traffic"
	"github.com/sekai-labs/kekkai/internal/core/domain"
)

func init() {
	caddyv2.RegisterModule(RateLimit{})
}

type RateLimit struct {
	SiteID    string                 `json:"site_id,omitempty"`
	RuntimeID string                 `json:"runtime_id,omitempty"`
	Zones     []domain.RateLimitZone `json:"zones,omitempty"`
}

func (RateLimit) CaddyModule() caddyv2.ModuleInfo {
	return caddyv2.ModuleInfo{
		ID:  "http.handlers.kekkai_rate_limit",
		New: func() caddyv2.Module { return new(RateLimit) },
	}
}

func (m *RateLimit) Provision(ctx caddyv2.Context) error {
	recordCaddyRegistry(m.RuntimeID, ctx)
	return nil
}

func (m RateLimit) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	rt := LookupRuntime(m.RuntimeID)
	if rt != nil && rt.Health != nil {
		rt.Health.IncInflight()
		defer rt.Health.DecInflight()
	}
	if rt == nil || rt.Traffic == nil {
		return next.ServeHTTP(w, r)
	}

	for _, z := range m.Zones {
		if !traffic.MatchRequest(r, z.Paths, z.Methods) {
			continue
		}
		spec := traffic.KeySpec{
			Mode:               z.Mode,
			HeaderName:         z.HeaderName,
			CookieName:         z.CookieName,
			RequireValidCookie: z.RequireValidCookie,
			SubnetPrefix:       z.SubnetPrefix,
			UseForwardedIP:     z.UseForwardedIP,
		}
		scope := m.SiteID
		if z.Name != "" {
			scope = scope + ":" + z.Name
		}
		key, ok := traffic.ExtractKey(r, scope, spec, rt.Cookies)
		if !ok {
			if z.Mode == domain.KeyModePerCookie && z.RequireValidCookie {
				if rt.Metrics != nil {
					rt.Metrics.RecordRateLimitRejection(scope)
					rt.Metrics.RecordTrafficDecision("rate_limit", "reject")
				}
				w.WriteHeader(http.StatusTooManyRequests)
				return nil
			}
			continue
		}

		rps := z.RequestsPerSecond
		burst := z.Burst
		if z.Adaptive != nil && z.Adaptive.Enabled && rt.Health != nil {
			scale := rt.Health.AdaptiveScale(*z.Adaptive)
			rps *= scale
			scaledBurst := int(math.Floor(float64(burst) * scale))
			if scaledBurst < 1 {
				scaledBurst = 1
			}
			burst = scaledBurst
		}

		allowed, rem, retryAfter, err := rt.Traffic.Allow(r.Context(), key, rps, burst)
		if err != nil {
			allowed = false
			rem = 0
			if retryAfter <= 0 {
				retryAfter = time.Second
			}
		}
		if !allowed {
			secs := int(math.Ceil(retryAfter.Seconds()))
			if secs < 1 {
				secs = 1
			}
			w.Header().Set("Retry-After", strconv.Itoa(secs))
			w.Header().Set("X-RateLimit-Remaining", "0")
			if rt.Metrics != nil {
				rt.Metrics.RecordRateLimitRejection(scope)
				rt.Metrics.RecordTrafficDecision("rate_limit", "reject")
			}
			w.WriteHeader(http.StatusTooManyRequests)
			return nil
		}
		w.Header().Set("X-RateLimit-Remaining", strconv.Itoa(rem))
	}

	if rt.Metrics != nil {
		rt.Metrics.RecordTrafficDecision("rate_limit", "allow")
	}
	return next.ServeHTTP(w, r)
}

var (
	_ caddyv2.Provisioner         = (*RateLimit)(nil)
	_ caddyhttp.MiddlewareHandler = (*RateLimit)(nil)
)
