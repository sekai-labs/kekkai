package caddy

import (
	"net/http"
	"time"

	caddyv2 "github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/sekai-labs/kekkai/internal/adapter/outbound/traffic"
	"github.com/sekai-labs/kekkai/internal/core/domain"
)

func init() {
	caddyv2.RegisterModule(CircuitBreaker{})
}

type parsedCBZone struct {
	zone        domain.CircuitBreakerZone
	window      time.Duration
	blockDur    time.Duration
	blockStatus int
	statusSet   map[int]struct{}
}

type CircuitBreaker struct {
	SiteID    string                      `json:"site_id,omitempty"`
	RuntimeID string                      `json:"runtime_id,omitempty"`
	Zones     []domain.CircuitBreakerZone `json:"zones,omitempty"`
	parsed    []parsedCBZone
}

func (CircuitBreaker) CaddyModule() caddyv2.ModuleInfo {
	return caddyv2.ModuleInfo{
		ID:  "http.handlers.kekkai_circuit_breaker",
		New: func() caddyv2.Module { return new(CircuitBreaker) },
	}
}

func (m *CircuitBreaker) Provision(ctx caddyv2.Context) error {
	recordCaddyRegistry(m.RuntimeID, ctx)
	m.parsed = make([]parsedCBZone, 0, len(m.Zones))
	for _, z := range m.Zones {
		win, err := time.ParseDuration(z.Window)
		if err != nil || win <= 0 {
			win = 10 * time.Second
		}
		blockDur, err := time.ParseDuration(z.BlockDuration)
		if err != nil || blockDur <= 0 {
			blockDur = 30 * time.Second
		}
		blockStatus := z.BlockStatus
		if blockStatus <= 0 {
			blockStatus = http.StatusServiceUnavailable
		}
		set := make(map[int]struct{}, len(z.StatusCodes))
		for _, code := range z.StatusCodes {
			set[code] = struct{}{}
		}
		m.parsed = append(m.parsed, parsedCBZone{
			zone:        z,
			window:      win,
			blockDur:    blockDur,
			blockStatus: blockStatus,
			statusSet:   set,
		})
	}
	return nil
}

type statusRecorder struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (s *statusRecorder) WriteHeader(code int) {
	if !s.wroteHeader {
		s.status = code
		s.wroteHeader = true
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(b []byte) (int, error) {
	if !s.wroteHeader {
		s.status = http.StatusOK
		s.wroteHeader = true
	}
	return s.ResponseWriter.Write(b)
}

func (s *statusRecorder) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

type matchedCB struct {
	pz  parsedCBZone
	key string
}

func (m CircuitBreaker) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	rt := LookupRuntime(m.RuntimeID)
	if rt == nil || rt.Traffic == nil {
		return next.ServeHTTP(w, r)
	}

	zones := m.parsed
	if len(zones) == 0 && len(m.Zones) > 0 {
		tmp := m
		_ = tmp.Provision(caddyv2.Context{})
		zones = tmp.parsed
	}

	matched := make([]matchedCB, 0, len(zones))
	for _, pz := range zones {
		if !traffic.MatchRequest(r, pz.zone.Paths, pz.zone.Methods) {
			continue
		}
		spec := traffic.KeySpec{
			Mode:               pz.zone.KeyBy,
			HeaderName:         pz.zone.HeaderName,
			CookieName:         pz.zone.CookieName,
			RequireValidCookie: pz.zone.RequireValidCookie,
			SubnetPrefix:       pz.zone.SubnetPrefix,
			UseForwardedIP:     pz.zone.UseForwardedIP,
		}
		scope := m.SiteID
		if pz.zone.Name != "" {
			scope = scope + ":cb:" + pz.zone.Name
		} else {
			scope = scope + ":cb"
		}
		key, ok := traffic.ExtractKey(r, scope, spec, rt.Cookies)
		if !ok {
			continue
		}
		allowed, err := rt.Traffic.CircuitAllow(r.Context(), key, pz.zone.HalfOpenProbes)
		if err == nil && !allowed {
			if rt.Metrics != nil {
				rt.Metrics.RecordTrafficDecision("circuit_breaker", "reject")
			}
			w.WriteHeader(pz.blockStatus)
			return nil
		}
		matched = append(matched, matchedCB{pz: pz, key: key})
	}

	if len(matched) == 0 {
		return next.ServeHTTP(w, r)
	}

	rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
	err := next.ServeHTTP(rec, r)

	for _, item := range matched {
		isErr := err != nil
		if !isErr {
			if len(item.pz.statusSet) > 0 {
				_, isErr = item.pz.statusSet[rec.status]
			} else if rec.status >= http.StatusInternalServerError {
				isErr = true
			}
		}
		_ = rt.Traffic.CircuitRecord(r.Context(), item.key, isErr, item.pz.zone.ErrorThreshold, item.pz.window, item.pz.blockDur)
	}

	if rt.Metrics != nil {
		rt.Metrics.RecordTrafficDecision("circuit_breaker", "allow")
	}
	return err
}

var (
	_ caddyv2.Provisioner         = (*CircuitBreaker)(nil)
	_ caddyhttp.MiddlewareHandler = (*CircuitBreaker)(nil)
)
