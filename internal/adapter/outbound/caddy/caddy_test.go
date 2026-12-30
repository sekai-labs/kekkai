package caddy

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	caddyv2 "github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/sekai-labs/kekkai/internal/adapter/outbound/syshealth"
	"github.com/sekai-labs/kekkai/internal/adapter/outbound/traffic/local"
	"github.com/sekai-labs/kekkai/internal/core/domain"
)

type stubCookies struct {
	valid string
}

func (s stubCookies) Issue(subject, clientIP string, ttl time.Duration) (string, error) {
	return s.valid, nil
}

func (s stubCookies) Verify(token, clientIP string, bindIP bool) (string, bool) {
	if token == s.valid {
		return "user-1", true
	}
	return "", false
}

type stubMetrics struct {
	decisions []string
	rejected  []string
}

func (m *stubMetrics) RecordRequest(method, route string, status int, d time.Duration) {}
func (m *stubMetrics) RecordReload(result string)                                      {}
func (m *stubMetrics) SetSitesActive(n int)                                            {}
func (m *stubMetrics) RecordRateLimitRejection(scope string) {
	m.rejected = append(m.rejected, scope)
}
func (m *stubMetrics) RecordTrafficDecision(module, result string) {
	m.decisions = append(m.decisions, module+":"+result)
}
func (m *stubMetrics) UpdateHealth(snap domain.HealthSnapshot) {}

func TestCompilerOrderAndAdminDisabled(t *testing.T) {
	st := domain.NewEmptyState()
	st.Sites["s1"] = domain.Site{
		ID:        "s1",
		Host:      "api.example.com",
		Upstreams: []string{"127.0.0.1:8080"},
		TLS:       domain.TLSOff,
		CookieGate: &domain.CookieGateConfig{
			Enabled:    true,
			CookieName: "gate",
		},
		RateLimit: &domain.RateLimitConfig{
			Zones: []domain.RateLimitZone{{
				Name:              "z1",
				Mode:              domain.KeyModePerIP,
				RequestsPerSecond: 10,
				Burst:             5,
			}},
		},
		CircuitBreaker: &domain.CircuitBreakerConfig{
			Zones: []domain.CircuitBreakerZone{{
				Name:           "cb1",
				KeyBy:          domain.KeyModeGlobal,
				StatusCodes:    []int{500, 502},
				ErrorThreshold: 3,
				Window:         "10s",
				BlockDuration:  "30s",
			}},
		},
	}

	c := NewCompiler(Options{HTTPPort: 8080, HTTPSPort: 8443, EnableMetrics: true})
	raw, sum, err := c.Compile(st)
	if err != nil {
		t.Fatal(err)
	}
	if sum == "" {
		t.Fatal("expected non-empty sha256")
	}

	var decoded struct {
		Admin struct {
			Disabled bool `json:"disabled"`
		} `json:"admin"`
		Apps struct {
			HTTP struct {
				Servers map[string]struct {
					Routes []struct {
						Handle []struct {
							Handler string `json:"handler"`
						} `json:"handle"`
					} `json:"routes"`
				} `json:"servers"`
			} `json:"http"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if !decoded.Admin.Disabled {
		t.Fatal("expected admin.disabled=true")
	}
	handles := decoded.Apps.HTTP.Servers["srv_http"].Routes[0].Handle
	want := []string{"kekkai_cookie_gate", "kekkai_rate_limit", "kekkai_circuit_breaker", "reverse_proxy"}
	if len(handles) != len(want) {
		t.Fatalf("expected %d handlers, got %d", len(want), len(handles))
	}
	for i, w := range want {
		if handles[i].Handler != w {
			t.Fatalf("handler[%d]: want %q got %q", i, w, handles[i].Handler)
		}
	}
}

func TestCaddyModulesMiddlewareChain(t *testing.T) {
	store := local.NewStore(local.Config{MaxKeys: 100, KeyTTL: time.Minute, SweepInterval: time.Minute})
	defer store.Close()
	sampler := syshealth.NewSampler(syshealth.Config{})
	defer sampler.Stop()
	met := &stubMetrics{}

	rtID := "test-chain"
	RegisterRuntime(rtID, &Runtime{
		Traffic: store,
		Health:  sampler,
		Cookies: stubCookies{valid: "ok-token"},
		Metrics: met,
	})
	defer UnregisterRuntime(rtID)

	cg := CookieGate{
		SiteID:       "s1",
		RuntimeID:    rtID,
		CookieName:   "gate",
		ExcludePaths: []string{"/healthz"},
		RejectStatus: http.StatusForbidden,
	}
	_ = cg.Provision(caddyv2.Context{})

	rl := RateLimit{
		SiteID:    "s1",
		RuntimeID: rtID,
		Zones: []domain.RateLimitZone{{
			Name:              "z1",
			Mode:              domain.KeyModePerIP,
			RequestsPerSecond: 10,
			Burst:             1,
		}},
	}
	_ = rl.Provision(caddyv2.Context{})

	cb := CircuitBreaker{
		SiteID:    "s1",
		RuntimeID: rtID,
		Zones: []domain.CircuitBreakerZone{{
			Name:           "cb1",
			KeyBy:          domain.KeyModeGlobal,
			StatusCodes:    []int{500},
			ErrorThreshold: 2,
			Window:         "5s",
			BlockDuration:  "1s",
			BlockStatus:    http.StatusServiceUnavailable,
		}},
	}
	_ = cb.Provision(caddyv2.Context{})

	upstreamStatus := http.StatusOK
	leaf := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.WriteHeader(upstreamStatus)
		return nil
	})
	chain := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		return cg.ServeHTTP(w, r, caddyhttp.HandlerFunc(func(w2 http.ResponseWriter, r2 *http.Request) error {
			return rl.ServeHTTP(w2, r2, caddyhttp.HandlerFunc(func(w3 http.ResponseWriter, r3 *http.Request) error {
				return cb.ServeHTTP(w3, r3, leaf)
			}))
		}))
	})

	reqNoCookie := httptest.NewRequest(http.MethodGet, "http://example.com/api", nil)
	reqNoCookie.RemoteAddr = "198.51.100.10:1234"
	rec := httptest.NewRecorder()
	if err := chain.ServeHTTP(rec, reqNoCookie); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without cookie, got %d", rec.Code)
	}

	reqOK := httptest.NewRequest(http.MethodGet, "http://example.com/api", nil)
	reqOK.RemoteAddr = "198.51.100.10:1234"
	reqOK.AddCookie(&http.Cookie{Name: "gate", Value: "ok-token"})
	rec2 := httptest.NewRecorder()
	if err := chain.ServeHTTP(rec2, reqOK); err != nil {
		t.Fatal(err)
	}
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200 with cookie, got %d", rec2.Code)
	}

	rec3 := httptest.NewRecorder()
	if err := chain.ServeHTTP(rec3, reqOK); err != nil {
		t.Fatal(err)
	}
	if rec3.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on second burst request, got %d", rec3.Code)
	}

	upstreamStatus = http.StatusInternalServerError
	for i := 0; i < 2; i++ {
		rCB := httptest.NewRequest(http.MethodGet, "http://example.com/healthz", nil)
		rCB.RemoteAddr = "198.51.100.11:1234"
		wCB := httptest.NewRecorder()
		_ = cb.ServeHTTP(wCB, rCB, leaf)
	}
	rCBBlocked := httptest.NewRequest(http.MethodGet, "http://example.com/healthz", nil)
	wCBBlocked := httptest.NewRecorder()
	_ = cb.ServeHTTP(wCBBlocked, rCBBlocked, leaf)
	if wCBBlocked.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when circuit open, got %d", wCBBlocked.Code)
	}
	if sampler.Inflight() != 0 {
		t.Fatalf("expected 0 inflight after requests, got %d", sampler.Inflight())
	}
}

type errTrafficStore struct{}

func (errTrafficStore) Allow(context.Context, string, float64, int) (bool, int, time.Duration, error) {
	return false, 0, time.Second, errors.New("backend unavailable")
}
func (errTrafficStore) CircuitAllow(context.Context, string, int) (bool, error) {
	return false, errors.New("backend unavailable")
}
func (errTrafficStore) CircuitRecord(context.Context, string, bool, int, time.Duration, time.Duration) error {
	return nil
}
func (errTrafficStore) ActiveKeys() int { return 0 }
func (errTrafficStore) MaxKeys() int    { return 0 }
func (errTrafficStore) Close() error    { return nil }

func TestTrafficFailClosedOnStoreError(t *testing.T) {
	const rtID = "test-fail-closed"
	RegisterRuntime(rtID, &Runtime{Traffic: errTrafficStore{}, Cookies: stubCookies{}})
	defer UnregisterRuntime(rtID)

	rl := RateLimit{
		SiteID:    "s1",
		RuntimeID: rtID,
		Zones: []domain.RateLimitZone{{
			Name:              "z1",
			Mode:              domain.KeyModePerIP,
			RequestsPerSecond: 10,
			Burst:             5,
		}},
	}
	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.RemoteAddr = "198.51.100.10:1234"
	rec := httptest.NewRecorder()
	leaf := caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		w.WriteHeader(http.StatusOK)
		return nil
	})
	if err := rl.ServeHTTP(rec, req, leaf); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on traffic store error, got %d", rec.Code)
	}

	cb := CircuitBreaker{
		SiteID:    "s1",
		RuntimeID: rtID,
		Zones: []domain.CircuitBreakerZone{{
			Name:           "cb1",
			KeyBy:          domain.KeyModeGlobal,
			StatusCodes:    []int{500},
			ErrorThreshold: 2,
			Window:         "5s",
			BlockDuration:  "1s",
			BlockStatus:    http.StatusServiceUnavailable,
		}},
	}
	_ = cb.Provision(caddyv2.Context{})
	rec2 := httptest.NewRecorder()
	if err := cb.ServeHTTP(rec2, req, leaf); err != nil {
		t.Fatal(err)
	}
	if rec2.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on traffic store error, got %d", rec2.Code)
	}
}

func TestCompilerUnsupportedTLS(t *testing.T) {
	st := domain.NewEmptyState()
	st.Sites["bad"] = domain.Site{ID: "bad", Host: "a.com", Upstreams: []string{"127.0.0.1:80"}, TLS: "bogus"}
	c := NewCompiler(Options{})
	_, _, err := c.Compile(st)
	if err == nil || !strings.Contains(err.Error(), "unsupported tls mode") {
		t.Fatalf("expected unsupported tls error, got %v", err)
	}
}

func TestCompilerCloudflareACME(t *testing.T) {
	st := domain.NewEmptyState()
	st.Sites["cf"] = domain.Site{
		ID:        "cf",
		Host:      "app.example.com",
		Upstreams: []string{"10.0.0.10:8080"},
		TLS:       domain.TLSAuto,
	}
	c := NewCompiler(Options{
		HTTPPort:  80,
		HTTPSPort: 443,
		ACME: ACMEOptions{
			Provider:           "cloudflare",
			Email:              "ops@example.com",
			CloudflareAPIToken: "cf-secret-token",
		},
	})
	raw, _, err := c.Compile(st)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	s := string(raw)
	for _, want := range []string{
		`"module": "acme"`,
		`"email": "ops@example.com"`,
		`"name": "cloudflare"`,
		`"api_token": "cf-secret-token"`,
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("expected %s in compiled JSON:\n%s", want, s)
		}
	}
}

func TestCompilerGRPCAndLayer4(t *testing.T) {
	st := domain.NewEmptyState()
	st.Sites["grpc-svc"] = domain.Site{
		ID:        "grpc-svc",
		Host:      "grpc.example.com",
		Protocol:  domain.ProtocolGRPC,
		Upstreams: []string{"10.0.0.10:50051"},
		TLS:       domain.TLSOff,
	}
	st.Streams["pg-tcp"] = domain.Stream{
		ID:         "pg-tcp",
		Protocol:   domain.StreamTCP,
		ListenPort: 15432,
		Upstreams:  []string{"10.0.0.20:5432"},
	}
	st.Streams["dns-udp"] = domain.Stream{
		ID:         "dns-udp",
		Protocol:   domain.StreamUDP,
		ListenPort: 15353,
		Upstreams:  []string{"10.0.0.21:5353"},
	}
	st.Streams["tls-sni"] = domain.Stream{
		ID:         "tls-sni",
		Protocol:   domain.StreamTLSPassthrough,
		ListenPort: 10443,
		SNI:        []string{"app.example.com"},
		Upstreams:  []string{"10.0.0.22:443"},
	}

	c := NewCompiler(Options{HTTPPort: 18080, HTTPSPort: 18443})
	raw, _, err := c.Compile(st)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	s := string(raw)
	for _, want := range []string{
		`"h2c"`,
		`"layer4"`,
		`"srv_l4_tcp_15432"`,
		`"udp/:15353"`,
		`"udp/10.0.0.21:5353"`,
		`"sni"`,
		`"app.example.com"`,
		`"handler": "proxy"`,
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %s in compiled JSON:\n%s", want, s)
		}
	}
}

func TestCompilerPortsAndDefaultCookie(t *testing.T) {
	st := domain.NewEmptyState()
	st.Sites["s1"] = domain.Site{
		ID:         "s1",
		Host:       "app.example.com",
		Upstreams:  []string{"127.0.0.1:8080"},
		TLS:        domain.TLSAuto,
		CookieGate: &domain.CookieGateConfig{Enabled: true},
	}
	c := NewCompiler(Options{HTTPPort: 2080, HTTPSPort: 2443, CookieName: "mygate"})
	raw, _, err := c.Compile(st)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	s := string(raw)
	for _, want := range []string{`"http_port": 2080`, `"cookie_name": "mygate"`} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %s in compiled JSON:\n%s", want, s)
		}
	}
}

func BenchmarkCompilerCompile(b *testing.B) {
	st := domain.NewEmptyState()
	st.Sites["s1"] = domain.Site{
		ID:        "s1",
		Host:      "api.example.com",
		Upstreams: []string{"127.0.0.1:8080"},
		TLS:       domain.TLSOff,
		CookieGate: &domain.CookieGateConfig{
			Enabled: true,
		},
		RateLimit: &domain.RateLimitConfig{
			Zones: []domain.RateLimitZone{{
				Name:              "z1",
				Mode:              domain.KeyModePerIP,
				RequestsPerSecond: 100,
				Burst:             20,
			}},
		},
	}
	c := NewCompiler(Options{EnableMetrics: true})
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _, _ = c.Compile(st)
	}
}
