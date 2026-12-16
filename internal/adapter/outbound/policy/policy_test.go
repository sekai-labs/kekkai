package policy

import (
	"errors"
	"runtime"
	"testing"

	"github.com/sekai-labs/kekkai/internal/core/domain"
)

func TestValidateSiteSSRFAndSources(t *testing.T) {
	v := NewValidator(Config{
		AllowContainerIPs:      true,
		CookieSecretConfigured: true,
	})

	apiPrivate := domain.Site{
		ID:        "api-priv",
		Host:      "api.example.com",
		Upstreams: []string{"172.17.0.2:8080"},
		TLS:       domain.TLSAuto,
		Source:    domain.SourceAPI,
	}
	if err := v.ValidateSite(apiPrivate); !errors.Is(err, domain.ErrPolicyViolation) {
		t.Fatalf("expected ErrPolicyViolation for API private IP, got %v", err)
	}

	dockerPrivate := domain.Site{
		ID:        "docker-priv",
		Host:      "app.example.com",
		Upstreams: []string{"172.17.0.2:8080"},
		TLS:       domain.TLSOff,
		Source:    domain.SourceDocker,
	}
	if err := v.ValidateSite(dockerPrivate); err != nil {
		t.Fatalf("expected Docker container IP to be allowed, got %v", err)
	}

	dockerMetadata := domain.Site{
		ID:        "docker-meta",
		Host:      "meta.example.com",
		Upstreams: []string{"169.254.169.254:80"},
		TLS:       domain.TLSOff,
		Source:    domain.SourceDocker,
	}
	if err := v.ValidateSite(dockerMetadata); !errors.Is(err, domain.ErrPolicyViolation) {
		t.Fatalf("expected metadata IP to be blocked even for Docker, got %v", err)
	}
}

func TestValidateFailClosedCookieAndTraffic(t *testing.T) {
	vNoCookie := NewValidator(Config{CookieSecretConfigured: false})

	siteGate := domain.Site{
		ID:        "gated",
		Host:      "gate.example.com",
		Upstreams: []string{"198.51.100.1:8080"},
		TLS:       domain.TLSAuto,
		CookieGate: &domain.CookieGateConfig{
			Enabled:    true,
			CookieName: "kekkai_gate",
		},
	}
	if err := vNoCookie.ValidateSite(siteGate); !errors.Is(err, domain.ErrPolicyViolation) {
		t.Fatalf("expected fail-closed cookie gate error, got %v", err)
	}

	siteRLCookie := domain.Site{
		ID:        "rl-cookie",
		Host:      "rl.example.com",
		Upstreams: []string{"198.51.100.1:8080"},
		TLS:       domain.TLSAuto,
		RateLimit: &domain.RateLimitConfig{
			Zones: []domain.RateLimitZone{{
				Mode:               domain.KeyModePerCookie,
				CookieName:         "sid",
				RequireValidCookie: true,
				RequestsPerSecond:  10,
				Burst:              20,
			}},
		},
	}
	if err := vNoCookie.ValidateSite(siteRLCookie); !errors.Is(err, domain.ErrPolicyViolation) {
		t.Fatalf("expected fail-closed rate_limit cookie check error, got %v", err)
	}

	vWithCookie := NewValidator(Config{CookieSecretConfigured: true})
	if err := vWithCookie.ValidateSite(siteGate); err != nil {
		t.Fatalf("expected valid gated site, got %v", err)
	}
	if err := vWithCookie.ValidateSite(siteRLCookie); err != nil {
		t.Fatalf("expected valid rl cookie site, got %v", err)
	}

	siteCB := domain.Site{
		ID:        "cb-site",
		Host:      "cb.example.com",
		Upstreams: []string{"198.51.100.1:8080"},
		TLS:       domain.TLSOff,
		CircuitBreaker: &domain.CircuitBreakerConfig{
			Zones: []domain.CircuitBreakerZone{{
				KeyBy:          domain.KeyModePerIP,
				StatusCodes:    []int{502, 503},
				ErrorThreshold: 5,
				Window:         "30s",
				BlockDuration:  "1m",
			}},
		},
	}
	if err := vWithCookie.ValidateSite(siteCB); err != nil {
		t.Fatalf("expected valid circuit breaker site, got %v", err)
	}
}

func TestValidateStateMaxSitesAndDuplicateHost(t *testing.T) {
	v := NewValidator(Config{MaxSites: 2})
	st := domain.NewEmptyState()
	st.Sites["s1"] = domain.Site{ID: "s1", Host: "a.example.com", Upstreams: []string{"198.51.100.1:80"}, TLS: domain.TLSOff}
	st.Sites["s2"] = domain.Site{ID: "s2", Host: "A.EXAMPLE.COM", Upstreams: []string{"198.51.100.2:80"}, TLS: domain.TLSOff}
	if err := v.ValidateState(st); !errors.Is(err, domain.ErrPolicyViolation) {
		t.Fatalf("expected duplicate host error, got %v", err)
	}

	st.Sites["s2"] = domain.Site{ID: "s2", Host: "b.example.com", Upstreams: []string{"198.51.100.2:80"}, TLS: domain.TLSOff}
	st.Sites["s3"] = domain.Site{ID: "s3", Host: "c.example.com", Upstreams: []string{"198.51.100.3:80"}, TLS: domain.TLSOff}
	if err := v.ValidateState(st); !errors.Is(err, domain.ErrPolicyViolation) {
		t.Fatalf("expected max_sites error, got %v", err)
	}
}

func TestPolicyNoLeak(t *testing.T) {
	v := NewValidator(Config{AllowContainerIPs: true, CookieSecretConfigured: true})
	site := domain.Site{
		ID:        "bench",
		Host:      "bench.example.com",
		Upstreams: []string{"172.17.0.2:8080"},
		TLS:       domain.TLSAuto,
		Source:    domain.SourceDocker,
	}
	runtime.GC()
	beforeG := runtime.NumGoroutine()

	for i := 0; i < 1000; i++ {
		if err := v.ValidateSite(site); err != nil {
			t.Fatal(err)
		}
	}

	runtime.GC()
	afterG := runtime.NumGoroutine()
	if afterG > beforeG+2 {
		t.Fatalf("goroutine leak: before=%d after=%d", beforeG, afterG)
	}
}

func BenchmarkValidateSite(b *testing.B) {
	v := NewValidator(Config{AllowContainerIPs: true, CookieSecretConfigured: true})
	site := domain.Site{
		ID:        "bench",
		Host:      "bench.example.com",
		Upstreams: []string{"172.17.0.2:8080"},
		TLS:       domain.TLSAuto,
		Source:    domain.SourceDocker,
		RateLimit: &domain.RateLimitConfig{
			Zones: []domain.RateLimitZone{{
				Mode:              domain.KeyModePerIP,
				RequestsPerSecond: 100,
				Burst:             200,
			}},
		},
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := v.ValidateSite(site); err != nil {
			b.Fatal(err)
		}
	}
}
