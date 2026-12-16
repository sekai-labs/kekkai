package prometheus

import (
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/sekai-labs/kekkai/internal/core/domain"
)

func TestCollectorMetricsAndHealth(t *testing.T) {
	c := NewCollector()
	c.RecordRequest("GET", "/v1/sites", 200, 15*time.Millisecond)
	c.RecordReload("ok")
	c.SetSitesActive(3)
	c.RecordRateLimitRejection("ip")
	c.RecordTrafficDecision("rate_limit", "allow")
	c.UpdateHealth(domain.HealthSnapshot{
		CPURatio:        0.42,
		MemRatio:        0.55,
		ProcessRSSBytes: 1024000,
		HeapAllocBytes:  512000,
		HeapSysBytes:    2048000,
		MemoryLimit:     4096000,
		Goroutines:      12,
		Inflight:        4,
		NumGC:           7,
	})

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	c.Handler(false).ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	body := rec.Body.String()
	expected := []string{
		"kekkai_api_requests_total",
		"kekkai_caddy_reloads_total",
		"kekkai_sites_active 3",
		"kekkai_rate_limit_rejections_total",
		"kekkai_traffic_decisions_total",
		"kekkai_health_cpu_ratio 0.42",
		"kekkai_health_mem_ratio 0.55",
		"kekkai_health_inflight 4",
	}
	for _, want := range expected {
		if !strings.Contains(body, want) {
			t.Fatalf("missing metric %q in output:\n%s", want, body)
		}
	}
}

func TestCollectorNoLeak(t *testing.T) {
	c := NewCollector()
	runtime.GC()
	beforeG := runtime.NumGoroutine()

	snap := domain.HealthSnapshot{CPURatio: 0.1, MemRatio: 0.2, Goroutines: 5}
	for i := 0; i < 1000; i++ {
		c.UpdateHealth(snap)
		c.RecordTrafficDecision("circuit_breaker", "allow")
	}

	runtime.GC()
	afterG := runtime.NumGoroutine()
	if afterG > beforeG+2 {
		t.Fatalf("goroutine leak: before=%d after=%d", beforeG, afterG)
	}
}

func BenchmarkCollectorUpdateHealth(b *testing.B) {
	c := NewCollector()
	snap := domain.HealthSnapshot{CPURatio: 0.25, MemRatio: 0.5, Goroutines: 10, Inflight: 3}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c.UpdateHealth(snap)
	}
}
