package docker

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sekai-labs/kekkai/internal/core/domain"
)

func startMockUnixDockerServer(t *testing.T, handler http.Handler) string {
	t.Helper()
	sockPath := filepath.Join(t.TempDir(), "docker.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	srv := &http.Server{Handler: handler}
	go func() {
		_ = srv.Serve(ln)
	}()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		_ = ln.Close()
	})
	return sockPath
}

func TestListContainersAndLabelMapping(t *testing.T) {
	containers := []containerSummary{
		{
			ID:    "abcdef1234567890",
			Names: []string{"/web-app"},
			State: "running",
			Labels: map[string]string{
				"kekkai.enable":                           "true",
				"kekkai.host":                             "app.example.com",
				"kekkai.port":                             "8080",
				"kekkai.tls":                              "off",
				"kekkai.network":                          "frontend",
				"kekkai.cookie_gate.enabled":              "true",
				"kekkai.cookie_gate.cookie_name":          "kg_tok",
				"kekkai.cookie_gate.paths":                "/admin,/api",
				"kekkai.cookie_gate.exclude_paths":        "/api/health",
				"kekkai.cookie_gate.bind_ip":              "true",
				"kekkai.cookie_gate.reject_status":        "403",
				"kekkai.rate_limit.mode":                  "per_ip",
				"kekkai.rate_limit.rps":                   "25.5",
				"kekkai.rate_limit.burst":                 "50",
				"kekkai.rate_limit.paths":                 "/api/*",
				"kekkai.rate_limit.methods":               "GET,POST",
				"kekkai.rate_limit.use_forwarded_ip":      "true",
				"kekkai.rate_limit.adaptive.enabled":      "true",
				"kekkai.rate_limit.adaptive.min_scale":    "0.25",
				"kekkai.rate_limit.adaptive.cpu_start":    "0.7",
				"kekkai.rate_limit.adaptive.cpu_max":      "0.95",
				"kekkai.circuit_breaker.key_by":           "global",
				"kekkai.circuit_breaker.status_codes":     "500,502,503",
				"kekkai.circuit_breaker.error_threshold":  "5",
				"kekkai.circuit_breaker.window":           "30s",
				"kekkai.circuit_breaker.block_duration":   "60s",
				"kekkai.circuit_breaker.half_open_probes": "2",
				"kekkai.circuit_breaker.block_status":     "503",
			},
			NetworkSettings: networkSettings{
				Networks: map[string]networkEndpoint{
					"backend":  {IPAddress: "10.0.1.5"},
					"frontend": {IPAddress: "172.18.0.10"},
				},
			},
		},
		{
			ID:    "111122223333",
			Names: []string{"/ignored-disabled"},
			Labels: map[string]string{
				"kekkai.enable": "false",
				"kekkai.host":   "disabled.example.com",
			},
		},
		{
			ID:    "444455556666",
			Names: []string{"/ignored-no-host"},
			Labels: map[string]string{
				"kekkai.enable": "true",
			},
		},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /containers/json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(containers)
	})

	sockPath := startMockUnixDockerServer(t, mux)
	p := NewProvider(Config{SocketPath: "unix://" + sockPath})
	if p.Name() != "docker" {
		t.Fatalf("expected name docker, got %q", p.Name())
	}

	sites, err := p.List(context.Background())
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(sites) != 1 {
		t.Fatalf("expected 1 site, got %d", len(sites))
	}

	s := sites[0]
	if s.ID != "web-app" || s.Host != "app.example.com" || s.TLS != domain.TLSOff || s.Source != domain.SourceDocker {
		t.Fatalf("unexpected site core fields: %+v", s)
	}
	if len(s.Upstreams) != 1 || s.Upstreams[0] != "172.18.0.10:8080" {
		t.Fatalf("unexpected upstreams: %+v", s.Upstreams)
	}
	if s.CookieGate == nil || !s.CookieGate.Enabled || s.CookieGate.CookieName != "kg_tok" || !s.CookieGate.BindIP || s.CookieGate.RejectStatus != 403 {
		t.Fatalf("unexpected cookie_gate: %+v", s.CookieGate)
	}
	if s.RateLimit == nil || len(s.RateLimit.Zones) != 1 {
		t.Fatalf("unexpected rate_limit: %+v", s.RateLimit)
	}
	rl := s.RateLimit.Zones[0]
	if rl.Mode != domain.KeyModePerIP || rl.RequestsPerSecond != 25.5 || rl.Burst != 50 || rl.Adaptive == nil || !rl.Adaptive.Enabled {
		t.Fatalf("unexpected rate_limit zone: %+v", rl)
	}
	if s.CircuitBreaker == nil || len(s.CircuitBreaker.Zones) != 1 {
		t.Fatalf("unexpected circuit_breaker: %+v", s.CircuitBreaker)
	}
	cb := s.CircuitBreaker.Zones[0]
	if cb.KeyBy != domain.KeyModeGlobal || cb.ErrorThreshold != 5 || len(cb.StatusCodes) != 3 || cb.BlockStatus != 503 {
		t.Fatalf("unexpected circuit_breaker zone: %+v", cb)
	}
}

func TestMapContainerDefaultTLS(t *testing.T) {
	c := containerSummary{
		ID:    "abc",
		Names: []string{"/app"},
		Labels: map[string]string{
			"kekkai.enable": "true",
			"kekkai.host":   "app.example.com",
			"kekkai.port":   "80",
		},
		NetworkSettings: networkSettings{Networks: map[string]networkEndpoint{"bridge": {IPAddress: "172.17.0.2"}}},
	}
	site, ok := mapContainerToSite(c, "kekkai.", "", "off")
	if !ok || site.TLS != domain.TLSOff {
		t.Fatalf("expected default_tls=off to map to TLS off, got ok=%v site=%+v", ok, site)
	}
	site, ok = mapContainerToSite(c, "kekkai.", "", "auto")
	if !ok || site.TLS != domain.TLSAuto {
		t.Fatalf("expected default_tls=auto to map to TLS auto, got ok=%v site=%+v", ok, site)
	}
	c.Labels["kekkai.tls"] = "off"
	site, ok = mapContainerToSite(c, "kekkai.", "", "auto")
	if !ok || site.TLS != domain.TLSOff {
		t.Fatalf("explicit label should override default_tls, got ok=%v site=%+v", ok, site)
	}
}

func TestListErrorStatus(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /containers/json", func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "daemon error", http.StatusInternalServerError)
	})
	sockPath := startMockUnixDockerServer(t, mux)
	p := NewProvider(Config{SocketPath: sockPath})
	if _, err := p.List(context.Background()); err == nil {
		t.Fatal("expected error for 500 status")
	}
}

func TestWatchDebounce(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /events", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		flusher, _ := w.(http.Flusher)
		for i := 0; i < 5; i++ {
			_, _ = fmt.Fprintf(w, "{\"Type\":\"container\",\"Action\":\"start\"}\n")
			if flusher != nil {
				flusher.Flush()
			}
			time.Sleep(10 * time.Millisecond)
		}
		<-r.Context().Done()
	})

	sockPath := startMockUnixDockerServer(t, mux)
	p := NewProvider(Config{
		SocketPath:       sockPath,
		Debounce:         120 * time.Millisecond,
		ReconnectBackoff: 50 * time.Millisecond,
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ch, err := p.Watch(ctx)
	if err != nil {
		t.Fatalf("Watch: %v", err)
	}

	select {
	case _, ok := <-ch:
		if !ok {
			t.Fatal("watch channel closed unexpectedly")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for debounced event")
	}

	select {
	case <-ch:
		t.Fatal("expected single debounced notification, got extra")
	case <-time.After(200 * time.Millisecond):
	}

	cancel()
	select {
	case _, ok := <-ch:
		if ok {
			t.Fatal("expected channel to close after cancel")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for watch channel close")
	}
}

func TestWatchGoroutineAndMemoryLeak(t *testing.T) {
	var streamCount atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("GET /events", func(w http.ResponseWriter, r *http.Request) {
		streamCount.Add(1)
		w.Header().Set("Content-Type", "application/json")
		flusher, _ := w.(http.Flusher)
		_, _ = fmt.Fprintf(w, "{\"Type\":\"container\",\"Action\":\"start\"}\n")
		if flusher != nil {
			flusher.Flush()
		}
		<-r.Context().Done()
	})

	sockPath := startMockUnixDockerServer(t, mux)
	p := NewProvider(Config{
		SocketPath:       sockPath,
		Debounce:         30 * time.Millisecond,
		ReconnectBackoff: 20 * time.Millisecond,
	})

	runtime.GC()
	baseGoroutines := runtime.NumGoroutine()
	var mBefore, mAfter runtime.MemStats
	runtime.ReadMemStats(&mBefore)

	for i := 0; i < 10; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		ch, err := p.Watch(ctx)
		if err != nil {
			t.Fatalf("Watch: %v", err)
		}
		select {
		case <-ch:
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for event")
		}
		cancel()
		for range ch {
		}
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= baseGoroutines+2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	afterGoroutines := runtime.NumGoroutine()
	if afterGoroutines > baseGoroutines+2 {
		t.Fatalf("goroutine leak: before=%d after=%d", baseGoroutines, afterGoroutines)
	}

	runtime.GC()
	runtime.ReadMemStats(&mAfter)
	if mAfter.HeapAlloc > mBefore.HeapAlloc+8<<20 {
		t.Fatalf("unexpected heap growth: before=%d after=%d", mBefore.HeapAlloc, mAfter.HeapAlloc)
	}
}

func BenchmarkMapContainerToSite(b *testing.B) {
	c := containerSummary{
		ID:    "abcdef1234567890",
		Names: []string{"/web-app"},
		Labels: map[string]string{
			"kekkai.enable":                          "true",
			"kekkai.host":                            "app.example.com",
			"kekkai.port":                            "8080",
			"kekkai.cookie_gate.enabled":             "true",
			"kekkai.cookie_gate.cookie_name":         "kg_tok",
			"kekkai.rate_limit.mode":                 "per_ip",
			"kekkai.rate_limit.rps":                  "25",
			"kekkai.rate_limit.burst":                "50",
			"kekkai.circuit_breaker.key_by":          "global",
			"kekkai.circuit_breaker.status_codes":    "500,502,503",
			"kekkai.circuit_breaker.error_threshold": "5",
		},
		NetworkSettings: networkSettings{
			Networks: map[string]networkEndpoint{
				"bridge": {IPAddress: "172.17.0.2"},
			},
		},
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, ok := mapContainerToSite(c, defaultLabelPrefix, "", "off"); !ok {
			b.Fatal("expected site")
		}
	}
}

func BenchmarkListContainers(b *testing.B) {
	containers := make([]containerSummary, 20)
	for i := range containers {
		containers[i] = containerSummary{
			ID:    fmt.Sprintf("id-%d", i),
			Names: []string{fmt.Sprintf("/svc-%d", i)},
			Labels: map[string]string{
				"kekkai.enable": "true",
				"kekkai.host":   fmt.Sprintf("svc-%d.example.com", i),
				"kekkai.port":   "8080",
			},
			NetworkSettings: networkSettings{
				Networks: map[string]networkEndpoint{
					"bridge": {IPAddress: fmt.Sprintf("172.17.0.%d", i+2)},
				},
			},
		}
	}
	payload, _ := json.Marshal(containers)

	sockPath := filepath.Join(b.TempDir(), "docker.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		b.Fatalf("listen unix: %v", err)
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(payload)
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	b.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})

	p := NewProvider(Config{SocketPath: sockPath})
	ctx := context.Background()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := p.List(ctx); err != nil {
			b.Fatal(err)
		}
	}
}
