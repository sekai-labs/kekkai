package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/sekai-labs/kekkai/internal/core/domain"
)

type memStateRepo struct {
	mu      sync.RWMutex
	state   domain.State
	commit  func(domain.State) error
	commits int
}

func newMemStateRepo() *memStateRepo {
	return &memStateRepo{state: domain.NewEmptyState()}
}

func (r *memStateRepo) Current() domain.State {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.state.Clone()
}

func (r *memStateRepo) Commit(next domain.State) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.commits++
	if r.commit != nil {
		if err := r.commit(next); err != nil {
			return err
		}
	}
	r.state = next.Clone()
	return nil
}

type stubCompiler struct {
	err error
}

func (c *stubCompiler) Compile(st domain.State) ([]byte, string, error) {
	if c.err != nil {
		return nil, "", c.err
	}
	b, err := json.Marshal(st.SortedSites())
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(b)
	return b, hex.EncodeToString(sum[:]), nil
}

type stubProxy struct {
	mu      sync.Mutex
	loads   [][]byte
	loadErr error
	onLoad  func([]byte) error
}

func (p *stubProxy) Load(cfgJSON []byte) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	cp := append([]byte(nil), cfgJSON...)
	p.loads = append(p.loads, cp)
	if p.onLoad != nil {
		return p.onLoad(cp)
	}
	return p.loadErr
}

func (p *stubProxy) loadCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.loads)
}

func (p *stubProxy) lastLoad() []byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.loads) == 0 {
		return nil
	}
	return p.loads[len(p.loads)-1]
}

type stubPolicy struct {
	err        error
	siteErrors map[string]error
}

func (p *stubPolicy) ValidateSite(site domain.Site) error {
	if p.siteErrors != nil {
		if err, ok := p.siteErrors[site.ID]; ok {
			return err
		}
	}
	return p.err
}

func (p *stubPolicy) ValidateStream(stream domain.Stream) error {
	return p.err
}

func (p *stubPolicy) ValidateState(st domain.State) error {
	return p.err
}

type stubAudit struct {
	mu     sync.Mutex
	events []domain.AuditEvent
}

func (a *stubAudit) Log(ev domain.AuditEvent) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = append(a.events, ev)
	return nil
}

func (a *stubAudit) Close() error {
	return nil
}

type stubMetrics struct {
	mu          sync.Mutex
	reloads     []string
	sitesActive int
}

func (m *stubMetrics) RecordRequest(method, route string, status int, d time.Duration) {}

func (m *stubMetrics) RecordReload(result string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reloads = append(m.reloads, result)
}

func (m *stubMetrics) SetSitesActive(n int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sitesActive = n
}

func (m *stubMetrics) RecordRateLimitRejection(scope string) {}

func (m *stubMetrics) RecordTrafficDecision(module, result string) {}

func (m *stubMetrics) UpdateHealth(snap domain.HealthSnapshot) {}

type stubHealth struct {
	review domain.ResourceReview
}

func (h *stubHealth) Snapshot() domain.HealthSnapshot {
	return h.review.Snapshot
}

func (h *stubHealth) Review(activeSites, maxSites, activeKeys, maxKeys int, adaptive *domain.AdaptiveConfig) domain.ResourceReview {
	out := h.review
	out.ActiveSites = activeSites
	out.MaxSites = maxSites
	out.ActiveKeys = activeKeys
	out.MaxKeys = maxKeys
	return out
}

func (h *stubHealth) AdaptiveScale(cfg domain.AdaptiveConfig) float64 {
	return 1.0
}

func (h *stubHealth) IncInflight() {}

func (h *stubHealth) DecInflight() {}

func (h *stubHealth) Inflight() int64 { return 0 }

type stubTraffic struct {
	activeKeys int
	maxKeys    int
}

func (t *stubTraffic) Allow(ctx context.Context, key string, rps float64, burst int) (bool, int, time.Duration, error) {
	return true, burst, 0, nil
}

func (t *stubTraffic) CircuitAllow(ctx context.Context, key string, halfOpenProbes int) (bool, error) {
	return true, nil
}

func (t *stubTraffic) CircuitRecord(ctx context.Context, key string, isErr bool, threshold int, window, blockDur time.Duration) error {
	return nil
}

func (t *stubTraffic) ActiveKeys() int { return t.activeKeys }

func (t *stubTraffic) MaxKeys() int { return t.maxKeys }

func (t *stubTraffic) Close() error { return nil }

func TestNewSiteServiceValidation(t *testing.T) {
	if _, err := NewSiteService(SiteServiceConfig{}); err == nil {
		t.Fatal("expected error for missing dependencies")
	}
}

func TestSiteServiceCRUDAndApply(t *testing.T) {
	repo := newMemStateRepo()
	proxy := &stubProxy{}
	audit := &stubAudit{}
	metrics := &stubMetrics{}

	svc, err := NewSiteService(SiteServiceConfig{
		Repo:     repo,
		Compiler: &stubCompiler{},
		Proxy:    proxy,
		Policy:   &stubPolicy{},
		Audit:    audit,
		Metrics:  metrics,
		MaxSites: 100,
	})
	if err != nil {
		t.Fatalf("NewSiteService: %v", err)
	}

	ctx := context.Background()
	site := domain.Site{
		ID:        "app",
		Host:      "app.example.com",
		Upstreams: []string{"10.0.0.1:8080"},
		TLS:       domain.TLSAuto,
	}

	hash, err := svc.PutSite(ctx, "admin", site)
	if err != nil {
		t.Fatalf("PutSite: %v", err)
	}
	if hash == "" {
		t.Fatal("expected non-empty config hash")
	}

	got, err := svc.GetSite("app")
	if err != nil {
		t.Fatalf("GetSite: %v", err)
	}
	if got.EffectiveSource() != domain.SourceAPI {
		t.Fatalf("expected SourceAPI, got %q", got.EffectiveSource())
	}

	if len(svc.ListSites()) != 1 {
		t.Fatalf("expected 1 site, got %d", len(svc.ListSites()))
	}

	if _, err := svc.DeleteSite(ctx, "admin", "missing"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}

	if _, err := svc.DeleteSite(ctx, "admin", "app"); err != nil {
		t.Fatalf("DeleteSite: %v", err)
	}
	if len(svc.ListSites()) != 0 {
		t.Fatalf("expected 0 sites after delete, got %d", len(svc.ListSites()))
	}

	_, err = svc.ApplySites(ctx, "admin", []domain.Site{
		{ID: "s1", Host: "s1.example.com", Upstreams: []string{"10.0.0.2:80"}, TLS: domain.TLSOff},
		{ID: "s1", Host: "s2.example.com", Upstreams: []string{"10.0.0.3:80"}, TLS: domain.TLSOff},
	})
	if !errors.Is(err, domain.ErrBadRequest) {
		t.Fatalf("expected ErrBadRequest for duplicate id, got %v", err)
	}

	if _, err := svc.ApplySites(ctx, "admin", []domain.Site{
		{ID: "s1", Host: "s1.example.com", Upstreams: []string{"10.0.0.2:80"}, TLS: domain.TLSOff},
	}); err != nil {
		t.Fatalf("ApplySites: %v", err)
	}
	if metrics.sitesActive != 1 {
		t.Fatalf("expected sitesActive=1, got %d", metrics.sitesActive)
	}
}

func TestSiteServiceRollbackAndErrors(t *testing.T) {
	ctx := context.Background()

	t.Run("policy violation", func(t *testing.T) {
		repo := newMemStateRepo()
		proxy := &stubProxy{}
		metrics := &stubMetrics{}
		audit := &stubAudit{}
		svc, err := NewSiteService(SiteServiceConfig{
			Repo:     repo,
			Compiler: &stubCompiler{},
			Proxy:    proxy,
			Policy:   &stubPolicy{err: errors.New("bad host")},
			Metrics:  metrics,
			Audit:    audit,
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = svc.PutSite(ctx, "key1", domain.Site{ID: "a", Host: "bad", Upstreams: []string{"1.2.3.4:80"}, TLS: domain.TLSOff})
		if !errors.Is(err, domain.ErrPolicyViolation) {
			t.Fatalf("expected ErrPolicyViolation, got %v", err)
		}
		if proxy.loadCount() != 0 {
			t.Fatalf("expected 0 proxy loads, got %d", proxy.loadCount())
		}
		if metrics.reloads[0] != "policy_denied" {
			t.Fatalf("expected policy_denied metric, got %v", metrics.reloads)
		}
		if audit.events[0].Result != "denied" {
			t.Fatalf("expected denied audit event, got %v", audit.events[0])
		}
	})

	t.Run("proxy load error", func(t *testing.T) {
		repo := newMemStateRepo()
		proxy := &stubProxy{loadErr: errors.New("caddy reject")}
		svc, err := NewSiteService(SiteServiceConfig{
			Repo:     repo,
			Compiler: &stubCompiler{},
			Proxy:    proxy,
			Policy:   &stubPolicy{},
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = svc.PutSite(ctx, "key1", domain.Site{ID: "a", Host: "a.example.com", Upstreams: []string{"1.2.3.4:80"}, TLS: domain.TLSOff})
		if !errors.Is(err, domain.ErrProxyLoad) {
			t.Fatalf("expected ErrProxyLoad, got %v", err)
		}
		if len(svc.ListSites()) != 0 {
			t.Fatal("expected state not committed on proxy error")
		}
	})

	t.Run("commit error rolls back proxy", func(t *testing.T) {
		repo := newMemStateRepo()
		proxy := &stubProxy{}
		compiler := &stubCompiler{}
		svc, err := NewSiteService(SiteServiceConfig{
			Repo:     repo,
			Compiler: compiler,
			Proxy:    proxy,
			Policy:   &stubPolicy{},
		})
		if err != nil {
			t.Fatal(err)
		}

		initial := domain.Site{ID: "init", Host: "init.example.com", Upstreams: []string{"10.0.0.1:80"}, TLS: domain.TLSOff}
		if _, err := svc.PutSite(ctx, "k", initial); err != nil {
			t.Fatal(err)
		}
		prevJSON, _, _ := compiler.Compile(repo.Current())

		repo.commit = func(domain.State) error {
			return errors.New("disk full")
		}
		_, err = svc.PutSite(ctx, "k", domain.Site{ID: "next", Host: "next.example.com", Upstreams: []string{"10.0.0.2:80"}, TLS: domain.TLSOff})
		if !errors.Is(err, domain.ErrStatePersist) {
			t.Fatalf("expected ErrStatePersist, got %v", err)
		}
		if string(proxy.lastLoad()) != string(prevJSON) {
			t.Fatalf("expected proxy rollback to %s, got %s", prevJSON, proxy.lastLoad())
		}
	})
}

func TestSiteServiceReconcileDiscoveredPreservesSources(t *testing.T) {
	ctx := context.Background()
	repo := newMemStateRepo()
	proxy := &stubProxy{}
	svc, err := NewSiteService(SiteServiceConfig{
		Repo:     repo,
		Compiler: &stubCompiler{},
		Proxy:    proxy,
		Policy:   &stubPolicy{},
	})
	if err != nil {
		t.Fatal(err)
	}

	apiSite := domain.Site{
		ID:        "api-site",
		Host:      "api.example.com",
		Upstreams: []string{"10.0.0.1:80"},
		TLS:       domain.TLSAuto,
		Source:    domain.SourceAPI,
	}
	if _, err := svc.PutSite(ctx, "admin", apiSite); err != nil {
		t.Fatal(err)
	}

	discovered := []domain.Site{
		{ID: "api-site", Host: "hijack.example.com", Upstreams: []string{"172.17.0.9:80"}, TLS: domain.TLSOff},
		{ID: "web-1", Host: "web1.example.com", Upstreams: []string{"172.17.0.2:8080"}, TLS: domain.TLSOff},
	}
	if _, err := svc.ReconcileDiscovered(ctx, domain.SourceDocker, discovered); err != nil {
		t.Fatalf("ReconcileDiscovered: %v", err)
	}

	gotAPI, err := svc.GetSite("api-site")
	if err != nil {
		t.Fatal(err)
	}
	if gotAPI.Host != "api.example.com" || gotAPI.EffectiveSource() != domain.SourceAPI {
		t.Fatalf("API site was overwritten: %+v", gotAPI)
	}

	gotDocker, err := svc.GetSite("web-1")
	if err != nil {
		t.Fatal(err)
	}
	if gotDocker.EffectiveSource() != domain.SourceDocker {
		t.Fatalf("expected SourceDocker, got %q", gotDocker.EffectiveSource())
	}

	loadsBefore := proxy.loadCount()
	hash, err := svc.ReconcileDiscovered(ctx, domain.SourceDocker, discovered)
	if err != nil {
		t.Fatal(err)
	}
	if hash != "" || proxy.loadCount() != loadsBefore {
		t.Fatal("expected no-op when discovered sites are unchanged")
	}

	if _, err := svc.ReconcileDiscovered(ctx, domain.SourceDocker, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.GetSite("web-1"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected docker site removed, got err=%v", err)
	}
	if _, err := svc.GetSite("api-site"); err != nil {
		t.Fatalf("expected api site preserved, got err=%v", err)
	}
}

func TestSiteServiceReconcileDiscoveredSkipsInvalid(t *testing.T) {
	ctx := context.Background()
	repo := newMemStateRepo()
	proxy := &stubProxy{}
	audit := &stubAudit{}
	policy := &stubPolicy{siteErrors: map[string]error{"bad": errors.New("policy violation: private upstream")}}
	svc, err := NewSiteService(SiteServiceConfig{
		Repo:     repo,
		Compiler: &stubCompiler{},
		Proxy:    proxy,
		Policy:   policy,
		Audit:    audit,
		MaxSites: 10,
	})
	if err != nil {
		t.Fatal(err)
	}

	discovered := []domain.Site{
		{ID: "good", Host: "good.example.com", Upstreams: []string{"172.17.0.2:80"}, TLS: domain.TLSOff},
		{ID: "bad", Host: "bad.example.com", Upstreams: []string{"10.0.0.5:80"}, TLS: domain.TLSOff},
	}
	if _, err := svc.ReconcileDiscovered(ctx, domain.SourceDocker, discovered); err != nil {
		t.Fatalf("ReconcileDiscovered: %v", err)
	}
	if _, err := svc.GetSite("good"); err != nil {
		t.Fatalf("expected valid discovered site to be applied, got %v", err)
	}
	if _, err := svc.GetSite("bad"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected invalid discovered site to be skipped, got %v", err)
	}
	foundSkip := false
	for _, ev := range audit.events {
		if ev.Action == "discovery.skip" && ev.SiteID == "bad" && ev.Result == "denied" {
			foundSkip = true
		}
	}
	if !foundSkip {
		t.Fatalf("expected discovery.skip audit event, got %+v", audit.events)
	}
}

func TestSiteServiceReviewResourcesAndConcurrency(t *testing.T) {
	ctx := context.Background()
	repo := newMemStateRepo()
	svc, err := NewSiteService(SiteServiceConfig{
		Repo:     repo,
		Compiler: &stubCompiler{},
		Proxy:    &stubProxy{},
		Policy:   &stubPolicy{},
		Health:   &stubHealth{review: domain.ResourceReview{Status: "ok", AdaptiveScale: 0.75}},
		Traffic:  &stubTraffic{activeKeys: 42, maxKeys: 1000},
		MaxSites: 50,
	})
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			id := fmt.Sprintf("site-%d", idx)
			_, err := svc.PutSite(ctx, "worker", domain.Site{
				ID:        id,
				Host:      id + ".example.com",
				Upstreams: []string{"10.0.0.1:80"},
				TLS:       domain.TLSOff,
			})
			if err != nil {
				t.Errorf("PutSite %s: %v", id, err)
			}
		}(i)
	}
	wg.Wait()

	rev := svc.ReviewResources()
	if rev.ActiveSites != 16 || rev.MaxSites != 50 || rev.ActiveKeys != 42 || rev.MaxKeys != 1000 || rev.AdaptiveScale != 0.75 {
		t.Fatalf("unexpected ResourceReview: %+v", rev)
	}
}

func TestSiteServiceNoGoroutineOrMemoryLeak(t *testing.T) {
	runtime.GC()
	baseGoroutines := runtime.NumGoroutine()

	repo := newMemStateRepo()
	svc, err := NewSiteService(SiteServiceConfig{
		Repo:     repo,
		Compiler: &stubCompiler{},
		Proxy:    &stubProxy{},
		Policy:   &stubPolicy{},
		Audit:    &stubAudit{},
		Metrics:  &stubMetrics{},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	for i := range 100 {
		site := domain.Site{
			ID:        fmt.Sprintf("site-%d", i%10),
			Host:      "bench.example.com",
			Upstreams: []string{"10.0.0.1:8080"},
			TLS:       domain.TLSOff,
		}
		if _, err := svc.PutSite(ctx, "bench", site); err != nil {
			t.Fatal(err)
		}
	}

	runtime.GC()
	var ms1 runtime.MemStats
	runtime.ReadMemStats(&ms1)

	for i := range 500 {
		site := domain.Site{
			ID:        fmt.Sprintf("site-%d", i%10),
			Host:      "bench.example.com",
			Upstreams: []string{"10.0.0.1:8080"},
			TLS:       domain.TLSOff,
		}
		if _, err := svc.PutSite(ctx, "bench", site); err != nil {
			t.Fatal(err)
		}
	}

	runtime.GC()
	var ms2 runtime.MemStats
	runtime.ReadMemStats(&ms2)

	afterGoroutines := runtime.NumGoroutine()
	if afterGoroutines > baseGoroutines+2 {
		t.Fatalf("goroutine leak: before=%d after=%d", baseGoroutines, afterGoroutines)
	}
	if ms2.HeapObjects > ms1.HeapObjects+2000 {
		t.Fatalf("heap objects grew unexpectedly: before=%d after=%d", ms1.HeapObjects, ms2.HeapObjects)
	}
	if ms2.HeapAlloc > ms1.HeapAlloc+4*1024*1024 {
		t.Fatalf("heap alloc grew unexpectedly: before=%d after=%d", ms1.HeapAlloc, ms2.HeapAlloc)
	}
}

func BenchmarkSiteServicePutSite(b *testing.B) {
	repo := newMemStateRepo()
	svc, err := NewSiteService(SiteServiceConfig{
		Repo:     repo,
		Compiler: &stubCompiler{},
		Proxy:    &stubProxy{},
		Policy:   &stubPolicy{},
	})
	if err != nil {
		b.Fatal(err)
	}
	ctx := context.Background()
	site := domain.Site{
		ID:        "bench",
		Host:      "bench.example.com",
		Upstreams: []string{"10.0.0.1:8080"},
		TLS:       domain.TLSAuto,
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := svc.PutSite(ctx, "bench", site); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSiteServiceReconcileDiscovered(b *testing.B) {
	repo := newMemStateRepo()
	svc, err := NewSiteService(SiteServiceConfig{
		Repo:     repo,
		Compiler: &stubCompiler{},
		Proxy:    &stubProxy{},
		Policy:   &stubPolicy{},
	})
	if err != nil {
		b.Fatal(err)
	}
	ctx := context.Background()
	discovered := make([]domain.Site, 20)
	for i := range discovered {
		discovered[i] = domain.Site{
			ID:        fmt.Sprintf("c-%d", i),
			Host:      fmt.Sprintf("c-%d.example.com", i),
			Upstreams: []string{"172.17.0.2:80"},
			TLS:       domain.TLSOff,
		}
	}
	if _, err := svc.ReconcileDiscovered(ctx, domain.SourceDocker, discovered); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := svc.ReconcileDiscovered(ctx, domain.SourceDocker, discovered); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSiteServiceListSites(b *testing.B) {
	repo := newMemStateRepo()
	svc, err := NewSiteService(SiteServiceConfig{
		Repo:     repo,
		Compiler: &stubCompiler{},
		Proxy:    &stubProxy{},
		Policy:   &stubPolicy{},
	})
	if err != nil {
		b.Fatal(err)
	}
	ctx := context.Background()
	for i := range 50 {
		if _, err := svc.PutSite(ctx, "bench", domain.Site{
			ID:        fmt.Sprintf("s-%02d", i),
			Host:      fmt.Sprintf("s-%02d.example.com", i),
			Upstreams: []string{"10.0.0.1:80"},
			TLS:       domain.TLSOff,
		}); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		_ = svc.ListSites()
	}
}
