package service

import (
	"context"
	"errors"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sekai-labs/kekkai/internal/core/domain"
)

type stubDiscoveryProvider struct {
	name     string
	sites    []domain.Site
	listErr  error
	watchErr error
	ch       chan struct{}
	lists    atomic.Int64
}

func (p *stubDiscoveryProvider) Name() string { return p.name }

func (p *stubDiscoveryProvider) List(ctx context.Context) ([]domain.Site, error) {
	p.lists.Add(1)
	if p.listErr != nil {
		return nil, p.listErr
	}
	out := make([]domain.Site, len(p.sites))
	for i, s := range p.sites {
		out[i] = s.Clone()
	}
	return out, nil
}

func (p *stubDiscoveryProvider) Watch(ctx context.Context) (<-chan struct{}, error) {
	if p.watchErr != nil {
		return nil, p.watchErr
	}
	return p.ch, nil
}

type stubReconciler struct {
	calls atomic.Int64
	err   error
}

func (r *stubReconciler) ReconcileDiscovered(ctx context.Context, source domain.SiteSource, discovered []domain.Site) (string, error) {
	r.calls.Add(1)
	return "hash", r.err
}

func TestNewDiscoveryServiceValidation(t *testing.T) {
	if _, err := NewDiscoveryService(DiscoveryServiceConfig{}); err == nil {
		t.Fatal("expected error for missing provider/reconciler")
	}
}

func TestDiscoveryServiceDebounceAndCancel(t *testing.T) {
	ch := make(chan struct{}, 16)
	prov := &stubDiscoveryProvider{
		name: "docker",
		sites: []domain.Site{
			{ID: "c1", Host: "c1.example.com", Upstreams: []string{"172.17.0.2:80"}, TLS: domain.TLSOff},
		},
		ch: ch,
	}
	rec := &stubReconciler{}

	svc, err := NewDiscoveryService(DiscoveryServiceConfig{
		Provider:   prov,
		Reconciler: rec,
		Source:     domain.SourceDocker,
		Debounce:   20 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- svc.Run(ctx)
	}()

	deadline := time.Now().Add(500 * time.Millisecond)
	for rec.calls.Load() < 1 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if rec.calls.Load() != 1 {
		t.Fatalf("expected 1 initial reconcile call, got %d", rec.calls.Load())
	}

	for range 5 {
		ch <- struct{}{}
	}

	deadline = time.Now().Add(500 * time.Millisecond)
	for rec.calls.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(40 * time.Millisecond)
	if rec.calls.Load() != 2 {
		t.Fatalf("expected burst debounced into 1 additional call (total 2), got %d", rec.calls.Load())
	}

	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

func TestDiscoveryServiceWatchClosedFlushesPending(t *testing.T) {
	ch := make(chan struct{}, 4)
	prov := &stubDiscoveryProvider{name: "docker", ch: ch}
	rec := &stubReconciler{}

	svc, err := NewDiscoveryService(DiscoveryServiceConfig{
		Provider:   prov,
		Reconciler: rec,
		Debounce:   200 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	ch <- struct{}{}
	close(ch)

	if err := svc.Run(ctx); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if rec.calls.Load() != 2 {
		t.Fatalf("expected initial + flushed reconcile (2), got %d", rec.calls.Load())
	}
}

func TestDiscoveryServiceReportsErrors(t *testing.T) {
	ch := make(chan struct{})
	close(ch)
	prov := &stubDiscoveryProvider{
		name:    "docker",
		listErr: errors.New("socket down"),
		ch:      ch,
	}
	rec := &stubReconciler{}
	var errCount atomic.Int64

	svc, err := NewDiscoveryService(DiscoveryServiceConfig{
		Provider:   prov,
		Reconciler: rec,
		OnError: func(error) {
			errCount.Add(1)
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := svc.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if errCount.Load() != 1 {
		t.Fatalf("expected 1 reported error, got %d", errCount.Load())
	}
}

func TestDiscoveryServiceNoGoroutineOrMemoryLeak(t *testing.T) {
	runtime.GC()
	baseGoroutines := runtime.NumGoroutine()

	runCycle := func() {
		ch := make(chan struct{}, 8)
		prov := &stubDiscoveryProvider{name: "docker", ch: ch}
		rec := &stubReconciler{}
		svc, err := NewDiscoveryService(DiscoveryServiceConfig{
			Provider:   prov,
			Reconciler: rec,
			Debounce:   5 * time.Millisecond,
		})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- svc.Run(ctx) }()
		ch <- struct{}{}
		time.Sleep(10 * time.Millisecond)
		cancel()
		<-done
	}

	for range 10 {
		runCycle()
	}

	runtime.GC()
	var ms1 runtime.MemStats
	runtime.ReadMemStats(&ms1)

	for range 50 {
		runCycle()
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

func BenchmarkDiscoveryServiceSyncOnce(b *testing.B) {
	prov := &stubDiscoveryProvider{
		name: "docker",
		sites: []domain.Site{
			{ID: "c1", Host: "c1.example.com", Upstreams: []string{"172.17.0.2:80"}, TLS: domain.TLSOff},
		},
	}
	rec := &stubReconciler{}
	svc, err := NewDiscoveryService(DiscoveryServiceConfig{
		Provider:   prov,
		Reconciler: rec,
	})
	if err != nil {
		b.Fatal(err)
	}
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if err := svc.SyncOnce(ctx); err != nil {
			b.Fatal(err)
		}
	}
}
