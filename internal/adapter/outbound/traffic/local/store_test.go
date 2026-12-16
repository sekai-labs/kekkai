package local

import (
	"context"
	"fmt"
	"runtime"
	"testing"
	"time"
)

func TestLocalStoreTokenBucket(t *testing.T) {
	s := NewStore(Config{MaxKeys: 100, KeyTTL: time.Minute, SweepInterval: time.Minute})
	defer s.Close()
	ctx := context.Background()

	allowed, rem, _, err := s.Allow(ctx, "k1", 10, 2)
	if err != nil || !allowed || rem != 1 {
		t.Fatalf("first allow unexpected: %v %d %v", allowed, rem, err)
	}
	allowed, rem, _, err = s.Allow(ctx, "k1", 10, 2)
	if err != nil || !allowed || rem != 0 {
		t.Fatalf("second allow unexpected: %v %d %v", allowed, rem, err)
	}
	allowed, _, retry, err := s.Allow(ctx, "k1", 10, 2)
	if err != nil || allowed || retry <= 0 {
		t.Fatalf("third allow should be rejected: %v %v %v", allowed, retry, err)
	}
}

func TestLocalStoreBoundedMaxKeysAndTTLSweep(t *testing.T) {
	s := NewStore(Config{MaxKeys: 5, KeyTTL: 30 * time.Millisecond, SweepInterval: 10 * time.Millisecond})
	defer s.Close()
	ctx := context.Background()

	for i := 0; i < 20; i++ {
		_, _, _, err := s.Allow(ctx, fmt.Sprintf("key-%d", i), 10, 5)
		if err != nil {
			t.Fatal(err)
		}
	}
	if s.ActiveKeys() > 5 {
		t.Fatalf("expected active keys <= 5, got %d", s.ActiveKeys())
	}

	time.Sleep(60 * time.Millisecond)
	if s.ActiveKeys() != 0 {
		t.Fatalf("expected TTL sweep to clear keys, got %d", s.ActiveKeys())
	}
}

func TestLocalStoreCircuitBreaker(t *testing.T) {
	s := NewStore(Config{MaxKeys: 100, KeyTTL: time.Minute, SweepInterval: time.Minute})
	defer s.Close()
	ctx := context.Background()

	for i := 0; i < 3; i++ {
		if err := s.CircuitRecord(ctx, "cb1", true, 3, time.Second, 30*time.Millisecond); err != nil {
			t.Fatal(err)
		}
	}
	ok, err := s.CircuitAllow(ctx, "cb1", 1)
	if err != nil || ok {
		t.Fatalf("expected open circuit to block, got ok=%v err=%v", ok, err)
	}

	time.Sleep(40 * time.Millisecond)
	ok, err = s.CircuitAllow(ctx, "cb1", 1)
	if err != nil || !ok {
		t.Fatalf("expected half-open probe to be allowed, got ok=%v err=%v", ok, err)
	}
	ok2, err := s.CircuitAllow(ctx, "cb1", 1)
	if err != nil || ok2 {
		t.Fatalf("expected second half-open probe to be blocked, got ok=%v err=%v", ok2, err)
	}

	if err := s.CircuitRecord(ctx, "cb1", false, 3, time.Second, 30*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	ok3, err := s.CircuitAllow(ctx, "cb1", 1)
	if err != nil || !ok3 {
		t.Fatalf("expected closed circuit after successful probe, got ok=%v err=%v", ok3, err)
	}
}

func TestLocalStoreCloseNoGoroutineOrMemoryLeak(t *testing.T) {
	runtime.GC()
	baseG := runtime.NumGoroutine()
	var mBefore, mAfter runtime.MemStats
	runtime.ReadMemStats(&mBefore)

	ctx := context.Background()
	for i := 0; i < 10; i++ {
		s := NewStore(Config{MaxKeys: 50, KeyTTL: 20 * time.Millisecond, SweepInterval: 5 * time.Millisecond})
		for j := 0; j < 20; j++ {
			_, _, _, _ = s.Allow(ctx, fmt.Sprintf("k-%d", j), 100, 10)
		}
		_ = s.Close()
	}

	runtime.GC()
	time.Sleep(20 * time.Millisecond)
	afterG := runtime.NumGoroutine()
	if afterG > baseG+2 {
		t.Fatalf("goroutine leak: before=%d after=%d", baseG, afterG)
	}
	runtime.ReadMemStats(&mAfter)
	if mAfter.HeapAlloc > mBefore.HeapAlloc+8*1024*1024 {
		t.Fatalf("heap growth: before=%d after=%d", mBefore.HeapAlloc, mAfter.HeapAlloc)
	}
}

func BenchmarkLocalStoreAllow(b *testing.B) {
	s := NewStore(Config{MaxKeys: 10000, KeyTTL: time.Minute, SweepInterval: time.Minute})
	defer s.Close()
	ctx := context.Background()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _, _, _ = s.Allow(ctx, "bench-key", 100000, 100000)
	}
}
