package syshealth

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/sekai-labs/kekkai/internal/core/domain"
)

func writeTestFile(t *testing.T, dir, rel, content string) {
	t.Helper()
	p := filepath.Join(dir, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestSamplerCgroupV2AndEWMA(t *testing.T) {
	root := t.TempDir()
	cg2 := filepath.Join(root, "cg2")
	cg1 := filepath.Join(root, "cg1")
	proc := filepath.Join(root, "proc")

	writeTestFile(t, cg2, "memory.max", "1000\n")
	writeTestFile(t, cg2, "memory.current", "600\n")
	writeTestFile(t, cg2, "memory.stat", "inactive_file 100\n")
	writeTestFile(t, cg2, "cpu.max", "200000 100000\n")
	writeTestFile(t, cg2, "cpu.stat", "usage_usec 1000000\n")
	writeTestFile(t, proc, "self/status", "Name:\tkekkai\nVmRSS:\t2048 kB\n")

	s := NewSampler(Config{
		SampleInterval: 50 * time.Millisecond,
		EWMAAlpha:      0.5,
		CgroupV2Dir:    cg2,
		CgroupV1Dir:    cg1,
		ProcDir:        proc,
	})
	defer s.Stop()

	snap := s.Snapshot()
	if snap.MemorySource != "cgroup_v2" {
		t.Fatalf("expected cgroup_v2 memory source, got %q", snap.MemorySource)
	}
	if snap.CPUSource != "cgroup_v2" {
		t.Fatalf("expected cgroup_v2 cpu source, got %q", snap.CPUSource)
	}
	if snap.MemRatio < 0.49 || snap.MemRatio > 0.51 {
		t.Fatalf("expected mem ratio ~0.5, got %v", snap.MemRatio)
	}
	if snap.ProcessRSSBytes != 2048*1024 {
		t.Fatalf("expected rss 2097152, got %d", snap.ProcessRSSBytes)
	}

	writeTestFile(t, cg2, "memory.current", "900\n")
	writeTestFile(t, cg2, "cpu.stat", "usage_usec 1500000\n")
	time.Sleep(10 * time.Millisecond)
	snap2 := s.SampleNow()
	if snap2.MemRatio <= snap.MemRatio {
		t.Fatalf("expected smoothed mem ratio to increase: %v -> %v", snap.MemRatio, snap2.MemRatio)
	}
	if snap2.MemRatio >= 0.8 {
		t.Fatalf("expected EWMA smoothing below raw 0.8, got %v", snap2.MemRatio)
	}
}

func TestSamplerConfiguredMemoryLimit(t *testing.T) {
	root := t.TempDir()
	proc := filepath.Join(root, "proc")
	writeTestFile(t, proc, "meminfo", "MemTotal:       4000 kB\nMemAvailable:   1000 kB\n")
	s := NewSampler(Config{
		SampleInterval:   time.Minute,
		EWMAAlpha:        1,
		MemoryLimitBytes: 2048 * 1024,
		CgroupV2Dir:      filepath.Join(root, "cg2"),
		CgroupV1Dir:      filepath.Join(root, "cg1"),
		ProcDir:          proc,
	})
	defer s.Stop()
	snap := s.Snapshot()
	if snap.MemorySource != "config" {
		t.Fatalf("expected config memory source, got %q", snap.MemorySource)
	}
	if snap.MemoryLimit != 2048*1024 {
		t.Fatalf("expected configured limit, got %d", snap.MemoryLimit)
	}
	if snap.MemRatio != 1 {
		t.Fatalf("expected clamped ratio 1 for usage above limit, got %v", snap.MemRatio)
	}
}

func TestSamplerCgroupV1Fallback(t *testing.T) {
	root := t.TempDir()
	cg2 := filepath.Join(root, "cg2")
	cg1 := filepath.Join(root, "cg1")
	proc := filepath.Join(root, "proc")

	writeTestFile(t, cg1, "memory/memory.limit_in_bytes", "2000\n")
	writeTestFile(t, cg1, "memory/memory.usage_in_bytes", "1000\n")
	writeTestFile(t, cg1, "cpuacct/cpuacct.usage", "500000000\n")
	writeTestFile(t, cg1, "cpu/cpu.cfs_quota_us", "100000\n")
	writeTestFile(t, cg1, "cpu/cpu.cfs_period_us", "100000\n")

	s := NewSampler(Config{
		EWMAAlpha:   1.0,
		CgroupV2Dir: cg2,
		CgroupV1Dir: cg1,
		ProcDir:     proc,
	})
	defer s.Stop()

	snap := s.Snapshot()
	if snap.MemorySource != "cgroup_v1" {
		t.Fatalf("expected cgroup_v1 memory source, got %q", snap.MemorySource)
	}
	if snap.CPUSource != "cgroup_v1" {
		t.Fatalf("expected cgroup_v1 cpu source, got %q", snap.CPUSource)
	}
	if snap.MemRatio != 0.5 {
		t.Fatalf("expected mem ratio 0.5, got %v", snap.MemRatio)
	}
}

func TestSamplerProcFallback(t *testing.T) {
	root := t.TempDir()
	cg2 := filepath.Join(root, "cg2")
	cg1 := filepath.Join(root, "cg1")
	proc := filepath.Join(root, "proc")

	writeTestFile(t, proc, "meminfo", "MemTotal:       10000 kB\nMemFree:         2000 kB\nMemAvailable:    2500 kB\n")
	writeTestFile(t, proc, "stat", "cpu  100 0 100 800 0 0 0 0 0 0\n")

	s := NewSampler(Config{
		EWMAAlpha:   1.0,
		CgroupV2Dir: cg2,
		CgroupV1Dir: cg1,
		ProcDir:     proc,
	})
	defer s.Stop()

	snap := s.Snapshot()
	if snap.MemorySource != "proc_meminfo" {
		t.Fatalf("expected proc_meminfo, got %q", snap.MemorySource)
	}
	if snap.CPUSource != "proc_stat" {
		t.Fatalf("expected proc_stat, got %q", snap.CPUSource)
	}
	if snap.MemRatio != 0.75 {
		t.Fatalf("expected 0.75 mem ratio, got %v", snap.MemRatio)
	}

	writeTestFile(t, proc, "stat", "cpu  200 0 200 900 0 0 0 0 0 0\n")
	snap2 := s.SampleNow()
	if snap2.CPURatio <= 0 || snap2.CPURatio > 1 {
		t.Fatalf("expected valid cpu ratio, got %v", snap2.CPURatio)
	}
}

func TestSamplerInflightAdaptiveAndReview(t *testing.T) {
	root := t.TempDir()
	cg2 := filepath.Join(root, "cg2")
	writeTestFile(t, cg2, "memory.max", "1000\n")
	writeTestFile(t, cg2, "memory.current", "920\n")

	s := NewSampler(Config{
		EWMAAlpha:   1.0,
		CgroupV2Dir: cg2,
		CgroupV1Dir: filepath.Join(root, "cg1"),
		ProcDir:     filepath.Join(root, "proc"),
	})
	defer s.Stop()

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.IncInflight()
			time.Sleep(time.Millisecond)
			s.DecInflight()
		}()
	}
	wg.Wait()
	if s.Inflight() != 0 {
		t.Fatalf("expected 0 inflight, got %d", s.Inflight())
	}

	s.IncInflight()
	s.IncInflight()
	scale := s.AdaptiveScale(domain.AdaptiveConfig{
		Enabled:     true,
		MinScale:    0.2,
		MemStart:    0.7,
		MemMax:      0.9,
		MaxInflight: 10,
	})
	if scale >= 0.3 {
		t.Fatalf("expected low adaptive scale under high memory, got %v", scale)
	}

	rev := s.Review(10, 10, 90, 100, &domain.AdaptiveConfig{Enabled: true, MinScale: 0.2})
	if rev.Status != "critical" {
		t.Fatalf("expected critical status, got %q", rev.Status)
	}
	if len(rev.Warnings) < 3 {
		t.Fatalf("expected multiple warnings, got %v", rev.Warnings)
	}
}

func TestSamplerStartStopNoGoroutineOrMemoryLeak(t *testing.T) {
	runtime.GC()
	baseGoroutines := runtime.NumGoroutine()
	var mBefore, mAfter runtime.MemStats
	runtime.ReadMemStats(&mBefore)

	for i := 0; i < 10; i++ {
		s := NewSampler(Config{SampleInterval: 5 * time.Millisecond})
		ctx, cancel := context.WithCancel(context.Background())
		s.Start(ctx)
		time.Sleep(15 * time.Millisecond)
		s.Stop()
		cancel()
	}

	runtime.GC()
	time.Sleep(20 * time.Millisecond)
	afterGoroutines := runtime.NumGoroutine()
	if afterGoroutines > baseGoroutines+2 {
		t.Fatalf("goroutine leak: before=%d after=%d", baseGoroutines, afterGoroutines)
	}
	runtime.ReadMemStats(&mAfter)
	if mAfter.HeapAlloc > mBefore.HeapAlloc+8*1024*1024 {
		t.Fatalf("unexpected heap growth: before=%d after=%d", mBefore.HeapAlloc, mAfter.HeapAlloc)
	}
}

func BenchmarkSamplerSampleNow(b *testing.B) {
	root := b.TempDir()
	cg2 := filepath.Join(root, "cg2")
	_ = os.MkdirAll(cg2, 0o755)
	_ = os.WriteFile(filepath.Join(cg2, "memory.max"), []byte("1000000\n"), 0o644)
	_ = os.WriteFile(filepath.Join(cg2, "memory.current"), []byte("500000\n"), 0o644)
	_ = os.WriteFile(filepath.Join(cg2, "cpu.stat"), []byte("usage_usec 1000000\n"), 0o644)

	s := NewSampler(Config{
		CgroupV2Dir: cg2,
		CgroupV1Dir: filepath.Join(root, "cg1"),
		ProcDir:     filepath.Join(root, "proc"),
	})
	defer s.Stop()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = s.SampleNow()
	}
}
