package syshealth

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sekai-labs/kekkai/internal/core/domain"
)

type Config struct {
	SampleInterval   time.Duration
	EWMAAlpha        float64
	MemoryLimitBytes uint64
	CgroupV2Dir      string
	CgroupV1Dir      string
	ProcDir          string
}

func DefaultConfig() Config {
	return Config{
		SampleInterval: time.Second,
		EWMAAlpha:      0.3,
		CgroupV2Dir:    "/sys/fs/cgroup",
		CgroupV1Dir:    "/sys/fs/cgroup",
		ProcDir:        "/proc",
	}
}

type cpuSample struct {
	at     time.Time
	usage  uint64
	total  uint64
	idle   uint64
	source string
	valid  bool
}

type Sampler struct {
	cfg       Config
	inflight  atomic.Int64
	mu        sync.RWMutex
	latest    domain.HealthSnapshot
	prevCPU   cpuSample
	hasEWMA   bool
	ewmaCPU   float64
	ewmaMem   float64
	stopOnce  sync.Once
	startOnce sync.Once
	stopCh    chan struct{}
	wg        sync.WaitGroup
}

func NewSampler(cfg Config) *Sampler {
	def := DefaultConfig()
	if cfg.SampleInterval <= 0 {
		cfg.SampleInterval = def.SampleInterval
	}
	if cfg.EWMAAlpha <= 0 || cfg.EWMAAlpha > 1 {
		cfg.EWMAAlpha = def.EWMAAlpha
	}
	if cfg.CgroupV2Dir == "" {
		cfg.CgroupV2Dir = def.CgroupV2Dir
	}
	if cfg.CgroupV1Dir == "" {
		cfg.CgroupV1Dir = def.CgroupV1Dir
	}
	if cfg.ProcDir == "" {
		cfg.ProcDir = def.ProcDir
	}
	s := &Sampler{
		cfg:    cfg,
		stopCh: make(chan struct{}),
	}
	s.SampleNow()
	return s
}

func (s *Sampler) Start(ctx context.Context) {
	s.startOnce.Do(func() {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			ticker := time.NewTicker(s.cfg.SampleInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-s.stopCh:
					return
				case <-ticker.C:
					s.SampleNow()
				}
			}
		}()
	})
}

func (s *Sampler) Stop() {
	s.stopOnce.Do(func() {
		close(s.stopCh)
	})
	s.wg.Wait()
}

func (s *Sampler) IncInflight() {
	s.inflight.Add(1)
}

func (s *Sampler) DecInflight() {
	s.inflight.Add(-1)
}

func (s *Sampler) Inflight() int64 {
	return s.inflight.Load()
}

func (s *Sampler) Snapshot() domain.HealthSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.latest
}

func (s *Sampler) SampleNow() domain.HealthSnapshot {
	now := time.Now().UTC()
	memRatio, memLimit, memSource := s.readMemory()
	rss := s.readProcessRSS()

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)

	s.mu.Lock()
	defer s.mu.Unlock()

	cpuRatio, cpuSource, nextCPU := s.readCPU(now, s.prevCPU)
	if nextCPU.valid {
		s.prevCPU = nextCPU
	}

	if !s.hasEWMA {
		s.ewmaCPU = clamp01(cpuRatio)
		s.ewmaMem = clamp01(memRatio)
		s.hasEWMA = true
	} else {
		a := s.cfg.EWMAAlpha
		s.ewmaCPU = clamp01(a*clamp01(cpuRatio) + (1-a)*s.ewmaCPU)
		s.ewmaMem = clamp01(a*clamp01(memRatio) + (1-a)*s.ewmaMem)
	}

	snap := domain.HealthSnapshot{
		Timestamp:       now,
		CPURatio:        s.ewmaCPU,
		MemRatio:        s.ewmaMem,
		ProcessRSSBytes: rss,
		HeapAllocBytes:  ms.HeapAlloc,
		HeapSysBytes:    ms.HeapSys,
		MemoryLimit:     memLimit,
		MemorySource:    memSource,
		CPUSource:       cpuSource,
		Goroutines:      runtime.NumGoroutine(),
		Inflight:        s.inflight.Load(),
		NumGC:           ms.NumGC,
	}
	s.latest = snap
	return snap
}

func (s *Sampler) AdaptiveScale(cfg domain.AdaptiveConfig) float64 {
	if !cfg.Enabled {
		return 1.0
	}
	minScale := cfg.MinScale
	if minScale <= 0 || minScale > 1 {
		minScale = 0.1
	}
	cpuStart := cfg.CPUStart
	if cpuStart <= 0 {
		cpuStart = 0.70
	}
	cpuMax := cfg.CPUMax
	if cpuMax <= cpuStart {
		cpuMax = 0.95
	}
	memStart := cfg.MemStart
	if memStart <= 0 {
		memStart = 0.75
	}
	memMax := cfg.MemMax
	if memMax <= memStart {
		memMax = 0.95
	}

	snap := s.Snapshot()
	var pressure float64
	if snap.CPURatio > cpuStart {
		p := clamp01((snap.CPURatio - cpuStart) / (cpuMax - cpuStart))
		if p > pressure {
			pressure = p
		}
	}
	if snap.MemRatio > memStart {
		p := clamp01((snap.MemRatio - memStart) / (memMax - memStart))
		if p > pressure {
			pressure = p
		}
	}
	if cfg.MaxInflight > 0 {
		inf := float64(s.inflight.Load())
		half := float64(cfg.MaxInflight) * 0.5
		if inf > half {
			denom := float64(cfg.MaxInflight) - half
			if denom <= 0 {
				pressure = 1.0
			} else {
				p := clamp01((inf - half) / denom)
				if p > pressure {
					pressure = p
				}
			}
		}
	}
	scale := 1.0 - pressure*(1.0-minScale)
	if scale < minScale {
		return minScale
	}
	if scale > 1.0 {
		return 1.0
	}
	return scale
}

func (s *Sampler) Review(activeSites, maxSites, activeKeys, maxKeys int, adaptive *domain.AdaptiveConfig) domain.ResourceReview {
	adaptiveScale := 1.0
	if adaptive != nil {
		adaptiveScale = s.AdaptiveScale(*adaptive)
	}
	snap := s.Snapshot()
	status := "healthy"
	var warnings []string

	if snap.MemRatio >= 0.90 {
		status = "critical"
		warnings = append(warnings, fmt.Sprintf("memory utilization critical: %.1f%%", snap.MemRatio*100))
	} else if snap.MemRatio >= 0.75 {
		status = "degraded"
		warnings = append(warnings, fmt.Sprintf("memory utilization elevated: %.1f%%", snap.MemRatio*100))
	}

	if snap.CPURatio >= 0.90 {
		status = "critical"
		warnings = append(warnings, fmt.Sprintf("cpu utilization critical: %.1f%%", snap.CPURatio*100))
	} else if snap.CPURatio >= 0.75 {
		if status == "healthy" {
			status = "degraded"
		}
		warnings = append(warnings, fmt.Sprintf("cpu utilization elevated: %.1f%%", snap.CPURatio*100))
	}

	if maxSites > 0 && activeSites >= maxSites {
		if status == "healthy" {
			status = "degraded"
		}
		warnings = append(warnings, fmt.Sprintf("site capacity reached: %d/%d", activeSites, maxSites))
	}

	if maxKeys > 0 && float64(activeKeys) >= 0.85*float64(maxKeys) {
		if status == "healthy" {
			status = "degraded"
		}
		warnings = append(warnings, fmt.Sprintf("traffic key table nearing capacity: %d/%d", activeKeys, maxKeys))
	}

	if adaptiveScale > 0 && adaptiveScale < 1.0 {
		if status == "healthy" {
			status = "degraded"
		}
		warnings = append(warnings, fmt.Sprintf("adaptive rate limiting active: scale=%.2f", adaptiveScale))
	}

	return domain.ResourceReview{
		Status:        status,
		Snapshot:      snap,
		ActiveSites:   activeSites,
		MaxSites:      maxSites,
		ActiveKeys:    activeKeys,
		MaxKeys:       maxKeys,
		AdaptiveScale: adaptiveScale,
		Warnings:      warnings,
	}
}

func (s *Sampler) readMemory() (float64, uint64, string) {
	if s.cfg.MemoryLimitBytes > 0 {
		if used, ok := s.readMemoryUsage(); ok {
			limit := s.cfg.MemoryLimitBytes
			return clamp01(float64(used) / float64(limit)), limit, "config"
		}
	}
	if ratio, limit, ok := s.readCgroupV2Memory(); ok {
		return ratio, limit, "cgroup_v2"
	}
	if ratio, limit, ok := s.readCgroupV1Memory(); ok {
		return ratio, limit, "cgroup_v1"
	}
	if ratio, limit, ok := s.readProcMeminfo(); ok {
		return ratio, limit, "proc_meminfo"
	}
	return 0, 0, "unavailable"
}

func (s *Sampler) readMemoryUsage() (uint64, bool) {
	if curStr, err := readTrimmed(filepath.Join(s.cfg.CgroupV2Dir, "memory.current")); err == nil {
		if cur, err := strconv.ParseUint(curStr, 10, 64); err == nil {
			if inactive, ok := readKeyedUint64(filepath.Join(s.cfg.CgroupV2Dir, "memory.stat"), "inactive_file"); ok && cur > inactive {
				cur -= inactive
			}
			return cur, true
		}
	}
	if useStr, err := readTrimmed(filepath.Join(s.cfg.CgroupV1Dir, "memory", "memory.usage_in_bytes")); err == nil {
		if usage, err := strconv.ParseUint(useStr, 10, 64); err == nil {
			return usage, true
		}
	}
	f, err := os.Open(filepath.Join(s.cfg.ProcDir, "meminfo"))
	if err != nil {
		return 0, false
	}
	defer f.Close()

	var memTotalKB, memAvailKB uint64
	var hasTotal, hasAvail bool
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			if v, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
				memTotalKB = v
				hasTotal = true
			}
		case "MemAvailable:":
			if v, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
				memAvailKB = v
				hasAvail = true
			}
		}
		if hasTotal && hasAvail {
			break
		}
	}
	if !hasTotal || memTotalKB == 0 {
		return 0, false
	}
	if !hasAvail || memAvailKB > memTotalKB {
		return 0, true
	}
	return (memTotalKB - memAvailKB) * 1024, true
}

func (s *Sampler) readCgroupV2Memory() (float64, uint64, bool) {
	maxStr, err := readTrimmed(filepath.Join(s.cfg.CgroupV2Dir, "memory.max"))
	if err != nil || maxStr == "" || maxStr == "max" {
		return 0, 0, false
	}
	limit, err := strconv.ParseUint(maxStr, 10, 64)
	if err != nil || limit == 0 {
		return 0, 0, false
	}
	curStr, err := readTrimmed(filepath.Join(s.cfg.CgroupV2Dir, "memory.current"))
	if err != nil {
		return 0, 0, false
	}
	cur, err := strconv.ParseUint(curStr, 10, 64)
	if err != nil {
		return 0, 0, false
	}
	if inactive, ok := readKeyedUint64(filepath.Join(s.cfg.CgroupV2Dir, "memory.stat"), "inactive_file"); ok && cur > inactive {
		cur -= inactive
	}
	return clamp01(float64(cur) / float64(limit)), limit, true
}

func (s *Sampler) readCgroupV1Memory() (float64, uint64, bool) {
	limStr, err := readTrimmed(filepath.Join(s.cfg.CgroupV1Dir, "memory", "memory.limit_in_bytes"))
	if err != nil {
		return 0, 0, false
	}
	limit, err := strconv.ParseUint(limStr, 10, 64)
	if err != nil || limit == 0 || limit >= (1<<50) {
		return 0, 0, false
	}
	useStr, err := readTrimmed(filepath.Join(s.cfg.CgroupV1Dir, "memory", "memory.usage_in_bytes"))
	if err != nil {
		return 0, 0, false
	}
	usage, err := strconv.ParseUint(useStr, 10, 64)
	if err != nil {
		return 0, 0, false
	}
	return clamp01(float64(usage) / float64(limit)), limit, true
}

func (s *Sampler) readProcMeminfo() (float64, uint64, bool) {
	f, err := os.Open(filepath.Join(s.cfg.ProcDir, "meminfo"))
	if err != nil {
		return 0, 0, false
	}
	defer f.Close()

	var memTotalKB, memAvailKB uint64
	var hasTotal, hasAvail bool
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			if v, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
				memTotalKB = v
				hasTotal = true
			}
		case "MemAvailable:":
			if v, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
				memAvailKB = v
				hasAvail = true
			}
		}
		if hasTotal && hasAvail {
			break
		}
	}
	if !hasTotal || memTotalKB == 0 {
		return 0, 0, false
	}
	totalBytes := memTotalKB * 1024
	if !hasAvail || memAvailKB > memTotalKB {
		return 0, totalBytes, true
	}
	usedBytes := (memTotalKB - memAvailKB) * 1024
	return clamp01(float64(usedBytes) / float64(totalBytes)), totalBytes, true
}

func (s *Sampler) readCPU(now time.Time, prev cpuSample) (float64, string, cpuSample) {
	if ratio, sample, ok := s.readCgroupV2CPU(now, prev); ok {
		return ratio, "cgroup_v2", sample
	}
	if ratio, sample, ok := s.readCgroupV1CPU(now, prev); ok {
		return ratio, "cgroup_v1", sample
	}
	if ratio, sample, ok := s.readProcStatCPU(now, prev); ok {
		return ratio, "proc_stat", sample
	}
	return 0, "unavailable", cpuSample{}
}

func (s *Sampler) readCgroupV2CPU(now time.Time, prev cpuSample) (float64, cpuSample, bool) {
	usageUsec, ok := readKeyedUint64(filepath.Join(s.cfg.CgroupV2Dir, "cpu.stat"), "usage_usec")
	if !ok {
		return 0, cpuSample{}, false
	}
	cpus := float64(runtime.NumCPU())
	if maxStr, err := readTrimmed(filepath.Join(s.cfg.CgroupV2Dir, "cpu.max")); err == nil {
		fields := strings.Fields(maxStr)
		if len(fields) == 2 && fields[0] != "max" {
			quota, err1 := strconv.ParseFloat(fields[0], 64)
			period, err2 := strconv.ParseFloat(fields[1], 64)
			if err1 == nil && err2 == nil && quota > 0 && period > 0 {
				cpus = quota / period
			}
		}
	}
	next := cpuSample{
		at:     now,
		usage:  usageUsec,
		source: "cgroup_v2",
		valid:  true,
	}
	if !prev.valid || prev.source != "cgroup_v2" || usageUsec < prev.usage {
		return 0, next, true
	}
	dt := now.Sub(prev.at).Seconds()
	if dt <= 0 || cpus <= 0 {
		return 0, next, true
	}
	deltaSec := float64(usageUsec-prev.usage) / 1e6
	return clamp01(deltaSec / (dt * cpus)), next, true
}

func (s *Sampler) readCgroupV1CPU(now time.Time, prev cpuSample) (float64, cpuSample, bool) {
	useStr, err := readTrimmed(filepath.Join(s.cfg.CgroupV1Dir, "cpuacct", "cpuacct.usage"))
	if err != nil {
		return 0, cpuSample{}, false
	}
	usageNs, err := strconv.ParseUint(useStr, 10, 64)
	if err != nil {
		return 0, cpuSample{}, false
	}
	cpus := float64(runtime.NumCPU())
	qStr, err1 := readTrimmed(filepath.Join(s.cfg.CgroupV1Dir, "cpu", "cpu.cfs_quota_us"))
	pStr, err2 := readTrimmed(filepath.Join(s.cfg.CgroupV1Dir, "cpu", "cpu.cfs_period_us"))
	if err1 == nil && err2 == nil {
		quota, e1 := strconv.ParseFloat(qStr, 64)
		period, e2 := strconv.ParseFloat(pStr, 64)
		if e1 == nil && e2 == nil && quota > 0 && period > 0 {
			cpus = quota / period
		}
	}
	next := cpuSample{
		at:     now,
		usage:  usageNs,
		source: "cgroup_v1",
		valid:  true,
	}
	if !prev.valid || prev.source != "cgroup_v1" || usageNs < prev.usage {
		return 0, next, true
	}
	dt := now.Sub(prev.at).Seconds()
	if dt <= 0 || cpus <= 0 {
		return 0, next, true
	}
	deltaSec := float64(usageNs-prev.usage) / 1e9
	return clamp01(deltaSec / (dt * cpus)), next, true
}

func (s *Sampler) readProcStatCPU(now time.Time, prev cpuSample) (float64, cpuSample, bool) {
	f, err := os.Open(filepath.Join(s.cfg.ProcDir, "stat"))
	if err != nil {
		return 0, cpuSample{}, false
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "cpu ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			return 0, cpuSample{}, false
		}
		var total, idle uint64
		for i := 1; i < len(fields); i++ {
			v, err := strconv.ParseUint(fields[i], 10, 64)
			if err != nil {
				continue
			}
			total += v
			if i == 4 || i == 5 {
				idle += v
			}
		}
		next := cpuSample{
			at:     now,
			total:  total,
			idle:   idle,
			source: "proc_stat",
			valid:  true,
		}
		if !prev.valid || prev.source != "proc_stat" || total <= prev.total || idle < prev.idle {
			return 0, next, true
		}
		dTotal := total - prev.total
		dIdle := idle - prev.idle
		if dTotal == 0 {
			return 0, next, true
		}
		busy := float64(dTotal-dIdle) / float64(dTotal)
		return clamp01(busy), next, true
	}
	return 0, cpuSample{}, false
}

func (s *Sampler) readProcessRSS() uint64 {
	kb, ok := readKeyedUint64(filepath.Join(s.cfg.ProcDir, "self", "status"), "VmRSS:")
	if ok {
		return kb * 1024
	}
	return 0
}

func readTrimmed(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

func readKeyedUint64(path, key string) (uint64, bool) {
	f, err := os.Open(path)
	if err != nil {
		return 0, false
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) >= 2 && fields[0] == key {
			v, err := strconv.ParseUint(fields[1], 10, 64)
			if err != nil {
				return 0, false
			}
			return v, true
		}
	}
	return 0, false
}

func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}
