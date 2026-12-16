package local

import (
	"context"
	"math"
	"sync"
	"time"
)

type cbState uint8

const (
	cbClosed cbState = iota
	cbOpen
	cbHalfOpen
)

type Config struct {
	MaxKeys       int
	KeyTTL        time.Duration
	SweepInterval time.Duration
}

func DefaultConfig() Config {
	return Config{
		MaxKeys:       10000,
		KeyTTL:        5 * time.Minute,
		SweepInterval: 30 * time.Second,
	}
}

type entry struct {
	tokens        float64
	lastRefill    time.Time
	lastSeen      time.Time
	state         cbState
	openUntil     time.Time
	windowStart   time.Time
	errors        int
	halfOpenCount int
}

type Store struct {
	cfg       Config
	mu        sync.Mutex
	entries   map[string]*entry
	stopCh    chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup
}

func NewStore(cfg Config) *Store {
	def := DefaultConfig()
	if cfg.MaxKeys <= 0 {
		cfg.MaxKeys = def.MaxKeys
	}
	if cfg.KeyTTL <= 0 {
		cfg.KeyTTL = def.KeyTTL
	}
	if cfg.SweepInterval <= 0 {
		cfg.SweepInterval = def.SweepInterval
	}
	s := &Store{
		cfg:     cfg,
		entries: make(map[string]*entry),
		stopCh:  make(chan struct{}),
	}
	s.wg.Add(1)
	go s.sweepLoop()
	return s
}

func (s *Store) sweepLoop() {
	defer s.wg.Done()
	ticker := time.NewTicker(s.cfg.SweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopCh:
			return
		case now := <-ticker.C:
			s.sweepExpired(now)
		}
	}
}

func (s *Store) sweepExpired(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cutoff := now.Add(-s.cfg.KeyTTL)
	for k, e := range s.entries {
		if e.lastSeen.Before(cutoff) && (e.state != cbOpen || !now.Before(e.openUntil)) {
			delete(s.entries, k)
		}
	}
}

func (s *Store) Close() error {
	s.closeOnce.Do(func() {
		close(s.stopCh)
	})
	s.wg.Wait()
	return nil
}

func (s *Store) ActiveKeys() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.entries)
}

func (s *Store) MaxKeys() int {
	return s.cfg.MaxKeys
}

func (s *Store) getOrCreateLocked(key string, now time.Time, initTokens float64) *entry {
	if e, ok := s.entries[key]; ok {
		e.lastSeen = now
		return e
	}
	if len(s.entries) >= s.cfg.MaxKeys {
		cutoff := now.Add(-s.cfg.KeyTTL)
		for k, e := range s.entries {
			if e.lastSeen.Before(cutoff) {
				delete(s.entries, k)
				if len(s.entries) < s.cfg.MaxKeys {
					break
				}
			}
		}
		if len(s.entries) >= s.cfg.MaxKeys {
			var oldestKey string
			var oldestTime time.Time
			checked := 0
			for k, e := range s.entries {
				if checked == 0 || e.lastSeen.Before(oldestTime) {
					oldestKey = k
					oldestTime = e.lastSeen
				}
				checked++
				if checked >= 16 {
					break
				}
			}
			if oldestKey != "" {
				delete(s.entries, oldestKey)
			}
		}
	}
	e := &entry{
		tokens:     initTokens,
		lastRefill: now,
		lastSeen:   now,
	}
	s.entries[key] = e
	return e
}

func (s *Store) Allow(_ context.Context, key string, rps float64, burst int) (bool, int, time.Duration, error) {
	if rps <= 0 {
		return false, 0, time.Second, nil
	}
	if burst <= 0 {
		burst = 1
	}
	now := time.Now()

	s.mu.Lock()
	defer s.mu.Unlock()

	e := s.getOrCreateLocked(key, now, float64(burst))
	elapsed := now.Sub(e.lastRefill).Seconds()
	if elapsed > 0 {
		e.tokens = math.Min(float64(burst), e.tokens+elapsed*rps)
		e.lastRefill = now
	}
	if e.tokens >= 1.0 {
		e.tokens -= 1.0
		return true, int(e.tokens), 0, nil
	}
	deficit := 1.0 - e.tokens
	retry := time.Duration(deficit / rps * float64(time.Second))
	if retry <= 0 {
		retry = time.Millisecond
	}
	return false, 0, retry, nil
}

func (s *Store) CircuitAllow(_ context.Context, key string, halfOpenProbes int) (bool, error) {
	if halfOpenProbes <= 0 {
		halfOpenProbes = 1
	}
	now := time.Now()

	s.mu.Lock()
	defer s.mu.Unlock()

	e, ok := s.entries[key]
	if !ok {
		return true, nil
	}
	e.lastSeen = now
	switch e.state {
	case cbClosed:
		return true, nil
	case cbOpen:
		if now.Before(e.openUntil) {
			return false, nil
		}
		e.state = cbHalfOpen
		e.halfOpenCount = 1
		return true, nil
	case cbHalfOpen:
		if e.halfOpenCount < halfOpenProbes {
			e.halfOpenCount++
			return true, nil
		}
		return false, nil
	default:
		return true, nil
	}
}

func (s *Store) CircuitRecord(_ context.Context, key string, isErr bool, threshold int, window, blockDur time.Duration) error {
	if threshold <= 0 {
		threshold = 5
	}
	if window <= 0 {
		window = 10 * time.Second
	}
	if blockDur <= 0 {
		blockDur = 30 * time.Second
	}
	now := time.Now()

	s.mu.Lock()
	defer s.mu.Unlock()

	e := s.getOrCreateLocked(key, now, 0)
	switch e.state {
	case cbHalfOpen:
		if isErr {
			e.state = cbOpen
			e.openUntil = now.Add(blockDur)
			e.halfOpenCount = 0
			e.errors = 0
		} else {
			e.state = cbClosed
			e.halfOpenCount = 0
			e.errors = 0
			e.windowStart = time.Time{}
		}
	case cbClosed:
		if isErr {
			if e.windowStart.IsZero() || now.Sub(e.windowStart) > window {
				e.windowStart = now
				e.errors = 1
			} else {
				e.errors++
			}
			if e.errors >= threshold {
				e.state = cbOpen
				e.openUntil = now.Add(blockDur)
				e.errors = 0
			}
		} else if !e.windowStart.IsZero() && now.Sub(e.windowStart) > window {
			e.errors = 0
			e.windowStart = time.Time{}
		}
	case cbOpen:
		if isErr {
			e.openUntil = now.Add(blockDur)
		}
	}
	return nil
}
