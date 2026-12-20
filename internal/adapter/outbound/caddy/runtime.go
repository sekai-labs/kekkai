package caddy

import (
	"context"
	"sync"
	"time"

	caddyv2 "github.com/caddyserver/caddy/v2"
	prom "github.com/prometheus/client_golang/prometheus"
	"github.com/sekai-labs/kekkai/internal/core/domain"
)

type TrafficStore interface {
	Allow(ctx context.Context, key string, rps float64, burst int) (bool, int, time.Duration, error)
	CircuitAllow(ctx context.Context, key string, halfOpenProbes int) (bool, error)
	CircuitRecord(ctx context.Context, key string, isErr bool, threshold int, window, blockDur time.Duration) error
	ActiveKeys() int
	MaxKeys() int
	Close() error
}

type HealthProbe interface {
	Snapshot() domain.HealthSnapshot
	Review(activeSites, maxSites, activeKeys, maxKeys int, adaptive *domain.AdaptiveConfig) domain.ResourceReview
	AdaptiveScale(cfg domain.AdaptiveConfig) float64
	IncInflight()
	DecInflight()
	Inflight() int64
}

type CookieVerifier interface {
	Issue(subject, clientIP string, ttl time.Duration) (string, error)
	Verify(token, clientIP string, bindIP bool) (string, bool)
}

type MetricsSink interface {
	RecordRequest(method, route string, status int, d time.Duration)
	RecordReload(result string)
	SetSitesActive(n int)
	RecordRateLimitRejection(scope string)
	RecordTrafficDecision(module, result string)
	UpdateHealth(snap domain.HealthSnapshot)
}

type Runtime struct {
	Traffic         TrafficStore
	Health          HealthProbe
	Cookies         CookieVerifier
	Metrics         MetricsSink
	OnCaddyGatherer func(prom.Gatherer)
}

var (
	rtMu      sync.RWMutex
	defaultRT *Runtime
	namedRTs  = make(map[string]*Runtime)
)

func SetRuntime(rt *Runtime) {
	rtMu.Lock()
	defer rtMu.Unlock()
	defaultRT = rt
}

func GetRuntime() *Runtime {
	rtMu.RLock()
	defer rtMu.RUnlock()
	return defaultRT
}

func RegisterRuntime(id string, rt *Runtime) {
	if id == "" {
		SetRuntime(rt)
		return
	}
	rtMu.Lock()
	defer rtMu.Unlock()
	namedRTs[id] = rt
}

func UnregisterRuntime(id string) {
	if id == "" {
		return
	}
	rtMu.Lock()
	defer rtMu.Unlock()
	delete(namedRTs, id)
}

func LookupRuntime(id string) *Runtime {
	rtMu.RLock()
	defer rtMu.RUnlock()
	if id != "" {
		if rt, ok := namedRTs[id]; ok {
			return rt
		}
	}
	return defaultRT
}

func recordCaddyRegistry(runtimeID string, ctx caddyv2.Context) {
	rt := LookupRuntime(runtimeID)
	if rt == nil || rt.OnCaddyGatherer == nil {
		return
	}
	if reg := ctx.GetMetricsRegistry(); reg != nil {
		rt.OnCaddyGatherer(reg)
	}
}
