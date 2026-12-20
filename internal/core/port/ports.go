package port

import (
	"context"
	"time"

	"github.com/sekai-labs/kekkai/internal/core/domain"
)

type StateRepo interface {
	Current() domain.State
	Commit(next domain.State) error
}

type KeyRepo interface {
	GetByHash(hashHex string) (domain.KeyRecord, bool)
	GetByName(name string) (domain.KeyRecord, bool)
	List() []domain.KeyRecord
	Create(name string, scopes []domain.Scope, expiresAt *time.Time) (string, domain.KeyRecord, error)
	Revoke(name string) error
}

type AuditSink interface {
	Log(ev domain.AuditEvent) error
	Close() error
}

type ProxyEngine interface {
	Load(cfgJSON []byte) error
}

type ConfigCompiler interface {
	Compile(st domain.State) ([]byte, string, error)
}

type PolicyEvaluator interface {
	ValidateSite(site domain.Site) error
	ValidateStream(stream domain.Stream) error
	ValidateState(st domain.State) error
}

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

type DiscoveryProvider interface {
	Name() string
	List(ctx context.Context) ([]domain.Site, error)
	Watch(ctx context.Context) (<-chan struct{}, error)
}
