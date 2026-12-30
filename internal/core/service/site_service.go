package service

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/sekai-labs/kekkai/internal/core/domain"
	"github.com/sekai-labs/kekkai/internal/core/port"
)

type SiteServiceConfig struct {
	Repo     port.StateRepo
	Compiler port.ConfigCompiler
	Proxy    port.ProxyEngine
	Policy   port.PolicyEvaluator
	Audit    port.AuditSink
	Metrics  port.MetricsSink
	Health   port.HealthProbe
	Traffic  port.TrafficStore
	MaxSites int
	Now      func() time.Time
}

type SiteService struct {
	mu       sync.Mutex
	repo     port.StateRepo
	compiler port.ConfigCompiler
	proxy    port.ProxyEngine
	policy   port.PolicyEvaluator
	audit    port.AuditSink
	metrics  port.MetricsSink
	health   port.HealthProbe
	traffic  port.TrafficStore
	maxSites int
	now      func() time.Time
}

func NewSiteService(cfg SiteServiceConfig) (*SiteService, error) {
	if cfg.Repo == nil || cfg.Compiler == nil || cfg.Proxy == nil || cfg.Policy == nil {
		return nil, errors.New("SiteService requires Repo, Compiler, Proxy, and Policy")
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	s := &SiteService{
		repo:     cfg.Repo,
		compiler: cfg.Compiler,
		proxy:    cfg.Proxy,
		policy:   cfg.Policy,
		audit:    cfg.Audit,
		metrics:  cfg.Metrics,
		health:   cfg.Health,
		traffic:  cfg.Traffic,
		maxSites: cfg.MaxSites,
		now:      nowFn,
	}
	s.setSitesActive(len(cfg.Repo.Current().Sites))
	return s, nil
}

func (s *SiteService) ListSites() []domain.Site {
	return s.repo.Current().SortedSites()
}

func (s *SiteService) GetSite(id string) (domain.Site, error) {
	st := s.repo.Current()
	site, ok := st.Sites[id]
	if !ok {
		return domain.Site{}, domain.ErrNotFound
	}
	return site.Clone(), nil
}

func (s *SiteService) PutSite(ctx context.Context, actor string, site domain.Site) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if site.ID == "" {
		return "", fmt.Errorf("%w: site id must not be empty", domain.ErrBadRequest)
	}
	site = normalizeSite(site)
	if site.Source == "" {
		site.Source = domain.SourceAPI
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	prev := s.repo.Current()
	next := prev.Clone()
	next.Sites[site.ID] = site.Clone()
	return s.applyLocked(actor, "site.put", site.ID, prev, next)
}

func (s *SiteService) DeleteSite(ctx context.Context, actor, id string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	prev := s.repo.Current()
	if _, ok := prev.Sites[id]; !ok {
		return "", domain.ErrNotFound
	}
	next := prev.Clone()
	delete(next.Sites, id)
	return s.applyLocked(actor, "site.delete", id, prev, next)
}

func (s *SiteService) ListStreams() []domain.Stream {
	return s.repo.Current().SortedStreams()
}

func (s *SiteService) GetStream(id string) (domain.Stream, error) {
	st := s.repo.Current()
	stream, ok := st.Streams[id]
	if !ok {
		return domain.Stream{}, domain.ErrNotFound
	}
	return stream.Clone(), nil
}

func (s *SiteService) PutStream(ctx context.Context, actor string, stream domain.Stream) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if stream.ID == "" {
		return "", fmt.Errorf("%w: stream id must not be empty", domain.ErrBadRequest)
	}
	if stream.Source == "" {
		stream.Source = domain.SourceAPI
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	prev := s.repo.Current()
	next := prev.Clone()
	if next.Streams == nil {
		next.Streams = make(map[string]domain.Stream)
	}
	next.Streams[stream.ID] = stream.Clone()
	return s.applyLocked(actor, "stream.put", stream.ID, prev, next)
}

func (s *SiteService) DeleteStream(ctx context.Context, actor, id string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	prev := s.repo.Current()
	if _, ok := prev.Streams[id]; !ok {
		return "", domain.ErrNotFound
	}
	next := prev.Clone()
	delete(next.Streams, id)
	return s.applyLocked(actor, "stream.delete", id, prev, next)
}

func (s *SiteService) ApplySites(ctx context.Context, actor string, sites []domain.Site) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	prev := s.repo.Current()
	var next domain.State
	if sites == nil {
		next = prev.Clone()
	} else {
		next = domain.NewEmptyState()
		next.Version = prev.Version
		for id, st := range prev.Streams {
			next.Streams[id] = st.Clone()
		}
		for _, site := range sites {
			if site.ID == "" {
				return "", fmt.Errorf("%w: site id must not be empty", domain.ErrBadRequest)
			}
			if _, dup := next.Sites[site.ID]; dup {
				return "", fmt.Errorf("%w: duplicate site id %q", domain.ErrBadRequest, site.ID)
			}
			site = normalizeSite(site)
			if site.Source == "" {
				site.Source = domain.SourceAPI
			}
			next.Sites[site.ID] = site.Clone()
		}
	}
	return s.applyLocked(actor, "apply", "", prev, next)
}

func (s *SiteService) ReconcileDiscovered(ctx context.Context, source domain.SiteSource, discovered []domain.Site) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if source == "" {
		source = domain.SourceDocker
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	prev := s.repo.Current()
	next := domain.NewEmptyState()
	next.Version = prev.Version
	for id, st := range prev.Streams {
		next.Streams[id] = st.Clone()
	}

	for id, existing := range prev.Sites {
		if existing.EffectiveSource() != source {
			next.Sites[id] = existing.Clone()
		}
	}

	hostOwners := make(map[string]string, len(next.Sites))
	for id, site := range next.Sites {
		hostOwners[strings.ToLower(site.Host)] = id
	}
	actor := "discovery:" + string(source)
	for _, ds := range discovered {
		if ds.ID == "" {
			return "", fmt.Errorf("%w: discovered site id must not be empty", domain.ErrBadRequest)
		}
		if existing, exists := next.Sites[ds.ID]; exists && existing.EffectiveSource() != source {
			continue
		}
		copySite := normalizeSite(ds.Clone())
		copySite.Source = source
		if err := s.policy.ValidateSite(copySite); err != nil {
			s.logAudit(actor, "discovery.skip", copySite.ID, "", "denied", err.Error())
			continue
		}
		if old, exists := next.Sites[copySite.ID]; exists {
			oldHost := strings.ToLower(old.Host)
			if owner, ok := hostOwners[oldHost]; ok && owner == copySite.ID {
				delete(hostOwners, oldHost)
			}
		}
		hostKey := strings.ToLower(copySite.Host)
		if owner, exists := hostOwners[hostKey]; exists && owner != copySite.ID {
			s.logAudit(actor, "discovery.skip", copySite.ID, "", "denied", fmt.Sprintf("duplicate host %q already used by site %q", copySite.Host, owner))
			continue
		}
		if _, exists := next.Sites[copySite.ID]; !exists && s.maxSites > 0 && len(next.Sites) >= s.maxSites {
			s.logAudit(actor, "discovery.skip", copySite.ID, "", "denied", fmt.Sprintf("site limit exceeded: %d", s.maxSites))
			continue
		}
		next.Sites[copySite.ID] = copySite
		hostOwners[hostKey] = copySite.ID
	}

	if statesEqual(prev, next) {
		return "", nil
	}

	return s.applyLocked("discovery:"+string(source), "discovery.reconcile", "", prev, next)
}

func (s *SiteService) ReviewResources() domain.ResourceReview {
	st := s.repo.Current()
	activeSites := len(st.Sites)
	activeKeys := 0
	maxKeys := 0
	if s.traffic != nil {
		activeKeys = s.traffic.ActiveKeys()
		maxKeys = s.traffic.MaxKeys()
	}

	var adaptive *domain.AdaptiveConfig
	for _, site := range st.SortedSites() {
		if site.RateLimit == nil {
			continue
		}
		for _, z := range site.RateLimit.Zones {
			if z.Adaptive != nil && z.Adaptive.Enabled {
				cp := *z.Adaptive
				adaptive = &cp
				break
			}
		}
		if adaptive != nil {
			break
		}
	}

	if s.health != nil {
		return s.health.Review(activeSites, s.maxSites, activeKeys, maxKeys, adaptive)
	}
	return domain.ResourceReview{
		Status:        "ok",
		ActiveSites:   activeSites,
		MaxSites:      s.maxSites,
		ActiveKeys:    activeKeys,
		MaxKeys:       maxKeys,
		AdaptiveScale: 1.0,
	}
}

func normalizeSite(site domain.Site) domain.Site {
	if site.Protocol == "" {
		site.Protocol = domain.ProtocolHTTP
	}
	return site
}

func (s *SiteService) applyLocked(actor, action, siteID string, prev, next domain.State) (string, error) {
	if err := s.policy.ValidateState(next); err != nil {
		s.recordReload("policy_denied")
		s.logAudit(actor, action, siteID, "", "denied", err.Error())
		return "", fmt.Errorf("%w: %v", domain.ErrPolicyViolation, err)
	}

	cfgJSON, cfgHash, err := s.compiler.Compile(next)
	if err != nil {
		s.recordReload("error")
		s.logAudit(actor, action, siteID, "", "error", err.Error())
		return "", err
	}

	if err := s.proxy.Load(cfgJSON); err != nil {
		s.recordReload("error")
		s.logAudit(actor, action, siteID, cfgHash, "error", sanitizeErr(err))
		return "", fmt.Errorf("%w: %v", domain.ErrProxyLoad, err)
	}

	if err := s.repo.Commit(next); err != nil {
		s.recordReload("error")
		if prevJSON, _, compErr := s.compiler.Compile(prev); compErr == nil {
			_ = s.proxy.Load(prevJSON)
		}
		s.logAudit(actor, action, siteID, cfgHash, "error", "state persist failed: "+err.Error())
		return "", fmt.Errorf("%w: %v", domain.ErrStatePersist, err)
	}

	s.recordReload("ok")
	s.setSitesActive(len(next.Sites))
	s.logAudit(actor, action, siteID, cfgHash, "ok", "")
	return cfgHash, nil
}

func (s *SiteService) logAudit(actor, action, siteID, cfgHash, result, errMsg string) {
	if s.audit == nil {
		return
	}
	_ = s.audit.Log(domain.AuditEvent{
		Timestamp:  s.now().Format(time.RFC3339Nano),
		KeyName:    actor,
		Action:     action,
		SiteID:     siteID,
		ConfigHash: cfgHash,
		Result:     result,
		Error:      errMsg,
	})
}

func (s *SiteService) recordReload(result string) {
	if s.metrics != nil {
		s.metrics.RecordReload(result)
	}
}

func (s *SiteService) setSitesActive(n int) {
	if s.metrics != nil {
		s.metrics.SetSitesActive(n)
	}
}

func sanitizeErr(err error) string {
	return strings.ReplaceAll(err.Error(), "\n", " ")
}

func statesEqual(a, b domain.State) bool {
	if a.Version != b.Version || len(a.Sites) != len(b.Sites) {
		return false
	}
	for id, sa := range a.Sites {
		sb, ok := b.Sites[id]
		if !ok || !reflect.DeepEqual(sa, sb) {
			return false
		}
	}
	return true
}
