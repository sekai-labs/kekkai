package service

import (
	"context"
	"errors"
	"time"

	"github.com/sekai-labs/kekkai/internal/core/domain"
	"github.com/sekai-labs/kekkai/internal/core/port"
)

type SiteReconciler interface {
	ReconcileDiscovered(ctx context.Context, source domain.SiteSource, discovered []domain.Site) (string, error)
}

type DiscoveryServiceConfig struct {
	Provider   port.DiscoveryProvider
	Reconciler SiteReconciler
	Source     domain.SiteSource
	Debounce   time.Duration
	OnError    func(error)
}

type DiscoveryService struct {
	provider   port.DiscoveryProvider
	reconciler SiteReconciler
	source     domain.SiteSource
	debounce   time.Duration
	onError    func(error)
}

func NewDiscoveryService(cfg DiscoveryServiceConfig) (*DiscoveryService, error) {
	if cfg.Provider == nil || cfg.Reconciler == nil {
		return nil, errors.New("DiscoveryService requires Provider and Reconciler")
	}
	src := cfg.Source
	if src == "" {
		src = domain.SourceDocker
	}
	debounce := cfg.Debounce
	if debounce <= 0 {
		debounce = 250 * time.Millisecond
	}
	return &DiscoveryService{
		provider:   cfg.Provider,
		reconciler: cfg.Reconciler,
		source:     src,
		debounce:   debounce,
		onError:    cfg.OnError,
	}, nil
}

func (s *DiscoveryService) SyncOnce(ctx context.Context) error {
	sites, err := s.provider.List(ctx)
	if err != nil {
		return err
	}
	_, err = s.reconciler.ReconcileDiscovered(ctx, s.source, sites)
	return err
}

func (s *DiscoveryService) Run(ctx context.Context) error {
	if err := s.SyncOnce(ctx); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		s.reportError(err)
	}

	events, err := s.provider.Watch(ctx)
	if err != nil {
		return err
	}

	timer := time.NewTimer(s.debounce)
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	timerActive := false

	defer func() {
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case _, ok := <-events:
			if !ok {
				if timerActive {
					if !timer.Stop() {
						select {
						case <-timer.C:
						default:
						}
					}
					timerActive = false
					if err := s.SyncOnce(ctx); err != nil && ctx.Err() == nil {
						s.reportError(err)
					}
				}
				return nil
			}
			if timerActive && !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(s.debounce)
			timerActive = true
		case <-timer.C:
			timerActive = false
			if err := s.SyncOnce(ctx); err != nil && ctx.Err() == nil {
				s.reportError(err)
			}
		}
	}
}

func (s *DiscoveryService) reportError(err error) {
	if s.onError != nil && err != nil {
		s.onError(err)
	}
}
