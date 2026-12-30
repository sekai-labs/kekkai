package docker

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/sekai-labs/kekkai/internal/core/domain"
)

const (
	defaultSocketPath  = "/var/run/docker.sock"
	defaultDebounce    = 250 * time.Millisecond
	defaultLabelPrefix = "kekkai."
	defaultBackoff     = 500 * time.Millisecond
)

type Config struct {
	SocketPath       string
	Debounce         time.Duration
	LabelPrefix      string
	Network          string
	DefaultTLS       string
	ReconnectBackoff time.Duration
	Logger           *slog.Logger
	HTTPClient       *http.Client
}

type Provider struct {
	cfg    Config
	client *http.Client
	logger *slog.Logger
}

func NewProvider(cfg Config) *Provider {
	if cfg.SocketPath == "" {
		cfg.SocketPath = defaultSocketPath
	}
	cfg.SocketPath = strings.TrimPrefix(cfg.SocketPath, "unix://")
	if cfg.Debounce <= 0 {
		cfg.Debounce = defaultDebounce
	}
	if cfg.LabelPrefix == "" {
		cfg.LabelPrefix = defaultLabelPrefix
	}
	if !strings.HasSuffix(cfg.LabelPrefix, ".") {
		cfg.LabelPrefix += "."
	}
	if cfg.ReconnectBackoff <= 0 {
		cfg.ReconnectBackoff = defaultBackoff
	}

	client := cfg.HTTPClient
	if client == nil {
		dialer := &net.Dialer{Timeout: 5 * time.Second}
		sockPath := cfg.SocketPath
		client = &http.Client{
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return dialer.DialContext(ctx, "unix", sockPath)
				},
			},
		}
	}

	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}

	return &Provider{
		cfg:    cfg,
		client: client,
		logger: logger,
	}
}

func (p *Provider) Name() string {
	return "docker"
}

func (p *Provider) List(ctx context.Context) ([]domain.Site, error) {
	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, "http://docker/containers/json", nil)
	if err != nil {
		return nil, fmt.Errorf("create containers request: %w", err)
	}

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("list docker containers: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("docker /containers/json returned %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var containers []containerSummary
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(&containers); err != nil {
		return nil, fmt.Errorf("decode docker containers: %w", err)
	}

	sites := make([]domain.Site, 0, len(containers))
	for _, c := range containers {
		if site, ok := mapContainerToSite(c, p.cfg.LabelPrefix, p.cfg.Network, p.cfg.DefaultTLS); ok {
			sites = append(sites, site)
		}
	}
	sort.Slice(sites, func(i, j int) bool {
		return sites[i].ID < sites[j].ID
	})
	return sites, nil
}

type dockerEvent struct {
	Type   string `json:"Type"`
	Action string `json:"Action"`
	Status string `json:"status"`
}

func (p *Provider) Watch(ctx context.Context) (<-chan struct{}, error) {
	ch := make(chan struct{}, 1)
	go p.watchLoop(ctx, ch)
	return ch, nil
}

func (p *Provider) watchLoop(ctx context.Context, out chan<- struct{}) {
	defer close(out)

	var timer *time.Timer
	var timerC <-chan time.Time
	stopTimer := func() {
		if timer != nil {
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer = nil
			timerC = nil
		}
	}
	defer stopTimer()

	resetDebounce := func() {
		if timer == nil {
			timer = time.NewTimer(p.cfg.Debounce)
			timerC = timer.C
			return
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(p.cfg.Debounce)
	}

	eventCh := make(chan struct{}, 16)
	streamDone := make(chan struct{})
	go func() {
		defer close(streamDone)
		p.streamEvents(ctx, eventCh)
	}()

	for {
		select {
		case <-ctx.Done():
			<-streamDone
			return
		case <-streamDone:
			return
		case <-eventCh:
			resetDebounce()
		case <-timerC:
			timer = nil
			timerC = nil
			select {
			case out <- struct{}{}:
			default:
			}
		}
	}
}

func (p *Provider) streamEvents(ctx context.Context, eventCh chan<- struct{}) {
	filters := `{"type":["container"],"event":["start","stop","die","destroy","pause","unpause","rename","update"]}`
	eventsURL := "http://docker/events?filters=" + url.QueryEscape(filters)

	for {
		if ctx.Err() != nil {
			return
		}

		err := p.consumeEventStream(ctx, eventsURL, eventCh)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			p.logger.Warn("docker event stream disconnected", "error", err)
		}

		t := time.NewTimer(p.cfg.ReconnectBackoff)
		select {
		case <-ctx.Done():
			if !t.Stop() {
				select {
				case <-t.C:
				default:
				}
			}
			return
		case <-t.C:
		}
	}
}

func (p *Provider) consumeEventStream(ctx context.Context, eventsURL string, eventCh chan<- struct{}) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, eventsURL, nil)
	if err != nil {
		return err
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("docker /events returned %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	dec := json.NewDecoder(resp.Body)
	for {
		var ev dockerEvent
		if err := dec.Decode(&ev); err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
		if isRelevantEvent(ev) {
			select {
			case eventCh <- struct{}{}:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
}

func isRelevantEvent(ev dockerEvent) bool {
	if ev.Type != "" && ev.Type != "container" {
		return false
	}
	action := ev.Action
	if action == "" {
		action = ev.Status
	}
	switch action {
	case "start", "stop", "die", "destroy", "pause", "unpause", "rename", "update":
		return true
	default:
		return false
	}
}
