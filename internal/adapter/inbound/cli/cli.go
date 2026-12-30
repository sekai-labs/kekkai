package cli

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	prom "github.com/prometheus/client_golang/prometheus"
	goredis "github.com/redis/go-redis/v9"

	"github.com/sekai-labs/kekkai/internal/adapter/inbound/discovery/docker"
	"github.com/sekai-labs/kekkai/internal/adapter/inbound/httpapi"
	"github.com/sekai-labs/kekkai/internal/adapter/outbound/auditlog"
	"github.com/sekai-labs/kekkai/internal/adapter/outbound/caddy"
	"github.com/sekai-labs/kekkai/internal/adapter/outbound/config"
	"github.com/sekai-labs/kekkai/internal/adapter/outbound/cookie"
	"github.com/sekai-labs/kekkai/internal/adapter/outbound/filestore"
	"github.com/sekai-labs/kekkai/internal/adapter/outbound/policy"
	"github.com/sekai-labs/kekkai/internal/adapter/outbound/prometheus"
	"github.com/sekai-labs/kekkai/internal/adapter/outbound/syshealth"
	"github.com/sekai-labs/kekkai/internal/adapter/outbound/traffic/local"
	redisstore "github.com/sekai-labs/kekkai/internal/adapter/outbound/traffic/redis"
	"github.com/sekai-labs/kekkai/internal/core/domain"
	"github.com/sekai-labs/kekkai/internal/core/port"
	"github.com/sekai-labs/kekkai/internal/core/service"
)

func Run(args []string) error {
	return runWithIO(args, os.Stdout, os.Stderr)
}

func runWithIO(args []string, stdout, stderr io.Writer) error {
	if len(args) > 0 && args[0] == "key" {
		return runKeyCmd(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "cookie" {
		return runCookieCmd(args[1:], stdout, stderr)
	}

	serveArgs := args
	if len(args) > 0 && args[0] == "serve" {
		serveArgs = args[1:]
	}
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "path to kekkai config file (.yaml, .yml, .json)")
	pathPrefix := fs.String("path-prefix", "", "optional URL path prefix/subroute for the control API (e.g. /kekkai)")
	uiEnabled := fs.Bool("ui", false, "enable lightweight HTMX admin UI at <path_prefix>/ui/")
	if err := fs.Parse(serveArgs); err != nil {
		return err
	}
	uiSet := false
	prefixSet := false
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "ui":
			uiSet = true
		case "path-prefix":
			prefixSet = true
		}
	})
	return runServe(*cfgPath, serveOverrides{
		pathPrefix:    *pathPrefix,
		pathPrefixSet: prefixSet,
		uiEnabled:     *uiEnabled,
		uiEnabledSet:  uiSet,
	}, stdout)
}

type serveOverrides struct {
	pathPrefix    string
	pathPrefixSet bool
	uiEnabled     bool
	uiEnabledSet  bool
}

func runKeyCmd(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: kekkai key <create|list|revoke> [flags]")
	}
	sub := args[0]
	rest := args[1:]

	switch sub {
	case "create":
		fs := flag.NewFlagSet("key create", flag.ContinueOnError)
		fs.SetOutput(stderr)
		cfgPath := fs.String("config", "", "path to kekkai config file")
		name := fs.String("name", "", "unique key name")
		scopesStr := fs.String("scopes", "read", "comma-separated scopes (read,write,admin)")
		ttl := fs.Duration("ttl", 0, "optional key TTL (e.g. 720h; 0 means no expiry)")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if *name == "" {
			return errors.New("-name is required")
		}
		cfg, err := config.Load(*cfgPath)
		if err != nil {
			return err
		}
		ks, err := filestore.NewKeyStore(filepath.Join(cfg.DataDir, "keys.json"))
		if err != nil {
			return err
		}
		var scopes []domain.Scope
		for _, part := range strings.Split(*scopesStr, ",") {
			sc, err := domain.ParseScope(part)
			if err != nil {
				return err
			}
			scopes = append(scopes, sc)
		}
		var expiresAt *time.Time
		if *ttl > 0 {
			exp := time.Now().UTC().Add(*ttl)
			expiresAt = &exp
		}
		rawKey, rec, err := ks.Create(*name, scopes, expiresAt)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Created API key %q (scopes: %v)\n", rec.Name, rec.Scopes)
		if rec.ExpiresAt != nil {
			fmt.Fprintf(stdout, "Expires at: %s\n", rec.ExpiresAt.Format(time.RFC3339))
		}
		fmt.Fprintf(stdout, "Key (shown once, store securely):\n%s\n", rawKey)
		return nil

	case "list":
		fs := flag.NewFlagSet("key list", flag.ContinueOnError)
		fs.SetOutput(stderr)
		cfgPath := fs.String("config", "", "path to kekkai config file")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		cfg, err := config.Load(*cfgPath)
		if err != nil {
			return err
		}
		ks, err := filestore.NewKeyStore(filepath.Join(cfg.DataDir, "keys.json"))
		if err != nil {
			return err
		}
		tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "NAME\tSCOPES\tCREATED\tEXPIRES\tSTATUS")
		now := time.Now().UTC()
		for _, k := range ks.List() {
			exp := "never"
			if k.ExpiresAt != nil {
				exp = k.ExpiresAt.Format(time.RFC3339)
			}
			status := "active"
			if k.RevokedAt != nil {
				status = "revoked"
			} else if !k.IsActive(now) {
				status = "expired"
			}
			fmt.Fprintf(tw, "%s\t%v\t%s\t%s\t%s\n", k.Name, k.Scopes, k.CreatedAt.Format(time.RFC3339), exp, status)
		}
		return tw.Flush()

	case "revoke":
		fs := flag.NewFlagSet("key revoke", flag.ContinueOnError)
		fs.SetOutput(stderr)
		cfgPath := fs.String("config", "", "path to kekkai config file")
		name := fs.String("name", "", "key name to revoke")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if *name == "" {
			return errors.New("-name is required")
		}
		cfg, err := config.Load(*cfgPath)
		if err != nil {
			return err
		}
		ks, err := filestore.NewKeyStore(filepath.Join(cfg.DataDir, "keys.json"))
		if err != nil {
			return err
		}
		if err := ks.Revoke(*name); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Revoked API key %q\n", *name)
		return nil

	default:
		return fmt.Errorf("unknown key subcommand %q (expected create, list, or revoke)", sub)
	}
}

func runCookieCmd(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: kekkai cookie issue [-config path] -subject <subject> [-ip <client-ip>] [-ttl 24h]")
	}
	if args[0] != "issue" {
		return fmt.Errorf("unknown cookie subcommand %q (expected issue)", args[0])
	}
	fs := flag.NewFlagSet("cookie issue", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "path to kekkai config file")
	subject := fs.String("subject", "", "cookie subject")
	clientIP := fs.String("ip", "", "client IP encoded in the cookie (needed when bind_ip is enabled)")
	ttl := fs.Duration("ttl", 0, "cookie TTL (defaults to cookie.ttl from config)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *subject == "" {
		return errors.New("-subject is required")
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	if cfg.Cookie.Secret == "" {
		return errors.New("cookie.secret must be configured to issue cookies")
	}
	d := *ttl
	if d == 0 {
		parsed, err := time.ParseDuration(cfg.Cookie.TTL)
		if err != nil {
			return fmt.Errorf("parse cookie.ttl: %w", err)
		}
		d = parsed
	}
	token, err := cookie.NewVerifier([]byte(cfg.Cookie.Secret)).Issue(*subject, *clientIP, d)
	if err != nil {
		return fmt.Errorf("issue cookie: %w", err)
	}
	fmt.Fprintf(stdout, "%s=%s\n", cfg.Cookie.CookieName, token)
	return nil
}

func runServe(cfgPath string, ov serveOverrides, stdout io.Writer) error {
	logger := slog.New(slog.NewJSONHandler(stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	if ov.pathPrefixSet {
		norm, err := config.NormalizePathPrefix(ov.pathPrefix)
		if err != nil {
			return err
		}
		cfg.PathPrefix = norm
	}
	if ov.uiEnabledSet {
		cfg.UI.Enabled = ov.uiEnabled
	}

	store, err := filestore.NewStateStore(filepath.Join(cfg.DataDir, "state.json"))
	if err != nil {
		return err
	}
	keys, err := filestore.NewKeyStore(filepath.Join(cfg.DataDir, "keys.json"))
	if err != nil {
		return err
	}
	aud, err := auditlog.NewFileLogger(cfg.AuditLog)
	if err != nil {
		return err
	}
	defer func() { _ = aud.Close() }()

	reservedPorts := []int{cfg.HTTPPort, cfg.HTTPSPort}
	if _, pStr, err := net.SplitHostPort(cfg.Listen); err == nil {
		if p, err := strconv.Atoi(pStr); err == nil {
			reservedPorts = append(reservedPorts, p)
		}
	}
	if cfg.Metrics.Enabled {
		if _, pStr, err := net.SplitHostPort(cfg.Metrics.Listen); err == nil {
			if p, err := strconv.Atoi(pStr); err == nil {
				reservedPorts = append(reservedPorts, p)
			}
		}
	}

	verifier := cookie.NewVerifier([]byte(cfg.Cookie.Secret))
	pol := policy.NewValidator(policy.Config{
		MaxSites:                cfg.Policy.MaxSites,
		MaxStreams:              cfg.Policy.MaxStreams,
		EnableLayer4:            cfg.Policy.EnableLayer4,
		AllowedL4Ports:          cfg.Policy.AllowedL4Ports,
		ReservedPorts:           reservedPorts,
		AllowPrivateUpstreams:   cfg.Policy.AllowPrivateUpstreams,
		AllowLoopbackUpstreams:  cfg.Policy.AllowLoopbackUpstreams,
		AllowLinkLocalUpstreams: cfg.Policy.AllowLinkLocalUpstreams,
		AllowContainerIPs:       cfg.Policy.AllowContainerIPs,
		ResolveUpstreamDNS:      cfg.Policy.ResolveUpstreamDNS,
		CookieSecretConfigured:  verifier.IsConfigured(),
	})

	var met *prometheus.Collector
	var metricsSink port.MetricsSink
	if cfg.Metrics.Enabled {
		met = prometheus.NewCollector()
		metricsSink = met
	}

	healthCfg := syshealth.DefaultConfig()
	if d, err := time.ParseDuration(cfg.Health.SampleInterval); err == nil && d > 0 {
		healthCfg.SampleInterval = d
	}
	if cfg.Health.EWMAAlpha > 0 {
		healthCfg.EWMAAlpha = cfg.Health.EWMAAlpha
	}
	if cfg.Health.MemoryLimitBytes > 0 {
		healthCfg.MemoryLimitBytes = cfg.Health.MemoryLimitBytes
	}
	sampler := syshealth.NewSampler(healthCfg)
	if cfg.Health.Enabled {
		sampler.Start(context.Background())
		defer sampler.Stop()
	}

	trafficStore, err := buildTrafficStore(cfg.TrafficControl)
	if err != nil {
		return err
	}
	defer func() { _ = trafficStore.Close() }()

	caddy.SetRuntime(&caddy.Runtime{
		Traffic: trafficStore,
		Health:  sampler,
		Cookies: verifier,
		Metrics: metricsSink,
		OnCaddyGatherer: func(g prom.Gatherer) {
			if met != nil {
				met.SetExtraGatherer(g)
			}
		},
	})

	compiler := caddy.NewCompiler(caddy.Options{
		HTTPPort:      cfg.HTTPPort,
		HTTPSPort:     cfg.HTTPSPort,
		EnableMetrics: cfg.Metrics.Enabled && cfg.Metrics.CaddyMetrics,
		CookieName:    cfg.Cookie.CookieName,
		ACME: caddy.ACMEOptions{
			Provider:            cfg.ACME.Provider,
			Email:               cfg.ACME.Email,
			CloudflareAPIToken:  cfg.ACME.Cloudflare.APIToken,
			CloudflareZoneToken: cfg.ACME.Cloudflare.ZoneToken,
		},
	})
	loader := caddy.NewLoader()

	siteSvc, err := service.NewSiteService(service.SiteServiceConfig{
		Repo:     store,
		Compiler: compiler,
		Proxy:    loader,
		Policy:   pol,
		Audit:    aud,
		Metrics:  metricsSink,
		Health:   sampler,
		Traffic:  trafficStore,
		MaxSites: cfg.Policy.MaxSites,
	})
	if err != nil {
		return err
	}

	if os.Getenv("XDG_CONFIG_HOME") == "" {
		_ = os.Setenv("XDG_CONFIG_HOME", filepath.Join(cfg.DataDir, ".config"))
	}
	if os.Getenv("XDG_DATA_HOME") == "" {
		_ = os.Setenv("XDG_DATA_HOME", filepath.Join(cfg.DataDir, ".local"))
	}

	initialState := store.Current()
	if err := pol.ValidateState(initialState); err != nil {
		return fmt.Errorf("persisted state failed policy validation: %w", err)
	}
	initialJSON, initialHash, err := compiler.Compile(initialState)
	if err != nil {
		return fmt.Errorf("compile initial Caddy config: %w", err)
	}
	if err := loader.Load(initialJSON); err != nil {
		return fmt.Errorf("initial caddy load failed: %w", err)
	}
	defer func() {
		if stopErr := loader.Stop(); stopErr != nil {
			logger.Error("caddy stop failed", "error", stopErr)
		}
	}()
	logger.Info("caddy started with admin API disabled", "config_hash", initialHash)

	rootCtx, rootCancel := context.WithCancel(context.Background())
	defer rootCancel()

	if cfg.Discovery.Docker.Enabled {
		debounce := 250 * time.Millisecond
		if d, err := time.ParseDuration(cfg.Discovery.Docker.Debounce); err == nil && d > 0 {
			debounce = d
		}
		dockerProv := docker.NewProvider(docker.Config{
			SocketPath:  cfg.Discovery.Docker.Socket,
			Debounce:    debounce,
			LabelPrefix: cfg.Discovery.Docker.LabelPrefix,
			DefaultTLS:  cfg.Discovery.Docker.DefaultTLS,
			Logger:      logger,
		})
		discSvc, err := service.NewDiscoveryService(service.DiscoveryServiceConfig{
			Provider:   dockerProv,
			Reconciler: siteSvc,
			Source:     domain.SourceDocker,
			Debounce:   debounce,
			OnError: func(err error) {
				logger.Warn("docker discovery error", "error", err)
			},
		})
		if err != nil {
			return err
		}
		if err := discSvc.SyncOnce(rootCtx); err != nil {
			logger.Warn("initial docker discovery sync failed", "error", err)
		}
		go func() {
			if err := discSvc.Run(rootCtx); err != nil && !errors.Is(err, context.Canceled) {
				logger.Error("docker discovery loop exited", "error", err)
			}
		}()
	}

	apiSrv, err := httpapi.NewServer(httpapi.Config{
		Sites: siteSvc,
		Keys:  keys,
		Audit: aud,
		RateLimits: httpapi.RateLimitConfig{
			PerIPRPS:    cfg.RateLimit.PerIPRPS,
			PerIPBurst:  cfg.RateLimit.PerIPBurst,
			PerKeyRPS:   cfg.RateLimit.PerKeyRPS,
			PerKeyBurst: cfg.RateLimit.PerKeyBurst,
		},
		Metrics:    metricsSink,
		Logger:     logger,
		PathPrefix: cfg.PathPrefix,
		UIEnabled:  cfg.UI.Enabled,
	})
	if err != nil {
		return err
	}

	ln, err := openListener(cfg.Listen, cfg.UnixMode)
	if err != nil {
		return err
	}
	defer func() { _ = ln.Close() }()

	tlsCfg, err := buildTLSConfig(cfg.TLS)
	if err != nil {
		return err
	}

	httpSrv := &http.Server{
		Handler:           apiSrv,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}

	var metricsSrv *http.Server
	if cfg.Metrics.Enabled && met != nil {
		mLn, err := openListener(cfg.Metrics.Listen, cfg.UnixMode)
		if err != nil {
			return err
		}
		defer func() { _ = mLn.Close() }()

		mMux := http.NewServeMux()
		mMux.Handle(cfg.Metrics.Path, met.Handler(cfg.Metrics.CaddyMetrics))
		metricsSrv = &http.Server{
			Handler:           mMux,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      15 * time.Second,
			IdleTimeout:       60 * time.Second,
			MaxHeaderBytes:    16 << 10,
		}
		go func() {
			logger.Info("metrics endpoint listening", "addr", cfg.Metrics.Listen, "path", cfg.Metrics.Path)
			if mErr := metricsSrv.Serve(mLn); mErr != nil && !errors.Is(mErr, http.ErrServerClosed) {
				logger.Error("metrics server error", "error", mErr)
			}
		}()
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("control API listening",
			"addr", cfg.Listen,
			"path_prefix", cfg.PathPrefix,
			"ui_enabled", cfg.UI.Enabled,
			"mtls", cfg.TLS.ClientCAFile != "",
		)
		var serveErr error
		if tlsCfg != nil {
			serveErr = httpSrv.ServeTLS(ln, "", "")
		} else {
			serveErr = httpSrv.Serve(ln)
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
		}
		close(errCh)
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	select {
	case sig := <-sigCh:
		logger.Info("shutting down", "signal", sig.String())
		rootCancel()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if metricsSrv != nil {
			_ = metricsSrv.Shutdown(ctx)
		}
		return httpSrv.Shutdown(ctx)
	case serveErr := <-errCh:
		rootCancel()
		if metricsSrv != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = metricsSrv.Shutdown(ctx)
			cancel()
		}
		return serveErr
	}
}

func buildTrafficStore(tc config.TrafficControlConfig) (port.TrafficStore, error) {
	keyTTL := 5 * time.Minute
	if d, err := time.ParseDuration(tc.KeyTTL); err == nil && d > 0 {
		keyTTL = d
	}
	if strings.EqualFold(tc.Backend, "redis") {
		client := goredis.NewClient(&goredis.Options{
			Addr:     tc.Redis.Addr,
			Password: tc.Redis.Password,
			DB:       tc.Redis.DB,
		})
		failMode := redisstore.FailOpen
		if strings.EqualFold(tc.Redis.FailMode, "closed") {
			failMode = redisstore.FailClosed
		}
		return redisstore.NewStore(client, redisstore.Config{
			Prefix:   tc.Redis.KeyPrefix,
			FailMode: failMode,
			KeyTTL:   keyTTL,
			MaxKeys:  tc.MaxKeys,
		})
	}
	sweep := 30 * time.Second
	if d, err := time.ParseDuration(tc.SweepInterval); err == nil && d > 0 {
		sweep = d
	}
	return local.NewStore(local.Config{
		MaxKeys:       tc.MaxKeys,
		KeyTTL:        keyTTL,
		SweepInterval: sweep,
	}), nil
}

func openListener(listen string, unixMode os.FileMode) (net.Listener, error) {
	if strings.HasPrefix(listen, "unix://") {
		sockPath := strings.TrimPrefix(listen, "unix://")
		if err := os.MkdirAll(filepath.Dir(sockPath), 0o750); err != nil {
			return nil, fmt.Errorf("create socket directory: %w", err)
		}
		_ = os.Remove(sockPath)
		ln, err := net.Listen("unix", sockPath)
		if err != nil {
			return nil, fmt.Errorf("listen unix %q: %w", sockPath, err)
		}
		mode := unixMode
		if mode == 0 {
			mode = 0o660
		}
		if err := os.Chmod(sockPath, mode); err != nil {
			_ = ln.Close()
			return nil, fmt.Errorf("chmod unix socket: %w", err)
		}
		return ln, nil
	}
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return nil, fmt.Errorf("listen tcp %q: %w", listen, err)
	}
	return ln, nil
}

func buildTLSConfig(t config.TLSConfig) (*tls.Config, error) {
	if t.CertFile == "" {
		return nil, nil
	}
	cert, err := tls.LoadX509KeyPair(t.CertFile, t.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("load server TLS keypair: %w", err)
	}
	cfg := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	}
	if t.ClientCAFile != "" {
		caPEM, err := os.ReadFile(t.ClientCAFile)
		if err != nil {
			return nil, fmt.Errorf("read client CA file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, errors.New("failed to parse client CA PEM")
		}
		cfg.ClientCAs = pool
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return cfg, nil
}
