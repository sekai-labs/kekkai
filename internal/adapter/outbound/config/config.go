package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type TLSConfig struct {
	CertFile     string `json:"cert_file" yaml:"cert_file"`
	KeyFile      string `json:"key_file" yaml:"key_file"`
	ClientCAFile string `json:"client_ca_file" yaml:"client_ca_file"`
}

type CookieConfig struct {
	Secret     string `json:"secret" yaml:"secret"`
	CookieName string `json:"cookie_name" yaml:"cookie_name"`
	TTL        string `json:"ttl" yaml:"ttl"`
}

type RedisConfig struct {
	Addr      string `json:"addr" yaml:"addr"`
	Password  string `json:"password" yaml:"password"`
	DB        int    `json:"db" yaml:"db"`
	KeyPrefix string `json:"key_prefix" yaml:"key_prefix"`
	FailMode  string `json:"fail_mode" yaml:"fail_mode"`
}

type TrafficControlConfig struct {
	Backend       string      `json:"backend" yaml:"backend"`
	MaxKeys       int         `json:"max_keys" yaml:"max_keys"`
	SweepInterval string      `json:"sweep_interval" yaml:"sweep_interval"`
	KeyTTL        string      `json:"key_ttl" yaml:"key_ttl"`
	Redis         RedisConfig `json:"redis" yaml:"redis"`
}

type HealthConfig struct {
	Enabled          bool    `json:"enabled" yaml:"enabled"`
	SampleInterval   string  `json:"sample_interval" yaml:"sample_interval"`
	EWMAAlpha        float64 `json:"ewma_alpha" yaml:"ewma_alpha"`
	MemoryLimitBytes uint64  `json:"memory_limit_bytes" yaml:"memory_limit_bytes"`
}

type DockerDiscoveryConfig struct {
	Enabled     bool   `json:"enabled" yaml:"enabled"`
	Socket      string `json:"socket" yaml:"socket"`
	Debounce    string `json:"debounce" yaml:"debounce"`
	LabelPrefix string `json:"label_prefix" yaml:"label_prefix"`
	DefaultTLS  string `json:"default_tls" yaml:"default_tls"`
}

type DiscoveryConfig struct {
	Docker DockerDiscoveryConfig `json:"docker" yaml:"docker"`
}

type MetricsConfig struct {
	Enabled      bool   `json:"enabled" yaml:"enabled"`
	Listen       string `json:"listen" yaml:"listen"`
	Path         string `json:"path" yaml:"path"`
	CaddyMetrics bool   `json:"caddy_metrics" yaml:"caddy_metrics"`
}

type PolicyConfig struct {
	MaxSites                int    `json:"max_sites" yaml:"max_sites"`
	MaxStreams              int    `json:"max_streams" yaml:"max_streams"`
	EnableLayer4            bool   `json:"enable_l4" yaml:"enable_l4"`
	AllowedL4Ports          string `json:"allowed_l4_ports" yaml:"allowed_l4_ports"`
	AllowPrivateUpstreams   bool   `json:"allow_private_upstreams" yaml:"allow_private_upstreams"`
	AllowLoopbackUpstreams  bool   `json:"allow_loopback_upstreams" yaml:"allow_loopback_upstreams"`
	AllowLinkLocalUpstreams bool   `json:"allow_link_local_upstreams" yaml:"allow_link_local_upstreams"`
	AllowContainerIPs       bool   `json:"allow_container_ips" yaml:"allow_container_ips"`
	ResolveUpstreamDNS      bool   `json:"resolve_upstream_dns" yaml:"resolve_upstream_dns"`
}

type RateLimitConfig struct {
	PerIPRPS    float64 `json:"per_ip_rps" yaml:"per_ip_rps"`
	PerIPBurst  int     `json:"per_ip_burst" yaml:"per_ip_burst"`
	PerKeyRPS   float64 `json:"per_key_rps" yaml:"per_key_rps"`
	PerKeyBurst int     `json:"per_key_burst" yaml:"per_key_burst"`
}

type CloudflareACMEConfig struct {
	APIToken  string `json:"api_token" yaml:"api_token"`
	ZoneToken string `json:"zone_token" yaml:"zone_token"`
}

type ACMEConfig struct {
	Provider   string               `json:"provider" yaml:"provider"`
	Email      string               `json:"email" yaml:"email"`
	Cloudflare CloudflareACMEConfig `json:"cloudflare" yaml:"cloudflare"`
}

type UIConfig struct {
	Enabled bool `json:"enabled" yaml:"enabled"`
}

type Config struct {
	Listen         string               `json:"listen" yaml:"listen"`
	PathPrefix     string               `json:"path_prefix" yaml:"path_prefix"`
	UnixMode       os.FileMode          `json:"unix_mode" yaml:"unix_mode"`
	DataDir        string               `json:"data_dir" yaml:"data_dir"`
	AuditLog       string               `json:"audit_log" yaml:"audit_log"`
	HTTPPort       int                  `json:"http_port" yaml:"http_port"`
	HTTPSPort      int                  `json:"https_port" yaml:"https_port"`
	UI             UIConfig             `json:"ui" yaml:"ui"`
	TLS            TLSConfig            `json:"tls" yaml:"tls"`
	ACME           ACMEConfig           `json:"acme" yaml:"acme"`
	Cookie         CookieConfig         `json:"cookie" yaml:"cookie"`
	TrafficControl TrafficControlConfig `json:"traffic_control" yaml:"traffic_control"`
	Health         HealthConfig         `json:"health" yaml:"health"`
	Discovery      DiscoveryConfig      `json:"discovery" yaml:"discovery"`
	Policy         PolicyConfig         `json:"policy" yaml:"policy"`
	RateLimit      RateLimitConfig      `json:"rate_limit" yaml:"rate_limit"`
	Metrics        MetricsConfig        `json:"metrics" yaml:"metrics"`
}

func Default() Config {
	return Config{
		Listen:    "127.0.0.1:9443",
		UnixMode:  0o660,
		DataDir:   "./data",
		HTTPPort:  80,
		HTTPSPort: 443,
		Cookie: CookieConfig{
			CookieName: "kekkai_gate",
			TTL:        "24h",
		},
		TrafficControl: TrafficControlConfig{
			Backend:       "local",
			MaxKeys:       65536,
			SweepInterval: "1m",
			KeyTTL:        "10m",
			Redis: RedisConfig{
				KeyPrefix: "kekkai:",
				FailMode:  "closed",
			},
		},
		Health: HealthConfig{
			Enabled:        true,
			SampleInterval: "2s",
			EWMAAlpha:      0.3,
		},
		Discovery: DiscoveryConfig{
			Docker: DockerDiscoveryConfig{
				Enabled:     false,
				Socket:      "/var/run/docker.sock",
				Debounce:    "250ms",
				LabelPrefix: "kekkai.",
				DefaultTLS:  "off",
			},
		},
		Policy: PolicyConfig{
			MaxSites:       256,
			MaxStreams:     128,
			EnableLayer4:   false,
			AllowedL4Ports: "10000-20000",
		},
		RateLimit: RateLimitConfig{
			PerIPRPS:    20,
			PerIPBurst:  40,
			PerKeyRPS:   50,
			PerKeyBurst: 100,
		},
		Metrics: MetricsConfig{
			Enabled:      false,
			Listen:       "127.0.0.1:9100",
			Path:         "/metrics",
			CaddyMetrics: true,
		},
	}
}

func Load(path string) (Config, error) {
	return LoadWithEnv(path, os.Getenv)
}

func LoadWithEnv(path string, getenv func(string) string) (Config, error) {
	cfg := Default()
	if path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return Config{}, fmt.Errorf("read config %q: %w", path, err)
		}
		ext := strings.ToLower(filepath.Ext(path))
		switch ext {
		case ".json":
			if err := decodeStrictJSON(raw, &cfg); err != nil {
				return Config{}, fmt.Errorf("parse JSON config %q: %w", path, err)
			}
		case ".yaml", ".yml":
			if err := decodeStrictYAML(raw, &cfg); err != nil {
				return Config{}, fmt.Errorf("parse YAML config %q: %w", path, err)
			}
		default:
			trimmed := bytes.TrimSpace(raw)
			if len(trimmed) > 0 && trimmed[0] == '{' {
				if err := decodeStrictJSON(raw, &cfg); err != nil {
					return Config{}, fmt.Errorf("parse config %q: %w", path, err)
				}
			} else {
				if err := decodeStrictYAML(raw, &cfg); err != nil {
					return Config{}, fmt.Errorf("parse config %q: %w", path, err)
				}
			}
		}
	}

	if getenv != nil {
		if err := applyEnv(&cfg, getenv); err != nil {
			return Config{}, err
		}
	}

	if err := Validate(&cfg); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func decodeStrictJSON(raw []byte, dst *Config) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("unexpected trailing JSON data")
		}
		return err
	}
	return nil
}

func decodeStrictYAML(raw []byte, dst *Config) error {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(dst); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

func applyEnv(cfg *Config, getenv func(string) string) error {
	if v := getenv("KEKKAI_LISTEN"); v != "" {
		cfg.Listen = v
	}
	if v := getenv("KEKKAI_PATH_PREFIX"); v != "" {
		cfg.PathPrefix = v
	}
	if err := envBool(getenv, "KEKKAI_UI_ENABLED", &cfg.UI.Enabled); err != nil {
		return err
	}
	if v := getenv("KEKKAI_UNIX_MODE"); v != "" {
		m, err := strconv.ParseUint(v, 8, 32)
		if err != nil {
			return fmt.Errorf("invalid KEKKAI_UNIX_MODE %q: %w", v, err)
		}
		cfg.UnixMode = os.FileMode(m)
	}
	if v := getenv("KEKKAI_DATA_DIR"); v != "" {
		cfg.DataDir = v
	}
	if v := getenv("KEKKAI_AUDIT_LOG"); v != "" {
		cfg.AuditLog = v
	}
	if err := envInt(getenv, "KEKKAI_HTTP_PORT", &cfg.HTTPPort); err != nil {
		return err
	}
	if err := envInt(getenv, "KEKKAI_HTTPS_PORT", &cfg.HTTPSPort); err != nil {
		return err
	}
	if v := getenv("KEKKAI_TLS_CERT_FILE"); v != "" {
		cfg.TLS.CertFile = v
	}
	if v := getenv("KEKKAI_TLS_KEY_FILE"); v != "" {
		cfg.TLS.KeyFile = v
	}
	if v := getenv("KEKKAI_TLS_CLIENT_CA_FILE"); v != "" {
		cfg.TLS.ClientCAFile = v
	}
	if v := getenv("KEKKAI_ACME_PROVIDER"); v != "" {
		cfg.ACME.Provider = v
	}
	if v := getenv("KEKKAI_ACME_EMAIL"); v != "" {
		cfg.ACME.Email = v
	}
	if v := getenv("KEKKAI_ACME_CLOUDFLARE_API_TOKEN"); v != "" {
		cfg.ACME.Cloudflare.APIToken = v
	}
	if v := getenv("KEKKAI_ACME_CLOUDFLARE_ZONE_TOKEN"); v != "" {
		cfg.ACME.Cloudflare.ZoneToken = v
	}
	if v := getenv("KEKKAI_COOKIE_SECRET"); v != "" {
		cfg.Cookie.Secret = v
	}
	if v := getenv("KEKKAI_COOKIE_NAME"); v != "" {
		cfg.Cookie.CookieName = v
	}
	if v := getenv("KEKKAI_COOKIE_TTL"); v != "" {
		cfg.Cookie.TTL = v
	}
	if v := getenv("KEKKAI_TRAFFIC_BACKEND"); v != "" {
		cfg.TrafficControl.Backend = v
	}
	if err := envInt(getenv, "KEKKAI_TRAFFIC_MAX_KEYS", &cfg.TrafficControl.MaxKeys); err != nil {
		return err
	}
	if v := getenv("KEKKAI_TRAFFIC_SWEEP_INTERVAL"); v != "" {
		cfg.TrafficControl.SweepInterval = v
	}
	if v := getenv("KEKKAI_TRAFFIC_KEY_TTL"); v != "" {
		cfg.TrafficControl.KeyTTL = v
	}
	if v := getenv("KEKKAI_REDIS_ADDR"); v != "" {
		cfg.TrafficControl.Redis.Addr = v
	}
	if v := getenv("KEKKAI_REDIS_PASSWORD"); v != "" {
		cfg.TrafficControl.Redis.Password = v
	}
	if err := envInt(getenv, "KEKKAI_REDIS_DB", &cfg.TrafficControl.Redis.DB); err != nil {
		return err
	}
	if v := getenv("KEKKAI_REDIS_KEY_PREFIX"); v != "" {
		cfg.TrafficControl.Redis.KeyPrefix = v
	}
	if v := getenv("KEKKAI_REDIS_FAIL_MODE"); v != "" {
		cfg.TrafficControl.Redis.FailMode = v
	}
	if err := envBool(getenv, "KEKKAI_HEALTH_ENABLED", &cfg.Health.Enabled); err != nil {
		return err
	}
	if v := getenv("KEKKAI_HEALTH_SAMPLE_INTERVAL"); v != "" {
		cfg.Health.SampleInterval = v
	}
	if err := envFloat(getenv, "KEKKAI_HEALTH_EWMA_ALPHA", &cfg.Health.EWMAAlpha); err != nil {
		return err
	}
	if v := getenv("KEKKAI_HEALTH_MEMORY_LIMIT_BYTES"); v != "" {
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			return fmt.Errorf("invalid KEKKAI_HEALTH_MEMORY_LIMIT_BYTES %q: %w", v, err)
		}
		cfg.Health.MemoryLimitBytes = n
	}
	if err := envBool(getenv, "KEKKAI_DISCOVERY_DOCKER_ENABLED", &cfg.Discovery.Docker.Enabled); err != nil {
		return err
	}
	if v := getenv("KEKKAI_DISCOVERY_DOCKER_SOCKET"); v != "" {
		cfg.Discovery.Docker.Socket = v
	}
	if v := getenv("KEKKAI_DISCOVERY_DOCKER_DEBOUNCE"); v != "" {
		cfg.Discovery.Docker.Debounce = v
	}
	if v := getenv("KEKKAI_DISCOVERY_DOCKER_LABEL_PREFIX"); v != "" {
		cfg.Discovery.Docker.LabelPrefix = v
	}
	if v := getenv("KEKKAI_DISCOVERY_DOCKER_DEFAULT_TLS"); v != "" {
		cfg.Discovery.Docker.DefaultTLS = v
	}
	if err := envBool(getenv, "KEKKAI_METRICS_ENABLED", &cfg.Metrics.Enabled); err != nil {
		return err
	}
	if v := getenv("KEKKAI_METRICS_LISTEN"); v != "" {
		cfg.Metrics.Listen = v
	}
	if v := getenv("KEKKAI_METRICS_PATH"); v != "" {
		cfg.Metrics.Path = v
	}
	if err := envBool(getenv, "KEKKAI_METRICS_CADDY_METRICS", &cfg.Metrics.CaddyMetrics); err != nil {
		return err
	}
	if err := envInt(getenv, "KEKKAI_POLICY_MAX_SITES", &cfg.Policy.MaxSites); err != nil {
		return err
	}
	if err := envInt(getenv, "KEKKAI_POLICY_MAX_STREAMS", &cfg.Policy.MaxStreams); err != nil {
		return err
	}
	if err := envBool(getenv, "KEKKAI_POLICY_ENABLE_L4", &cfg.Policy.EnableLayer4); err != nil {
		return err
	}
	if v := getenv("KEKKAI_POLICY_ALLOWED_L4_PORTS"); v != "" {
		cfg.Policy.AllowedL4Ports = v
	}
	if err := envBool(getenv, "KEKKAI_POLICY_ALLOW_PRIVATE_UPSTREAMS", &cfg.Policy.AllowPrivateUpstreams); err != nil {
		return err
	}
	if err := envBool(getenv, "KEKKAI_POLICY_ALLOW_LOOPBACK_UPSTREAMS", &cfg.Policy.AllowLoopbackUpstreams); err != nil {
		return err
	}
	if err := envBool(getenv, "KEKKAI_POLICY_ALLOW_LINK_LOCAL_UPSTREAMS", &cfg.Policy.AllowLinkLocalUpstreams); err != nil {
		return err
	}
	if err := envBool(getenv, "KEKKAI_POLICY_ALLOW_CONTAINER_IPS", &cfg.Policy.AllowContainerIPs); err != nil {
		return err
	}
	if err := envBool(getenv, "KEKKAI_POLICY_RESOLVE_UPSTREAM_DNS", &cfg.Policy.ResolveUpstreamDNS); err != nil {
		return err
	}
	if err := envFloat(getenv, "KEKKAI_RATE_LIMIT_PER_IP_RPS", &cfg.RateLimit.PerIPRPS); err != nil {
		return err
	}
	if err := envInt(getenv, "KEKKAI_RATE_LIMIT_PER_IP_BURST", &cfg.RateLimit.PerIPBurst); err != nil {
		return err
	}
	if err := envFloat(getenv, "KEKKAI_RATE_LIMIT_PER_KEY_RPS", &cfg.RateLimit.PerKeyRPS); err != nil {
		return err
	}
	if err := envInt(getenv, "KEKKAI_RATE_LIMIT_PER_KEY_BURST", &cfg.RateLimit.PerKeyBurst); err != nil {
		return err
	}
	return nil
}

func envInt(getenv func(string) string, key string, dst *int) error {
	v := getenv(key)
	if v == "" {
		return nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fmt.Errorf("invalid %s %q: %w", key, v, err)
	}
	*dst = n
	return nil
}

func envBool(getenv func(string) string, key string, dst *bool) error {
	v := getenv(key)
	if v == "" {
		return nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return fmt.Errorf("invalid %s %q: %w", key, v, err)
	}
	*dst = b
	return nil
}

func envFloat(getenv func(string) string, key string, dst *float64) error {
	v := getenv(key)
	if v == "" {
		return nil
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil {
		return fmt.Errorf("invalid %s %q: %w", key, v, err)
	}
	*dst = f
	return nil
}

func Validate(cfg *Config) error {
	if cfg.DataDir == "" {
		return errors.New("data_dir must not be empty")
	}
	if cfg.AuditLog == "" {
		cfg.AuditLog = filepath.Join(cfg.DataDir, "audit.jsonl")
	}
	if cfg.HTTPPort <= 0 || cfg.HTTPPort > 65535 {
		return errors.New("http_port must be 1..65535")
	}
	if cfg.HTTPSPort <= 0 || cfg.HTTPSPort > 65535 {
		return errors.New("https_port must be 1..65535")
	}
	if err := validateListenAddr("control API", cfg.Listen); err != nil {
		return err
	}
	normPrefix, err := NormalizePathPrefix(cfg.PathPrefix)
	if err != nil {
		return err
	}
	cfg.PathPrefix = normPrefix
	if (cfg.TLS.CertFile != "") != (cfg.TLS.KeyFile != "") {
		return errors.New("tls.cert_file and tls.key_file must both be set")
	}
	if cfg.TLS.ClientCAFile != "" && cfg.TLS.CertFile == "" {
		return errors.New("tls.client_ca_file requires tls.cert_file and tls.key_file")
	}

	switch strings.ToLower(strings.TrimSpace(cfg.ACME.Provider)) {
	case "", "default":
	case "cloudflare":
		cfg.ACME.Provider = "cloudflare"
		if cfg.ACME.Cloudflare.APIToken == "" {
			return errors.New("acme.cloudflare.api_token must not be empty when acme.provider is cloudflare")
		}
	default:
		return fmt.Errorf("acme.provider must be \"default\" or \"cloudflare\", got %q", cfg.ACME.Provider)
	}

	if cfg.Cookie.CookieName == "" {
		return errors.New("cookie.cookie_name must not be empty")
	}
	if err := validatePositiveDuration("cookie.ttl", cfg.Cookie.TTL); err != nil {
		return err
	}

	switch cfg.TrafficControl.Backend {
	case "local":
	case "redis":
		if cfg.TrafficControl.Redis.Addr == "" {
			return errors.New("traffic_control.redis.addr must not be empty when backend is redis")
		}
		if cfg.TrafficControl.Redis.FailMode != "open" && cfg.TrafficControl.Redis.FailMode != "closed" {
			return fmt.Errorf("traffic_control.redis.fail_mode must be \"open\" or \"closed\", got %q", cfg.TrafficControl.Redis.FailMode)
		}
		if cfg.TrafficControl.Redis.DB < 0 {
			return errors.New("traffic_control.redis.db must be non-negative")
		}
	default:
		return fmt.Errorf("traffic_control.backend must be \"local\" or \"redis\", got %q", cfg.TrafficControl.Backend)
	}
	if cfg.TrafficControl.MaxKeys <= 0 {
		return errors.New("traffic_control.max_keys must be positive")
	}
	if err := validatePositiveDuration("traffic_control.sweep_interval", cfg.TrafficControl.SweepInterval); err != nil {
		return err
	}
	if err := validatePositiveDuration("traffic_control.key_ttl", cfg.TrafficControl.KeyTTL); err != nil {
		return err
	}

	if cfg.Health.Enabled {
		if err := validatePositiveDuration("health.sample_interval", cfg.Health.SampleInterval); err != nil {
			return err
		}
		if cfg.Health.EWMAAlpha <= 0 || cfg.Health.EWMAAlpha > 1 {
			return errors.New("health.ewma_alpha must be in (0, 1]")
		}
	}

	if cfg.Discovery.Docker.Enabled {
		if cfg.Discovery.Docker.Socket == "" {
			return errors.New("discovery.docker.socket must not be empty when docker discovery is enabled")
		}
		if err := validatePositiveDuration("discovery.docker.debounce", cfg.Discovery.Docker.Debounce); err != nil {
			return err
		}
		if cfg.Discovery.Docker.LabelPrefix == "" {
			return errors.New("discovery.docker.label_prefix must not be empty")
		}
		if cfg.Discovery.Docker.DefaultTLS != "" && cfg.Discovery.Docker.DefaultTLS != "auto" && cfg.Discovery.Docker.DefaultTLS != "off" {
			return fmt.Errorf("discovery.docker.default_tls must be \"auto\" or \"off\", got %q", cfg.Discovery.Docker.DefaultTLS)
		}
	}

	if cfg.Policy.MaxSites <= 0 {
		return errors.New("policy.max_sites must be positive")
	}

	if cfg.RateLimit.PerIPRPS < 0 || cfg.RateLimit.PerIPBurst < 0 || cfg.RateLimit.PerKeyRPS < 0 || cfg.RateLimit.PerKeyBurst < 0 {
		return errors.New("rate_limit values must be non-negative")
	}

	if cfg.Metrics.Enabled {
		if cfg.Metrics.Path == "" || !strings.HasPrefix(cfg.Metrics.Path, "/") {
			return errors.New("metrics.path must start with '/'")
		}
		if err := validateListenAddr("metrics", cfg.Metrics.Listen); err != nil {
			return err
		}
		if cfg.Metrics.Listen == cfg.Listen {
			return errors.New("metrics.listen must differ from control API listen")
		}
	}

	return nil
}

func NormalizePathPrefix(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" || s == "/" {
		return "", nil
	}
	if !strings.HasPrefix(s, "/") {
		return "", fmt.Errorf("path_prefix must start with '/', got %q", raw)
	}
	if strings.ContainsAny(s, "?#\\ \t\r\n") {
		return "", fmt.Errorf("path_prefix contains invalid characters: %q", raw)
	}
	if strings.Contains(s, "//") {
		return "", fmt.Errorf("path_prefix must not contain empty segments ('//'): %q", raw)
	}
	s = strings.TrimRight(s, "/")
	for _, seg := range strings.Split(s, "/") {
		if seg == "." || seg == ".." {
			return "", fmt.Errorf("path_prefix must not contain path traversal segments: %q", raw)
		}
	}
	return s, nil
}

func validatePositiveDuration(field, raw string) error {
	d, err := time.ParseDuration(raw)
	if err != nil {
		return fmt.Errorf("invalid %s %q: %w", field, raw, err)
	}
	if d <= 0 {
		return fmt.Errorf("%s must be positive", field)
	}
	return nil
}

func validateListenAddr(label, listen string) error {
	if strings.HasPrefix(listen, "unix://") {
		if strings.TrimPrefix(listen, "unix://") == "" {
			return fmt.Errorf("%s unix socket path must not be empty", label)
		}
		return nil
	}
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return fmt.Errorf("invalid %s listen address %q: %w", label, listen, err)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || !addr.IsLoopback() {
		return fmt.Errorf("%s TCP listen address %q must be loopback (127.0.0.1 or ::1) or unix://", label, listen)
	}
	return nil
}
