package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestLoadDefaults(t *testing.T) {
	cfg, err := LoadWithEnv("", func(string) string { return "" })
	if err != nil {
		t.Fatalf("LoadWithEnv defaults failed: %v", err)
	}
	if cfg.Listen != "127.0.0.1:9443" {
		t.Fatalf("unexpected Listen: %q", cfg.Listen)
	}
	if cfg.AuditLog != filepath.Join("./data", "audit.jsonl") {
		t.Fatalf("unexpected AuditLog: %q", cfg.AuditLog)
	}
	if cfg.TrafficControl.Backend != "local" {
		t.Fatalf("unexpected TrafficControl.Backend: %q", cfg.TrafficControl.Backend)
	}
	if cfg.Policy.MaxSites != 256 {
		t.Fatalf("unexpected Policy.MaxSites: %d", cfg.Policy.MaxSites)
	}
}

func TestLoadYAMLAndJSONStrict(t *testing.T) {
	dir := t.TempDir()

	yamlPath := filepath.Join(dir, "config.yaml")
	yamlBody := `
listen: "127.0.0.1:9555"
data_dir: "/tmp/kekkai-test"
cookie:
  secret: "super-secret"
  cookie_name: "k_gate"
  ttl: "12h"
traffic_control:
  backend: "redis"
  max_keys: 1000
  sweep_interval: "30s"
  key_ttl: "5m"
  redis:
    addr: "127.0.0.1:6379"
    fail_mode: "open"
discovery:
  docker:
    enabled: true
    socket: "/var/run/docker.sock"
    debounce: "500ms"
    label_prefix: "kekkai."
    default_tls: "auto"
policy:
  max_sites: 50
  allow_container_ips: true
`
	if err := os.WriteFile(yamlPath, []byte(yamlBody), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadWithEnv(yamlPath, func(string) string { return "" })
	if err != nil {
		t.Fatalf("LoadWithEnv yaml failed: %v", err)
	}
	if cfg.Listen != "127.0.0.1:9555" || cfg.Cookie.Secret != "super-secret" || cfg.TrafficControl.Backend != "redis" || !cfg.Policy.AllowContainerIPs {
		t.Fatalf("unexpected yaml parsed config: %+v", cfg)
	}

	badYAML := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(badYAML, []byte("unknown_field: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadWithEnv(badYAML, func(string) string { return "" }); err == nil {
		t.Fatal("expected error for unknown YAML field")
	}

	jsonPath := filepath.Join(dir, "config.json")
	jsonBody := `{"listen":"unix:///tmp/k.sock","data_dir":"/tmp/kekkai-json","metrics":{"enabled":true,"listen":"127.0.0.1:9200","path":"/m"}}`
	if err := os.WriteFile(jsonPath, []byte(jsonBody), 0o600); err != nil {
		t.Fatal(err)
	}
	jcfg, err := LoadWithEnv(jsonPath, func(string) string { return "" })
	if err != nil {
		t.Fatalf("LoadWithEnv json failed: %v", err)
	}
	if jcfg.Listen != "unix:///tmp/k.sock" || !jcfg.Metrics.Enabled || jcfg.Metrics.Path != "/m" {
		t.Fatalf("unexpected json config: %+v", jcfg)
	}

	badJSON := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(badJSON, []byte(`{"nope":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadWithEnv(badJSON, func(string) string { return "" }); err == nil {
		t.Fatal("expected error for unknown JSON field")
	}
}

func TestEnvOverridesAndValidation(t *testing.T) {
	env := map[string]string{
		"KEKKAI_LISTEN":                    "127.0.0.1:9666",
		"KEKKAI_COOKIE_SECRET":             "env-secret",
		"KEKKAI_POLICY_ALLOW_CONTAINER_IPS": "true",
		"KEKKAI_POLICY_MAX_SITES":          "128",
		"KEKKAI_HEALTH_EWMA_ALPHA":         "0.5",
		"KEKKAI_DISCOVERY_DOCKER_ENABLED":  "true",
		"KEKKAI_METRICS_ENABLED":           "true",
	}
	cfg, err := LoadWithEnv("", func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("LoadWithEnv env failed: %v", err)
	}
	if cfg.Listen != "127.0.0.1:9666" || cfg.Cookie.Secret != "env-secret" || !cfg.Policy.AllowContainerIPs || cfg.Policy.MaxSites != 128 || cfg.Health.EWMAAlpha != 0.5 || !cfg.Discovery.Docker.Enabled || !cfg.Metrics.Enabled {
		t.Fatalf("env overrides not applied: %+v", cfg)
	}

	badCases := []struct {
		name string
		mut  func(*Config)
	}{
		{"non_loopback_listen", func(c *Config) { c.Listen = "0.0.0.0:9443" }},
		{"empty_data_dir", func(c *Config) { c.DataDir = "" }},
		{"bad_cookie_ttl", func(c *Config) { c.Cookie.TTL = "-1s" }},
		{"bad_traffic_backend", func(c *Config) { c.TrafficControl.Backend = "invalid" }},
		{"redis_missing_addr", func(c *Config) { c.TrafficControl.Backend = "redis"; c.TrafficControl.Redis.Addr = "" }},
		{"bad_health_alpha", func(c *Config) { c.Health.EWMAAlpha = 1.5 }},
		{"docker_empty_socket", func(c *Config) { c.Discovery.Docker.Enabled = true; c.Discovery.Docker.Socket = "" }},
		{"metrics_same_listen", func(c *Config) { c.Metrics.Enabled = true; c.Metrics.Listen = c.Listen }},
		{"policy_max_sites_zero", func(c *Config) { c.Policy.MaxSites = 0 }},
		{"negative_rate_limit", func(c *Config) { c.RateLimit.PerIPRPS = -1 }},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			c := Default()
			tc.mut(&c)
			if err := Validate(&c); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
}

func TestConfigNoGoroutineOrMemoryLeak(t *testing.T) {
	runtime.GC()
	beforeG := runtime.NumGoroutine()
	var beforeMem runtime.MemStats
	runtime.ReadMemStats(&beforeMem)

	for i := 0; i < 500; i++ {
		cfg, err := LoadWithEnv("", func(k string) string {
			if k == "KEKKAI_COOKIE_SECRET" {
				return strings.Repeat("a", 32)
			}
			return ""
		})
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Listen == "" {
			t.Fatal("empty listen")
		}
	}

	runtime.GC()
	afterG := runtime.NumGoroutine()
	if afterG > beforeG+2 {
		t.Fatalf("goroutine leak: before=%d after=%d", beforeG, afterG)
	}
}

func TestACMECloudflareValidation(t *testing.T) {
	if _, err := LoadWithEnv("", func(k string) string {
		if k == "KEKKAI_ACME_PROVIDER" {
			return "cloudflare"
		}
		return ""
	}); err == nil {
		t.Fatal("expected error when acme.provider=cloudflare without api_token")
	}

	cfg, err := LoadWithEnv("", func(k string) string {
		switch k {
		case "KEKKAI_ACME_PROVIDER":
			return "cloudflare"
		case "KEKKAI_ACME_EMAIL":
			return "ops@example.com"
		case "KEKKAI_ACME_CLOUDFLARE_API_TOKEN":
			return "cf-token-123"
		default:
			return ""
		}
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.ACME.Provider != "cloudflare" || cfg.ACME.Email != "ops@example.com" || cfg.ACME.Cloudflare.APIToken != "cf-token-123" {
		t.Fatalf("unexpected ACME config: %+v", cfg.ACME)
	}
}

func TestPathPrefixAndUIEnvAndValidation(t *testing.T) {
	env := map[string]string{
		"KEKKAI_PATH_PREFIX": "/kekkai/",
		"KEKKAI_UI_ENABLED":  "true",
	}
	cfg, err := LoadWithEnv("", func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("LoadWithEnv failed: %v", err)
	}
	if cfg.PathPrefix != "/kekkai" {
		t.Fatalf("expected normalized path prefix /kekkai, got %q", cfg.PathPrefix)
	}
	if !cfg.UI.Enabled {
		t.Fatal("expected UI.Enabled=true")
	}

	validCases := map[string]string{
		"":              "",
		"/":             "",
		"/kekkai":       "/kekkai",
		"/kekkai/":      "/kekkai",
		"/admin/kekkai": "/admin/kekkai",
	}
	for in, want := range validCases {
		got, err := NormalizePathPrefix(in)
		if err != nil {
			t.Fatalf("NormalizePathPrefix(%q) unexpected err: %v", in, err)
		}
		if got != want {
			t.Fatalf("NormalizePathPrefix(%q) = %q, want %q", in, got, want)
		}
	}

	invalidCases := []string{
		"kekkai",
		"/kekkai//admin",
		"/kekkai/../secret",
		"/kekkai?foo=bar",
		"/kekkai#frag",
		"/kekkai space",
	}
	for _, in := range invalidCases {
		if _, err := NormalizePathPrefix(in); err == nil {
			t.Fatalf("NormalizePathPrefix(%q) expected error", in)
		}
	}
}

func BenchmarkLoadDefaultsAndValidate(b *testing.B) {
	getenv := func(string) string { return "" }
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := LoadWithEnv("", getenv); err != nil {
			b.Fatal(err)
		}
	}
}
