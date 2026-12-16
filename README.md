# kekkai

**kekkai** is a hardened, API-driven wrapper around [Caddy](https://caddyserver.com/) (`github.com/caddyserver/caddy/v2`) compiled into a single Go binary. It embeds Caddy as a library, disables Caddy's built-in Admin API (`{"admin":{"disabled":true}}`), and exposes an authenticated, policy-validated v1 control API as the only way to update Caddy's runtime configuration.

> **Disclaimer:** kekkai is an unofficial project and is not affiliated with or endorsed by Caddy or Light Code Labs.

## Threat Model

- **Unauthenticated / lateral-movement access to Caddy Admin API:** Mitigated by disabling Caddy's Admin API completely and binding kekkai's control API to a Unix socket or loopback (`127.0.0.1` / `::1`) with bearer API keys (and optional mTLS).
- **Arbitrary Caddy JSON injection / module abuse:** Clients never submit raw Caddy JSON. They manage a constrained `Site` model (`id`, `host`, `upstreams`, `tls`, `rate_limit`), and kekkai compiles deterministic Caddy JSON server-side.
- **SSRF via reverse proxy upstreams:** Policy validation blocks loopback, link-local / cloud metadata (`169.254.169.254`, `fe80::/10`), private RFC 1918 / ULA / CGNAT ranges, and `.internal`/`.local` hostnames by default unless explicitly permitted in config.
- **Credential leakage:** API keys are 32 random bytes, shown once at creation, stored only as SHA-256 hashes, verified via `crypto/subtle.ConstantTimeCompare`, and never written to logs or audit trails.
- **Partial/corrupt state on bad reloads:** `caddy.Load()` runs before `state.json` is committed. If Caddy rejects a configuration, the candidate state is discarded and the previous state remains intact.
- **Resource exhaustion / DoS:** Control API enforces a 1 MB request body limit, strict JSON decoding (`DisallowUnknownFields`), `http.Server` timeouts, `max_sites` limits, and per-IP + per-key token-bucket rate limiting.

## Quick Start

1. **Build the binary:**

```bash
make build
```

2. **Create a config file** (YAML or JSON; see [config.example.yaml](config.example.yaml)):

```yaml
listen: "127.0.0.1:9443"
data_dir: "./data"
http_port: 8080
https_port: 8443
policy:
  allow_private_upstreams: true
```

3. **Create an API key:**

```bash
./bin/kekkai key create -config config.yaml -name admin-cli -scopes admin -ttl 720h
# Copy the kk_... key printed once to stdout
```

4. **Start kekkai:**

```bash
./bin/kekkai serve -config config.yaml
```

5. **Manage sites with `curl`:**

```bash
export KEKKAI_KEY="kk_..."

# Health check (unauthenticated)
curl -s http://127.0.0.1:9443/healthz

# Create or update a site
curl -s -X PUT http://127.0.0.1:9443/v1/sites/app1 \
  -H "Authorization: Bearer $KEKKAI_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "host": "app1.example.com",
    "upstreams": ["10.0.0.10:8080"],
    "tls": "off"
  }'

# List sites
curl -s http://127.0.0.1:9443/v1/sites \
  -H "Authorization: Bearer $KEKKAI_KEY"

# Re-apply current state
curl -s -X POST http://127.0.0.1:9443/v1/apply \
  -H "Authorization: Bearer $KEKKAI_KEY"

# Delete a site
curl -s -X DELETE http://127.0.0.1:9443/v1/sites/app1 \
  -H "Authorization: Bearer $KEKKAI_KEY"
```

## Key Management

```bash
kekkai key create -config config.yaml -name ci -scopes read,write -ttl 168h
kekkai key list   -config config.yaml
kekkai key revoke -config config.yaml -name ci
```

## Prometheus Metrics (Opt-in)

Metrics are disabled by default (`metrics.enabled: false`). To enable them on a dedicated loopback or Unix socket listener:

```yaml
metrics:
  enabled: true
  listen: "127.0.0.1:9100"
  path: "/metrics"
  caddy_metrics: true
```

## Traffic Control, Signed Cookies, Docker Discovery & Env Config

- **Signed cookies (`cookie_gate` & `per_cookie`):** Configure `cookie.secret` (or `KEKKAI_COOKIE_SECRET`) to enable HMAC-SHA256 cookie gating or `per_cookie` rate-limit/circuit-breaker bucketing.
- **Rate limiting (`rate_limit`):** Supports `per_ip`, `per_ip_subnet`, `per_header`, `per_cookie`, `global`, and `adaptive` (CPU/memory/in-flight scaling) backed by `local` or `redis`.
- **Circuit breaker (`circuit_breaker`):** Tracks configured error status codes (`500`, `401`, etc.) per client key and blocks tripped clients for `block_duration`.
- **Live resource review (`GET /v1/system`):** Reports live cgroup/host CPU & RAM, process RSS/heap, active keys/sites, and assumption warnings.
- **Docker label discovery (`discovery.docker.enabled: true`):** Watches container events and maps `kekkai.*` labels (`kekkai.enable`, `kekkai.host`, `kekkai.port`, `kekkai.tls`, `kekkai.ratelimit.*`, `kekkai.circuitbreaker.*`, `kekkai.cookie.*`) without overwriting API-managed sites.
- **Environment variables:** Every config field can be set or overridden via `KEKKAI_*` environment variables (e.g. `KEKKAI_CONFIG`, `KEKKAI_LISTEN`, `KEKKAI_COOKIE_SECRET`, `KEKKAI_TRAFFIC_BACKEND`, `KEKKAI_TRAFFIC_REDIS_PASSWORD`).
