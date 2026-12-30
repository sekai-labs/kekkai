# kekkai

**kekkai** is a single-binary, API-driven wrapper around [Caddy](https://caddyserver.com/) (`github.com/caddyserver/caddy/v2`). It embeds Caddy as a library with Caddy's Admin API disabled and exposes an authenticated, policy-validated v1 control API, optional Layer 4 streaming (`caddy-l4`), Cloudflare DNS-01 ACME support, Docker/Podman label discovery, traffic controls, Prometheus metrics, and an opt-in lightweight HTMX admin UI.

> **Disclaimer:** kekkai is an unofficial project and is not affiliated with or endorsed by Caddy or Light Code Labs.

See [SECURITY.md](SECURITY.md) for the threat model, security architecture, vulnerability reporting, and upstream advisory status.

## Contents

- [Features](#features)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [CLI Reference](#cli-reference)
- [Configuration](#configuration)
- [Control API](#control-api)
- [Sites, Streams, and Traffic Controls](#sites-streams-and-traffic-controls)
- [Docker / Podman Label Discovery](#docker--podman-label-discovery)
- [Observability](#observability)
- [Path Prefix & Admin UI](#path-prefix--admin-ui)
- [Deployment & Operations](#deployment--operations)
- [Development](#development)

## Features

- **Embedded Caddy runtime** — Caddy runs in-process with its Admin API permanently disabled (no listener on `:2019`).
- **Typed v1 Control API** — strict JSON decoding, schema validation, atomic config reload and rollback. Manage HTTP/gRPC/gRPCs sites and TCP/UDP/TLS-passthrough L4 streams.
- **Policy & SSRF protection** — site/stream limits, hostname/ID validation, upstream allow/deny rules for loopback, private, link-local, container IPs and DNS-resolved addresses, plus Layer 4 port policy.
- **Traffic controls** — signed cookie gating, token-bucket rate limiting (`per_ip`, `per_ip_subnet`, `per_header`, `per_cookie`, `global`, `adaptive`), and circuit breaking, all backed by an in-memory `local` store or `redis`.
- **Automatic HTTPS & ACME** — Caddy-managed `tls: auto` sites, configurable HTTP/HTTPS ports, and optional Cloudflare DNS-01 ACME provider.
- **Subroute / path prefix** — mount the API and UI under a prefix via config, `KEKKAI_PATH_PREFIX`, or `-path-prefix`.
- **Opt-in HTMX Admin UI** — embedded, zero external CDN requests; sign in with an API key, view system health, manage sites/streams, and re-apply configuration.
- **Docker/Podman discovery** — opt-in Traefik-style `kekkai.*` container labels, debounced event watching, and API-managed resource precedence.
- **Observability** — live resource health via `GET /v1/system`, structured logs, JSONL audit trail, and opt-in Prometheus metrics (kekkai + optional Caddy metrics).
- **Secure by default** — loopback-only control listener (TCP or Unix socket), hashed API keys, 0600 state/key/audit files, 1 MB request body limit, control API rate limits, and optional TLS/mTLS for the control listener.

## Installation

### Build from source

Requires Go 1.26+.

```bash
make build
# Output: ./bin/kekkai
```

### Container image

The image runs as distroless `nonroot` (UID 65532) and includes a writable `/var/lib/kekkai` directory.

```bash
docker build -t kekkai:local .
docker run --rm \
  -p 80:80 -p 443:443 \
  -v $(pwd)/config.yaml:/etc/kekkai/config.yaml:ro \
  -v kekkai-data:/var/lib/kekkai \
  kekkai:local
```

The example config uses `data_dir: /var/lib/kekkai`, which matches the volume mount. Container key management uses the binary as entrypoint override:

```bash
docker run --rm --entrypoint /usr/local/bin/kekkai \
  -v $(pwd)/config.yaml:/etc/kekkai/config.yaml:ro \
  -v kekkai-data:/var/lib/kekkai \
  kekkai:local key create -config /etc/kekkai/config.yaml -name admin -scopes admin -ttl 720h
```

### systemd

A hardened unit file is provided at [deploy/kekkai.service](deploy/kekkai.service). It runs as an unprivileged `kekkai` user with `CAP_NET_BIND_SERVICE`, creates `/var/lib/kekkai` via `StateDirectory=kekkai`, and applies strict filesystem/kernel sandboxing.

## Quick Start

1. **Create a configuration file** (YAML or JSON; see [config.example.yaml](config.example.yaml)):

```yaml
listen: "127.0.0.1:9443"
path_prefix: ""
data_dir: "/var/lib/kekkai"
http_port: 80
https_port: 443

ui:
  enabled: false

policy:
  allow_private_upstreams: false
```

2. **Create an API key:**

```bash
./bin/kekkai key create -config config.yaml -name admin -scopes admin -ttl 720h
```

Store the printed `kk_...` key securely — it is shown only once and only its SHA-256 hash is stored.

3. **Start kekkai:**

```bash
./bin/kekkai serve -config config.yaml
```

4. **Verify health:**

```bash
curl -s http://127.0.0.1:9443/healthz
# {"status":"ok"}
```

## CLI Reference

```text
kekkai [serve] [-config path] [-path-prefix /prefix] [-ui]
kekkai key create [-config path] -name <name> [-scopes read,write,admin] [-ttl 720h]
kekkai key list   [-config path]
kekkai key revoke [-config path] -name <name>
kekkai cookie issue [-config path] -subject <subject> [-ip <client-ip>] [-ttl 24h]
```

`serve` is the default command when no subcommand is given.

| Flag | Description |
|------|-------------|
| `-config` | Path to YAML or JSON config file. Optional when using defaults and `KEKKAI_*` environment variables. |
| `-path-prefix` | Mount the control API and UI under a subroute (e.g. `/kekkai`). Overrides `path_prefix` / `KEKKAI_PATH_PREFIX`. |
| `-ui` | Enable the embedded HTMX admin UI at `<path_prefix>/ui/`. Overrides `ui.enabled` / `KEKKAI_UI_ENABLED`. Passing `-ui=false` explicitly disables it even if enabled by env/config. |

### Key management

```bash
# Create a key with scopes and optional expiry
./bin/kekkai key create -config config.yaml -name ci-bot -scopes read,write -ttl 720h

# List keys (shows active / expired / revoked status)
./bin/kekkai key list -config config.yaml

# Revoke a key
./bin/kekkai key revoke -config config.yaml -name ci-bot
```

- Key names: 1–64 chars `[a-zA-Z0-9._-]`, starting alphanumeric, unique.
- Scopes: `read`, `write`, `admin`; `write` implies `read`, `admin` implies both.
- `-ttl 0` (default) means no expiry.
- Key create/revoke via the CLI are picked up by a running server without restart (the key file is refreshed when it changes); expiry is checked on every request.

### Issuing cookie-gate tokens

`kekkai cookie issue` signs a `cookie_gate` token using `cookie.secret`, `cookie.cookie_name`, and `cookie.ttl` from the config. Prints `name=value`:

```bash
COOKIE=$(./bin/kekkai cookie issue -config config.yaml -subject alice -ip 198.51.100.10)
curl -H "Cookie: $COOKIE" https://app.example.com/private
```

- `-subject` is required.
- `-ip` encodes the client IP for `cookie_gate.bind_ip: true`; use the actual client IP in that mode.
- `-ttl` overrides `cookie.ttl` for this token (e.g. `-ttl 15m`).
- Tokens are HMAC-SHA256 signed and carry their own expiry; expired/tampered tokens are rejected.

## Configuration

Configuration can come from a YAML/JSON file and/or `KEKKAI_*` environment variables. Precedence: **defaults < config file < environment < CLI flags**. Unknown YAML/JSON fields are rejected at startup. Validation errors fail startup with a descriptive message.

### Configuration reference

```yaml
# Control API listener. Must be loopback TCP (127.0.0.1 / ::1) or unix:///path.
listen: "127.0.0.1:9443"
# Optional path prefix/subroute for the control API and UI (e.g. "/kekkai").
path_prefix: ""
# Mode for unix:// listeners (octal, e.g. 0660).
unix_mode: 0660
# Directory for state.json, keys.json, and default audit.jsonl.
data_dir: "./data"
# JSONL audit log path; defaults to <data_dir>/audit.jsonl.
audit_log: ""
# Caddy HTTP/HTTPS listener ports. Also used for auto-HTTPS redirects.
http_port: 80
https_port: 443

# Opt-in HTMX admin UI at <path_prefix>/ui/.
ui:
  enabled: false

# Optional TLS / mTLS for the control API listener.
tls:
  cert_file: ""
  key_file: ""
  client_ca_file: ""

# ACME issuer for sites with tls: "auto".
acme:
  provider: "default"        # "default" or "cloudflare" (DNS-01)
  email: ""
  cloudflare:
    api_token: ""
    zone_token: ""

# Signed cookie verification and cookie-gate defaults.
cookie:
  secret: ""                 # HMAC-SHA256 secret; required for cookie_gate / per_cookie require_valid_cookie
  cookie_name: "kekkai_gate" # default gate cookie name when a site omits cookie_name
  ttl: "24h"                 # default TTL for `kekkai cookie issue`

# Traffic control backend for rate_limit and circuit_breaker.
traffic_control:
  backend: "local"           # "local" or "redis"
  max_keys: 65536
  sweep_interval: "1m"       # local store expiry sweep
  key_ttl: "10m"             # per-key idle/state TTL
  redis:
    addr: "127.0.0.1:6379"
    password: ""
    db: 0
    key_prefix: "kekkai:"
    fail_mode: "closed"      # "closed" denies on Redis errors; "open" allows

# System health sampler (cgroup v2/v1 + /proc + process RSS/heap).
health:
  enabled: true
  sample_interval: "2s"
  ewma_alpha: 0.3            # 0 < alpha <= 1
  memory_limit_bytes: 0      # 0 = auto-detect cgroup/proc limit; >0 overrides memory ratio denominator

# Opt-in Docker/Podman label discovery.
discovery:
  docker:
    enabled: false
    socket: "/var/run/docker.sock"
    debounce: "250ms"
    label_prefix: "kekkai."
    default_tls: "off"       # "off" or "auto"; applied when a container has no kekkai.tls label

# Policy validation rules (SSRF protections enabled by default).
policy:
  max_sites: 256
  max_streams: 128
  enable_l4: false
  allowed_l4_ports: "10000-20000"   # comma-separated ports/ranges
  allow_private_upstreams: false
  allow_loopback_upstreams: false
  allow_link_local_upstreams: false
  allow_container_ips: false        # permits private upstreams for source: docker sites/streams
  resolve_upstream_dns: false       # resolve hostnames and apply IP checks to all answers

# Control API token-bucket rate limits (0 disables the corresponding limiter).
rate_limit:
  per_ip_rps: 20
  per_ip_burst: 40
  per_key_rps: 50
  per_key_burst: 100

# Opt-in Prometheus metrics on a dedicated loopback/unix listener.
metrics:
  enabled: false
  listen: "127.0.0.1:9100"
  path: "/metrics"
  caddy_metrics: true
```

### Environment variables

Every field can be overridden with `KEKKAI_*`:

| Variable | Default | Description |
|----------|---------|-------------|
| `KEKKAI_LISTEN` | `127.0.0.1:9443` | Control API listener (loopback TCP or `unix://`). |
| `KEKKAI_PATH_PREFIX` | `""` | Subroute prefix (must start with `/`). |
| `KEKKAI_UNIX_MODE` | `0660` | Unix socket mode (octal). |
| `KEKKAI_DATA_DIR` | `./data` | Data directory. |
| `KEKKAI_AUDIT_LOG` | `<data_dir>/audit.jsonl` | Audit log path. |
| `KEKKAI_HTTP_PORT` | `80` | Caddy HTTP listener port. |
| `KEKKAI_HTTPS_PORT` | `443` | Caddy HTTPS listener port. |
| `KEKKAI_UI_ENABLED` | `false` | Enable the HTMX admin UI. |
| `KEKKAI_TLS_CERT_FILE` | `""` | Control API TLS certificate. |
| `KEKKAI_TLS_KEY_FILE` | `""` | Control API TLS private key. |
| `KEKKAI_TLS_CLIENT_CA_FILE` | `""` | Require client certs signed by this CA (mTLS). |
| `KEKKAI_ACME_PROVIDER` | `default` | `default` or `cloudflare`. |
| `KEKKAI_ACME_EMAIL` | `""` | ACME account email. |
| `KEKKAI_ACME_CLOUDFLARE_API_TOKEN` | `""` | Cloudflare API token (required for DNS-01). |
| `KEKKAI_ACME_CLOUDFLARE_ZONE_TOKEN` | `""` | Optional Cloudflare zone token. |
| `KEKKAI_COOKIE_SECRET` | `""` | HMAC-SHA256 secret for cookie gating / per-cookie keys. |
| `KEKKAI_COOKIE_NAME` | `kekkai_gate` | Default cookie-gate cookie name. |
| `KEKKAI_COOKIE_TTL` | `24h` | Default TTL used by `kekkai cookie issue`. |
| `KEKKAI_TRAFFIC_BACKEND` | `local` | `local` or `redis`. |
| `KEKKAI_TRAFFIC_MAX_KEYS` | `65536` | Max tracked traffic keys. |
| `KEKKAI_TRAFFIC_SWEEP_INTERVAL` | `1m` | Local store sweep interval. |
| `KEKKAI_TRAFFIC_KEY_TTL` | `10m` | Per-key TTL. |
| `KEKKAI_REDIS_ADDR` | `""` | Redis address when backend is redis. |
| `KEKKAI_REDIS_PASSWORD` | `""` | Redis password. |
| `KEKKAI_REDIS_DB` | `0` | Redis DB index. |
| `KEKKAI_REDIS_KEY_PREFIX` | `kekkai:` | Redis key prefix. |
| `KEKKAI_REDIS_FAIL_MODE` | `closed` | `open` or `closed`. |
| `KEKKAI_HEALTH_ENABLED` | `true` | Start health sampler. |
| `KEKKAI_HEALTH_SAMPLE_INTERVAL` | `2s` | Sampler interval. |
| `KEKKAI_HEALTH_EWMA_ALPHA` | `0.3` | EWMA smoothing factor. |
| `KEKKAI_HEALTH_MEMORY_LIMIT_BYTES` | `0` | Memory ratio denominator override. |
| `KEKKAI_DISCOVERY_DOCKER_ENABLED` | `false` | Enable Docker/Podman discovery. |
| `KEKKAI_DISCOVERY_DOCKER_SOCKET` | `/var/run/docker.sock` | Docker/Podman API socket. |
| `KEKKAI_DISCOVERY_DOCKER_DEBOUNCE` | `250ms` | Event debounce. |
| `KEKKAI_DISCOVERY_DOCKER_LABEL_PREFIX` | `kekkai.` | Label prefix (a trailing `.` is enforced). |
| `KEKKAI_DISCOVERY_DOCKER_DEFAULT_TLS` | `off` | Default TLS mode when container has no `kekkai.tls`. |
| `KEKKAI_METRICS_ENABLED` | `false` | Enable metrics listener. |
| `KEKKAI_METRICS_LISTEN` | `127.0.0.1:9100` | Metrics listener (loopback/unix, must differ from control API). |
| `KEKKAI_METRICS_PATH` | `/metrics` | Metrics HTTP path. |
| `KEKKAI_METRICS_CADDY_METRICS` | `true` | Include Caddy's Prometheus metrics. |
| `KEKKAI_POLICY_MAX_SITES` | `256` | Max sites. |
| `KEKKAI_POLICY_MAX_STREAMS` | `128` | Max L4 streams. |
| `KEKKAI_POLICY_ENABLE_L4` | `false` | Enable L4 stream API. |
| `KEKKAI_POLICY_ALLOWED_L4_PORTS` | `10000-20000` | Allowed L4 listen ports (CSV/ranges). |
| `KEKKAI_POLICY_ALLOW_PRIVATE_UPSTREAMS` | `false` | Allow RFC1918/CGNAT upstreams. |
| `KEKKAI_POLICY_ALLOW_LOOPBACK_UPSTREAMS` | `false` | Allow loopback upstreams. |
| `KEKKAI_POLICY_ALLOW_LINK_LOCAL_UPSTREAMS` | `false` | Allow link-local/metadata IPs. |
| `KEKKAI_POLICY_ALLOW_CONTAINER_IPS` | `false` | Allow private upstreams for Docker-discovered resources. |
| `KEKKAI_POLICY_RESOLVE_UPSTREAM_DNS` | `false` | Resolve upstream hostnames and validate all IPs. |
| `KEKKAI_RATE_LIMIT_PER_IP_RPS` | `20` | Control API per-IP refill rate. |
| `KEKKAI_RATE_LIMIT_PER_IP_BURST` | `40` | Control API per-IP burst. |
| `KEKKAI_RATE_LIMIT_PER_KEY_RPS` | `50` | Control API per-key refill rate. |
| `KEKKAI_RATE_LIMIT_PER_KEY_BURST` | `100` | Control API per-key burst. |

Validation highlights: control/metrics TCP listeners must be loopback; metrics must not share the control listener; TLS cert+key must be paired; `client_ca_file` requires cert+key; Redis requires `addr` and valid `fail_mode`; durations must be positive; `path_prefix` must start with `/` and cannot contain `//`, query/fragment, spaces, or `.`/`..` segments; unknown fields are rejected.

## Control API

All endpoints are relative to `<path_prefix>` and require `Authorization: Bearer <key>` except `GET /healthz`.

| Method | Path | Scope | Description |
|--------|------|-------|-------------|
| `GET` | `/healthz` | None | Liveness probe (`{"status":"ok"}`). |
| `GET` | `/v1/sites` | `read` | List sites, sorted by ID. |
| `GET` | `/v1/sites/{id}` | `read` | Get a single site. |
| `PUT` | `/v1/sites/{id}` | `write` | Create or update a site (validates policy, compiles, reloads Caddy, persists). |
| `DELETE` | `/v1/sites/{id}` | `write` | Delete a site. |
| `GET` | `/v1/streams` | `read` | List L4 streams. |
| `GET` | `/v1/streams/{id}` | `read` | Get a single L4 stream. |
| `PUT` | `/v1/streams/{id}` | `write` | Create or update an L4 stream. |
| `DELETE` | `/v1/streams/{id}` | `write` | Delete an L4 stream. |
| `POST` | `/v1/apply` | `write` | Atomically apply a full site set (body `{"sites":[...]}`), or re-apply current state with no body. Streams are preserved. |
| `GET` | `/v1/system` | `read` | Live health/resource snapshot and capacity info. |

- **Strict decoding:** unknown JSON fields, trailing data, and bodies over 1 MB are rejected (`400` / `413`).
- **ID rules:** body `id` must match the URL path if both are given (`400 id_mismatch`); site/stream IDs match `^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`.
- **Atomic reloads:** policy validation → compile → Caddy load → persist. Any failure rolls Caddy and state back to the previous configuration (`422 policy_violation`, `502 caddy_load_failed`, `500 state_persist_failed`).
- **Errors:** `{"error":"...","code":"...","details":"..."}`. Common codes: `unauthorized`, `forbidden`, `not_found`, `invalid_json`, `bad_request`, `policy_violation`, `rate_limited`, `body_too_large`, `duplicate_id`, `caddy_load_failed`, `state_persist_failed`.

Example:

```bash
export KEKKAI_KEY="kk_..."

curl -s -X PUT http://127.0.0.1:9443/v1/sites/app1 \
  -H "Authorization: Bearer $KEKKAI_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "host": "app1.example.com",
    "protocol": "http",
    "upstreams": ["203.0.113.10:8080"],
    "tls": "auto"
  }'
```

## Sites, Streams, and Traffic Controls

### Site object

```json
{
  "id": "app1",
  "host": "app1.example.com",
  "protocol": "http",
  "upstreams": ["203.0.113.10:8080"],
  "tls": "off",
  "source": "api",
  "cookie_gate": { "...": "see below" },
  "rate_limit": { "zones": [ { "...": "..." } ] },
  "circuit_breaker": { "zones": [ { "...": "..." } ] }
}
```

| Field | Rules |
|---|---|
| `host` | DNS name; wildcard prefix `*.` allowed; no IP literals, trailing dots, spaces, or invalid labels. Duplicate hosts across sites are rejected. |
| `protocol` | `http` (default), `grpc` (HTTP/2 cleartext / h2c upstream), `grpcs` (HTTP/2 over TLS upstream). Omitted protocol is stored as `http`. |
| `upstreams` | Non-empty list of `host:port` (no scheme/path). Multiple upstreams are load balanced by Caddy. |
| `tls` | Required: `off` (HTTP listener) or `auto` (HTTPS listener + Caddy automatic HTTPS; public names use ACME, `.localhost` uses Caddy's internal CA). |
| `source` | `api` for API-created sites, `docker` for discovered sites; API payloads default to `api`. |

TLS/auto-HTTPS notes:
- `http_port`/`https_port` control both the explicit listeners and Caddy's automatic HTTP→HTTPS redirect listener. Redirects to non-standard HTTPS ports include the port (`https://host:port/...`).
- `acme.provider: cloudflare` configures DNS-01 via the Cloudflare provider; `acme.provider: default` uses Caddy's default ACME settings. During local testing, hosts under `.localhost` use Caddy's internal CA (self-signed) instead of public ACME.

### L4 stream object

```json
{
  "id": "dns-udp",
  "protocol": "udp",
  "listen_port": 15353,
  "sni": [],
  "upstreams": ["10.0.0.21:5353"],
  "source": "api"
}
```

- `protocol`: `tcp`, `udp`, or `tls_passthrough`.
- `listen_port`: 1–65535, within `policy.allowed_l4_ports`, and not equal to a reserved service port (`http_port`, `https_port`, control API port, or metrics port when enabled).
- `upstreams`: non-empty `host:port` list. UDP streams automatically dial upstreams over UDP; the API format stays `host:port`.
- `sni`: required for `tls_passthrough` (validated hostnames). Multiple `tls_passthrough` streams may share a listener port with different SNI lists.
- Duplicate non-passthrough listeners with the same protocol+port are rejected.
- Layer 4 is disabled by default (`policy.enable_l4: false`) and disabled per-request when off.

### Cookie gate

```json
"cookie_gate": {
  "enabled": true,
  "cookie_name": "",
  "paths": ["/private"],
  "exclude_paths": ["/private/health"],
  "bind_ip": true,
  "reject_status": 403
}
```

- Requires `cookie.secret`. If `cookie_name` is omitted, the site uses `cookie.cookie_name` (default `kekkai_gate`).
- `paths` limits gating to matching path prefixes; `exclude_paths` bypasses matches (`*` suffix supported).
- `bind_ip: true` binds the signed token to the client IP; issue tokens with `kekkai cookie issue -ip <client-ip>`.
- `reject_status` defaults to `403` (100–599 allowed).
- Missing/tampered/expired tokens are rejected with `reject_status`.
- With `cookie_gate.enabled: true` and no `cookie.secret`, policy rejects the site (`422`).

### Rate limiting

```json
"rate_limit": {
  "zones": [{
    "name": "api",
    "mode": "per_ip",
    "requests_per_second": 10,
    "burst": 20,
    "header_name": "X-Client",
    "cookie_name": "kekkai_gate",
    "require_valid_cookie": false,
    "subnet_prefix": 24,
    "paths": ["/api/*"],
    "methods": ["GET", "POST"],
    "use_forwarded_ip": false,
    "adaptive": {
      "enabled": true,
      "min_scale": 0.5,
      "cpu_start": 0.6,
      "cpu_max": 0.9,
      "mem_start": 0.6,
      "mem_max": 0.9,
      "max_inflight": 32
    }
  }]
}
```

- `mode`: `off`, `per_ip`, `per_ip_subnet`, `per_header`, `per_cookie`, `global`, `adaptive`.
  - `per_header` requires `header_name`; missing header bypasses that zone.
  - `per_cookie` requires `cookie_name`; with `require_valid_cookie: true`, missing/invalid cookies are rejected immediately with `429` and require `cookie.secret`.
  - `per_ip_subnet` uses `subnet_prefix` (default 24 for IPv4 / 64 for IPv6); `use_forwarded_ip` uses the first valid `X-Forwarded-For` or `X-Real-IP` value.
- `requests_per_second` and `burst` must be positive except `mode: off` (non-negative). `paths` matches exact/prefix (trailing `*` supported); `methods` filters HTTP methods.
- On limit: `429` with `Retry-After` and `X-RateLimit-Remaining: 0`. Allowed responses include `X-RateLimit-Remaining`.
- `adaptive`: when enabled and the health sampler reports pressure, rate/burst are scaled by `min_scale..1`. `cpu_start`/`cpu_max` and `mem_start`/`mem_max` define scaling ramps; `max_inflight` adds pressure once inflight requests exceed half of its value (full pressure at `max_inflight`).

### Circuit breaker

```json
"circuit_breaker": {
  "zones": [{
    "name": "backend",
    "key_by": "global",
    "status_codes": [500, 502, 503],
    "error_threshold": 5,
    "window": "10s",
    "block_duration": "30s",
    "half_open_probes": 1,
    "block_status": 503,
    "paths": ["/api/*"],
    "methods": ["GET"]
  }]
}
```

- `key_by` accepts the same key modes as `rate_limit` (except `off` disables keying/no-op): `per_ip`, `per_ip_subnet`, `per_header`, `per_cookie`, `global`, `adaptive`.
- Errors are responses with status in `status_codes` (or any proxy error); `error_threshold` failures within `window` open the circuit for `block_duration`.
- While open, requests are rejected with `block_status` (default `503`); after the block, up to `half_open_probes` requests are allowed. Success closes the circuit; failure re-opens it.
- Internal validation errors or Redis availability behavior follow the traffic store `fail_mode` (`closed` rejects with `block_status`, `open` allows).

Handler order per site: **cookie gate → rate limit → circuit breaker → reverse proxy**.

### Traffic store

- `local` (default): in-memory token buckets and circuit state; keys expire after `key_ttl`, swept every `sweep_interval`, bounded by `max_keys`.
- `redis`: shared state across instances using Lua scripts, `redis.key_prefix`, `redis.db`, optional `redis.password`. `fail_mode: closed` rejects/opens on Redis errors (rate limit `429`, circuit breaker `block_status`); `open` allows traffic when Redis is unavailable.
- `GET /v1/system` reports `active_traffic_keys` / `max_traffic_keys` (local backend).

## Docker / Podman Label Discovery

Enable with `discovery.docker.enabled: true`. kekkai polls `/containers/json` at startup and watches container events (`start`, `stop`, `die`, `destroy`, `pause`, `unpause`, `rename`, `update`) over the configured socket, debounced by `discovery.docker.debounce`.

| Label | Meaning |
|---|---|
| `kekkai.enable` | `true/1/yes/on` to enable discovery for this container. |
| `kekkai.host` | Required site hostname (wildcards allowed by policy). |
| `kekkai.id` | Optional site ID; defaults to the container name (leading `/` stripped) or short container ID. |
| `kekkai.port` | Container port for the upstream; defaults to the first TCP exposed port or `80`. |
| `kekkai.upstream` | CSV of explicit `host:port` upstreams; overrides IP/port resolution. |
| `kekkai.network` | Docker network name to choose the container IP; otherwise the first sorted network with an IP is used. |
| `kekkai.tls` | `off/false/disabled` or `auto/true/enabled`; if absent, `discovery.docker.default_tls` is used. |
| `kekkai.protocol` | `http`, `grpc`, or `grpcs`. |
| `kekkai.cookie_gate.*` | `enabled`, `cookie_name`, `paths`, `exclude_paths`, `bind_ip`, `reject_status`. |
| `kekkai.rate_limit.*` | `name`, `mode`, `rps`/`requests_per_second`, `burst`, `header_name`, `cookie_name`, `require_valid_cookie`, `subnet_prefix`, `paths`, `methods`, `use_forwarded_ip`, `adaptive.*`. |
| `kekkai.circuit_breaker.*` | `name`, `key_by`/`mode`, `status_codes`, `error_threshold`, `window`, `block_duration`, `half_open_probes`, `block_status`, `paths`, `methods`, `header_name`, `cookie_name`, `require_valid_cookie`, `subnet_prefix`, `use_forwarded_ip`. |

- Upstream resolution: explicit `kekkai.upstream` → container IP (`kekkai.network` or first sorted network) + `kekkai.port` (or first TCP port) → published host port (`PublicPort`, loopback fallback).
- API-managed sites are never overwritten by discovery; a discovered container whose `kekkai.id` collides with an API site is skipped.
- Containers without `kekkai.enable=true` or `kekkai.host` are ignored.
- Invalid discovered sites (bad host, policy/upstream violation, duplicate host, site limit) are skipped individually and logged as `discovery.skip` audit events; valid containers in the same sync are still applied.
- Removing/stopping a container removes its discovered site on the next sync. Deleting a discovered site via the API does not prevent it from reappearing while the container still advertises it.

## Observability

### `GET /v1/system`

Returns:

```json
{
  "status": "healthy",
  "snapshot": {
    "cpu_ratio": 0.12,
    "mem_ratio": 0.45,
    "process_rss_bytes": 52428800,
    "heap_alloc_bytes": 6000000,
    "heap_sys_bytes": 12000000,
    "memory_limit_bytes": 16700000000,
    "memory_source": "cgroup_v2",
    "cpu_source": "cgroup_v2",
    "goroutines": 11,
    "inflight": 0,
    "num_gc": 10
  },
  "active_sites": 2,
  "max_sites": 256,
  "active_traffic_keys": 5,
  "max_traffic_keys": 65536,
  "adaptive_scale": 1,
  "warnings": []
}
```

- `status`: `healthy`, `degraded` (CPU or memory ≥ 75%, site limit reached, traffic keys ≥ 85% of capacity, or adaptive scale < 1), or `critical` (CPU or memory ≥ 90%). Warnings explain each trigger.
- Memory ratio source: cgroup v2 → cgroup v1 → `/proc/meminfo`, or `"config"` when `health.memory_limit_bytes` is set.
- `memory_limit_bytes` overrides the denominator used for the memory ratio; `0` auto-detects.

### Prometheus metrics

Disabled by default. Enable on a separate loopback/unix listener:

```yaml
metrics:
  enabled: true
  listen: "127.0.0.1:9100"
  path: "/metrics"
  caddy_metrics: true
```

Kekkai metrics:

- `kekkai_api_requests_total{method,route,status}`
- `kekkai_api_request_duration_seconds{method,route}`
- `kekkai_caddy_reloads_total{result}`
- `kekkai_sites_active`
- `kekkai_rate_limit_rejections_total{scope}`
- `kekkai_traffic_decisions_total{module,result}`
- `kekkai_health_cpu_ratio`, `kekkai_health_mem_ratio`, `kekkai_health_process_rss_bytes`, `kekkai_health_heap_alloc_bytes`, `kekkai_health_heap_sys_bytes`, `kekkai_health_memory_limit_bytes`, `kekkai_health_goroutines`, `kekkai_health_inflight`, `kekkai_health_num_gc`

With `caddy_metrics: true`, Caddy's gathered metrics (e.g. `caddy_config_last_reload_successful`, `caddy_reverse_proxy_upstreams_healthy`) are included. With `false`, only kekkai + Go/process metrics are exposed.

### Logs & audit

- Logs are structured JSON lines (application events include `control_api_request` with method, path, status, remote, duration; reloads, metrics listener, discovery errors, etc.). Caddy's own logger may emit its standard lines alongside.
- Audit events are written as JSON lines to `audit_log` (`<data_dir>/audit.jsonl`, mode `0600`):
  - `auth.fail`, `auth.forbidden`, `rate_limit`
  - `site.put`, `site.delete`, `stream.put`, `stream.delete`, `apply`
  - `discovery.reconcile`, `discovery.skip`
  - `ui.auth.fail`, `ui.auth.login`
- Fields: `timestamp`, `key_name`, `action`, `site_id`, `config_hash`, `result` (`ok`/`denied`/`error`), `error`.
- API keys, the cookie secret, and Cloudflare tokens are never written to logs or audit.

## Path Prefix & Admin UI

```bash
KEKKAI_PATH_PREFIX=/kekkai KEKKAI_UI_ENABLED=true ./bin/kekkai serve -config config.yaml
# or
./bin/kekkai serve -config config.yaml -path-prefix /kekkai -ui
```

- All API endpoints are mounted strictly under `<path_prefix>` (e.g. `/kekkai/healthz`, `/kekkai/v1/sites`); unprefixed paths return `404`.
- Trailing slashes are normalized (`/kekkai/` → `/kekkai`); multi-segment prefixes (e.g. `/admin/kekkai`) are supported.
- With UI enabled, `<path_prefix>`, `<path_prefix>/`, and `<path_prefix>/ui` redirect (`302`) to `<path_prefix>/ui/`. With no prefix, `/` and `/ui` redirect to `/ui/`.
- UI login: submit an API key; a random session token is stored in an `HttpOnly`, `SameSite=Strict` cookie scoped to `<path_prefix>/ui` (with `Secure` set over TLS). Sessions live in memory and are dropped if the key is revoked/expired.
- UI capabilities: live system health (5s refresh), site list/create/update/delete, L4 stream create/delete, and config re-apply. Buttons/forms requiring `write` are hidden for read-only keys and enforced server-side.
- The site form edits the basic fields (`id`, `host`, `protocol`, `upstreams`, `tls`); updating an existing site through the UI preserves existing `cookie_gate`, `rate_limit`, `circuit_breaker`, and `source` values. Advanced traffic controls are managed via the API.
- Assets (`style.css`, `htmx.min.js`) are embedded in the binary; no external CDN requests. UI HTML responses set `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store`.
- Without `ui.enabled` (and no `-ui`), all UI paths return `404`.

## Deployment & Operations

### State and files

`data_dir` contains:

- `state.json` — committed sites/streams (mode `0600`, atomic temp-file + rename).
- `keys.json` — API key records with SHA-256 hashes (mode `0600`); created/revoked keys are picked up live.
- `audit.jsonl` — append-only audit events (mode `0600`).
- Directories are created with `0700`; parent of a custom `audit_log` is created as needed.

State is loaded at startup; external edits to `state.json` require restart. Caddy reloads are atomic and rolled back on failure.

### Container image

- Runs as `nonroot` (UID 65532) on distroless; `/var/lib/kekkai` is created in the image with UID 65532 ownership for named-volume data.
- Sets `XDG_CONFIG_HOME=/var/lib/kekkai/.config` and `XDG_DATA_HOME=/var/lib/kekkai/.local` so Caddy autosave/certificate storage stays on the writable volume, including with a `--read-only` root filesystem.
- Configure `data_dir: /var/lib/kekkai` (see `config.example.yaml`) and mount the config at `/etc/kekkai/config.yaml`.
- Exposes 80/443; map host ports as needed (the nonroot container can bind them).
- The control API binds to loopback inside the container; reach it from outside via `--network host`, a shared network namespace (`--network container:<name>`), or a Unix socket mounted from a shared volume.
- Key management requires overriding the entrypoint (`--entrypoint /usr/local/bin/kekkai`), since distroless has no shell.

### systemd

`deploy/kekkai.service` provides:

- `CAP_NET_BIND_SERVICE` for ports < 1024, `NoNewPrivileges`, memory/kernel/filesystem sandboxing.
- `StateDirectory=kekkai` (`/var/lib/kekkai`, mode `0700`) and `ReadWritePaths=/var/lib/kekkai`; set `data_dir: /var/lib/kekkai` in `/etc/kekkai/config.yaml`.
- `RuntimeDirectory=kekkai`; install binary to `/usr/local/bin/kekkai`.

### Security summary

- Control API and metrics listeners are loopback-only (TCP) or Unix sockets; use TLS/mTLS (`tls.*`) and/or a reverse proxy for remote access.
- SSRF protections default to rejecting loopback, private, link-local/metadata, unspecified, multicast, CGNAT, `.local`, `.internal`, and loopback hostnames; optional DNS resolution validates resolved IPs. Enable specific `policy.allow_*` flags only when required.
- Control API rate limits (per-IP and per-key) are enabled by default; set them to `0` to disable.
- Request bodies are capped at 1 MB; JSON is strictly decoded.
- Caddy's Admin API is disabled and cannot be enabled via configuration.
- `govulncheck ./...` reports 0 vulnerabilities affecting kekkai; see [SECURITY.md](SECURITY.md) for the remaining indirect `go-jose/v3` dependency status and reporting process.

## Development

```bash
make build   # CGO_ENABLED=0 go build -trimpath -o bin/kekkai ./cmd/kekkai
make test    # go test -race -v ./...
make lint    # go vet ./... && staticcheck ./...
make vuln    # govulncheck ./...
make clean   # remove bin/
```

CI (`.github/workflows/ci.yml`) runs `go vet`, `staticcheck`, `go test -race`, and `govulncheck`; the Docker workflow builds multi-platform images.

## License

See [LICENSE](LICENSE).
