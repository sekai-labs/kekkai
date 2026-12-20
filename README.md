# kekkai

**kekkai** is a single-binary, API-driven wrapper around [Caddy](https://caddyserver.com/) (`github.com/caddyserver/caddy/v2`). It embeds Caddy as a library with Caddy's Admin API disabled and exposes an authenticated, policy-validated v1 control API, optional Layer 4 streaming (`caddy-l4`), Cloudflare DNS-01 ACME support, Docker/Podman label discovery, Prometheus metrics, and an opt-in lightweight HTMX admin UI.

> **Disclaimer:** kekkai is an unofficial project and is not affiliated with or endorsed by Caddy or Light Code Labs.

See [SECURITY.md](SECURITY.md) for the threat model, security architecture, vulnerability reporting, and known upstream advisories.

## Features

- **Embedded Caddy runtime** with Caddy's Admin API permanently disabled.
- **Typed v1 Control API** for HTTP/gRPC/gRPCs sites and TCP/UDP/TLS-passthrough L4 streams, with strict schema decoding and atomic rollback on reload failure.
- **Subroute / Path Prefix support** (`path_prefix`, `KEKKAI_PATH_PREFIX`, or `-path-prefix`).
- **Opt-in HTMX Admin UI** (`ui.enabled`, `KEKKAI_UI_ENABLED`, or `-ui`) embedded directly in the binary with zero external CDN dependencies.
- **Traffic controls:** signed cookie gating (`cookie_gate`), rate limiting (`per_ip`, `per_ip_subnet`, `per_header`, `per_cookie`, `global`, `adaptive`), and circuit breaking backed by `local` or `redis`.
- **Automatic discovery:** opt-in Traefik-style Docker/Podman label discovery (`kekkai.*`) that does not overwrite API-managed resources.
- **Observability:** live resource health endpoint (`GET /v1/system`), structured JSON logs, JSONL audit trail, and opt-in Prometheus metrics.

## Installation

### Build from source

Requires Go 1.26+.

```bash
make build
# Output: ./bin/kekkai
```

### Container image

```bash
docker build -t kekkai:local .
docker run --rm \
  -p 80:80 -p 443:443 \
  -v $(pwd)/config.yaml:/etc/kekkai/config.yaml:ro \
  -v kekkai-data:/var/lib/kekkai \
  kekkai:local
```

### systemd

A hardened unit file is provided at [deploy/kekkai.service](deploy/kekkai.service). It runs as an unprivileged `kekkai` user with `CAP_NET_BIND_SERVICE` and strict filesystem/kernel sandboxing.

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

Store the printed `kk_...` key securely—it is shown only once.

3. **Start kekkai:**

```bash
./bin/kekkai serve -config config.yaml
```

4. **Verify health:**

```bash
curl -s http://127.0.0.1:9443/healthz
```

## CLI Reference

```text
kekkai serve [-config path] [-path-prefix /prefix] [-ui]
kekkai key create [-config path] -name <name> [-scopes read,write,admin] [-ttl 720h]
kekkai key list   [-config path]
kekkai key revoke [-config path] -name <name>
```

| Flag | Description |
|------|-------------|
| `-config` | Path to YAML or JSON config file. Optional if configuring via defaults and `KEKKAI_*` environment variables. |
| `-path-prefix` | Mount the control API and UI under a subroute (e.g. `/kekkai`). Overrides `path_prefix` / `KEKKAI_PATH_PREFIX`. |
| `-ui` | Enable the embedded HTMX admin UI at `<path_prefix>/ui/`. Overrides `ui.enabled` / `KEKKAI_UI_ENABLED`. |

## Configuration

Every field in [config.example.yaml](config.example.yaml) can be overridden with a `KEKKAI_*` environment variable. Unknown YAML/JSON fields are rejected at startup.

### Key environment variables

| Variable | Default | Description |
|----------|---------|-------------|
| `KEKKAI_LISTEN` | `127.0.0.1:9443` | Loopback TCP (`127.0.0.1`/`::1`) or `unix:///path` listener for the control API. |
| `KEKKAI_PATH_PREFIX` | `""` | Optional subroute prefix (e.g. `/kekkai`). Must start with `/`. |
| `KEKKAI_UI_ENABLED` | `false` | Enable the embedded HTMX admin UI at `<path_prefix>/ui/`. |
| `KEKKAI_DATA_DIR` | `./data` | Directory for `state.json`, `keys.json`, and default `audit.jsonl`. |
| `KEKKAI_HTTP_PORT` | `80` | Caddy HTTP listener port. |
| `KEKKAI_HTTPS_PORT` | `443` | Caddy HTTPS listener port. |
| `KEKKAI_TLS_CERT_FILE` | `""` | Control API server TLS certificate. |
| `KEKKAI_TLS_KEY_FILE` | `""` | Control API server TLS private key. |
| `KEKKAI_TLS_CLIENT_CA_FILE` | `""` | Optional client CA bundle to require mTLS on the control API. |
| `KEKKAI_ACME_PROVIDER` | `default` | `default` or `cloudflare` (DNS-01). |
| `KEKKAI_ACME_EMAIL` | `""` | ACME account email. |
| `KEKKAI_ACME_CLOUDFLARE_API_TOKEN` | `""` | Cloudflare API token (required when `acme.provider: cloudflare`). |
| `KEKKAI_COOKIE_SECRET` | `""` | HMAC-SHA256 secret for `cookie_gate` and `per_cookie` traffic keys. |
| `KEKKAI_TRAFFIC_BACKEND` | `local` | Traffic control store: `local` or `redis`. |
| `KEKKAI_REDIS_ADDR` | `""` | Redis address when `traffic_control.backend: redis`. |
| `KEKKAI_REDIS_PASSWORD` | `""` | Redis password. |
| `KEKKAI_DISCOVERY_DOCKER_ENABLED` | `false` | Enable Docker/Podman label discovery. |
| `KEKKAI_METRICS_ENABLED` | `false` | Enable the Prometheus metrics listener. |
| `KEKKAI_METRICS_LISTEN` | `127.0.0.1:9100` | Dedicated loopback or Unix socket listener for metrics. |
| `KEKKAI_METRICS_PATH` | `/metrics` | HTTP path for the Prometheus scrape endpoint. |

## Path Prefix & Admin UI

To expose the API under a subroute and enable the lightweight HTMX dashboard:

```bash
KEKKAI_PATH_PREFIX=/kekkai KEKKAI_UI_ENABLED=true ./bin/kekkai serve -config config.yaml
# or
./bin/kekkai serve -config config.yaml -path-prefix /kekkai -ui
```

- All API endpoints are mounted strictly under `<path_prefix>` (e.g. `/kekkai/healthz`, `/kekkai/v1/sites`).
- When UI mode is enabled, the dashboard is served at `<path_prefix>/ui/`.
- Visiting `<path_prefix>`, `<path_prefix>/`, or `<path_prefix>/ui` redirects to `<path_prefix>/ui/`.
- The UI supports API key sign-in/out, live system health polling, site management, L4 stream management, and config re-apply. Actions are gated by the key's `read`/`write` scopes.

## Control API Endpoints

All endpoints below are relative to `<path_prefix>` (empty by default) and require `Authorization: Bearer <key>` except `/healthz`.

| Method | Path | Scope | Description |
|--------|------|-------|-------------|
| `GET` | `/healthz` | None | Liveness probe. |
| `GET` | `/v1/sites` | `read` | List configured HTTP/gRPC sites. |
| `GET` | `/v1/sites/{id}` | `read` | Get a single site. |
| `PUT` | `/v1/sites/{id}` | `write` | Create or update a site. |
| `DELETE` | `/v1/sites/{id}` | `write` | Delete a site. |
| `GET` | `/v1/streams` | `read` | List configured L4 streams. |
| `GET` | `/v1/streams/{id}` | `read` | Get a single L4 stream. |
| `PUT` | `/v1/streams/{id}` | `write` | Create or update an L4 stream. |
| `DELETE` | `/v1/streams/{id}` | `write` | Delete an L4 stream. |
| `POST` | `/v1/apply` | `write` | Atomically apply a full site set or re-apply current state. |
| `GET` | `/v1/system` | `read` | Live cgroup/host CPU & RAM, process RSS/heap, active counts, and warnings. |

### Example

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

curl -s http://127.0.0.1:9443/v1/sites \
  -H "Authorization: Bearer $KEKKAI_KEY"

curl -s -X POST http://127.0.0.1:9443/v1/apply \
  -H "Authorization: Bearer $KEKKAI_KEY"
```

## Docker Label Discovery

When `discovery.docker.enabled: true`, kekkai watches container events on the configured socket and maps `kekkai.*` labels (`kekkai.enable`, `kekkai.host`, `kekkai.port`, `kekkai.tls`, `kekkai.ratelimit.*`, `kekkai.circuitbreaker.*`, `kekkai.cookie.*`) into managed routes without overwriting API-managed sites.

## Observability

Metrics are disabled by default. Enable them on a dedicated listener distinct from the control API:

```yaml
metrics:
  enabled: true
  listen: "127.0.0.1:9100"
  path: "/metrics"
  caddy_metrics: true
```

Audit events (authentication failures, site/stream mutations, UI logins) are written as JSON lines to `audit_log` (`<data_dir>/audit.jsonl` by default).

## Development

```bash
make test   # go test -race -v ./...
make lint   # go vet ./... && staticcheck ./...
make vuln   # govulncheck ./...
make build  # CGO_ENABLED=0 go build -trimpath -o bin/kekkai ./cmd/kekkai
```

## License

See [LICENSE](LICENSE).
