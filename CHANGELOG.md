# Changelog

All notable changes to kekkai are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.0] - 2026-12-31

### Added

- `kekkai cookie issue` CLI to mint HMAC-SHA256 signed `cookie_gate` tokens (`-subject`, optional `-ip`, optional `-ttl` defaulting to `cookie.ttl`), printing `cookie_name=token`.
- Regression tests for live key-store reload, cookie issuance/expiry, UDP L4 compile output, HTTP/HTTPS port + default cookie compilation, fail-closed traffic stores, zero control-API rate limits, UI advanced-config preservation, UI session pruning over 1024 entries, Docker `default_tls`, invalid discovered-site skipping, and configured memory limits.
- Full feature/reference documentation in `README.md` and this changelog.

### Fixed

- **UDP L4 streams:** UDP upstream dial addresses are now prefixed with `udp/` when compiled for `caddy-l4`; previously UDP listeners attempted TCP dials and could not forward traffic.
- **`tls: auto` on non-default ports:** the Caddy HTTP app now receives `http_port`, so automatic HTTPS redirects use the configured port instead of requiring `:80`. Automatic redirect URLs preserve non-standard `https_port`.
- **Live key changes:** the key store reloads `keys.json` when it changes, so `kekkai key create/revoke` takes effect on a running server without restart. Expiry continues to be evaluated live.
- **Cookie configuration:** `cookie.cookie_name` is now used as the default `cookie_gate` cookie name when a site does not set one; `cookie.ttl` is used by `kekkai cookie issue`. Cookie expiry now treats the token expiry timestamp as expired (`>= exp`) rather than allowing an extra second.
- **Docker discovery defaults and resilience:** `discovery.docker.default_tls` is passed to the Docker provider and honored when a container lacks a `kekkai.tls` label. Invalid discovered sites (policy violation, duplicate host, site limit) are skipped individually with `discovery.skip` audit events instead of failing the entire discovery reconcile.
- **Redis fail-closed mode:** rate-limit and circuit-breaker handlers now deny traffic when the traffic store returns an error (e.g. Redis unavailable with `fail_mode: closed`) — rate limits return `429`, circuit breakers return `block_status`.
- **Zero control-API rate limits:** setting `rate_limit.*_rps` or `*_burst` to `0` now disables that limiter instead of silently substituting default limits.
- **UI site edits:** saving a site through the HTMX UI updates only form-editable fields and preserves existing `cookie_gate`, `rate_limit`, `circuit_breaker`, and `source` values.
- **`health.memory_limit_bytes`:** now wired to the health sampler as an override for the memory-ratio denominator (`memory_source: "config"`), in addition to the existing cgroup/proc auto-detection.
- **Protocol normalization:** sites created without `protocol` are stored/returned as `http` instead of `null`.
- **Deployment data directory:** the Docker image creates `/var/lib/kekkai` owned by nonroot UID 65532 and sets `XDG_CONFIG_HOME`/`XDG_DATA_HOME` under it so Caddy storage works on a read-only root filesystem; the systemd unit now declares `StateDirectory=kekkai` (mode `0700`) so `/var/lib/kekkai` is created with the right ownership.
- **Security documentation:** corrected the go-jose/v3 advisory statement — `github.com/go-jose/go-jose/v3@v3.0.5` remains an indirect dependency of Caddy/caddy-l4; `govulncheck ./...` reports 0 vulnerabilities affecting called symbols.

### Changed

- Cookie-gate TTL verification boundary aligned with API-key expiry semantics (invalid at the expiry timestamp).
- README rewritten as a complete feature/reference guide covering configuration, environment variables, API schemas, traffic controls, discovery labels, observability, UI, and deployment.
- `SECURITY.md` advisory notes updated to reflect the actual module graph.

## [0.2.0] - 2026-12-21

### Added

- `path_prefix` configuration, `KEKKAI_PATH_PREFIX`, and `-path-prefix` flag for mounting the control API (and UI) under a subroute, with path normalization and traversal/character validation.
- Opt-in embedded lightweight HTMX admin UI (`ui.enabled`, `KEKKAI_UI_ENABLED`, `-ui`) with API-key sign-in/out, system health polling, site/stream management, and config re-apply; assets embedded with strict CSP/security headers.
- `kekkai serve` CLI flags for `-path-prefix` and `-ui`, including explicit flag-over-env/config precedence (e.g. `-ui=false`).
- Path-prefix and UI tests covering redirects, assets, auth/scope enforcement, and mutations.

### Changed

- Upgraded `github.com/smallstep/certificates` to `v0.31.0` and `go.step.sm/crypto` to `v0.96.1` to reduce go-jose/v3 exposure (see Security).
- Rewrote `README.md` for production usage and consolidated threat model details in `SECURITY.md`.

### Security

- Addressed upstream advisories reachable through smallstep/crypto paths; `govulncheck ./...` reports no called vulnerabilities. `go-jose/v3` remains present indirectly via `caddyserver/caddy` and `mholt/caddy-l4` and is documented in `SECURITY.md`.

## [0.1.0] - 2026-12-17

### Added

- Initial release: single-binary Caddy v2 wrapper with Caddy Admin API permanently disabled.
- Authenticated v1 control API for HTTP/gRPC/gRPCs sites and TCP/UDP/TLS-passthrough L4 streams with strict JSON decoding, policy validation, atomic reload, and rollback.
- Policy engine with SSRF protections (loopback/private/link-local/CGNAT/multicast/unspecified/IPv6), container-IP source gating, optional DNS resolution checks, site/stream limits, and L4 port allow-lists/reserved ports.
- Traffic controls: signed cookie gating, token-bucket rate limiting (`per_ip`, `per_ip_subnet`, `per_header`, `per_cookie`, `global`, `adaptive`), and circuit breaking with `local` or Redis backends.
- Cloudflare DNS-01 ACME support and Caddy automatic HTTPS for `tls: auto` sites.
- Docker/Podman label discovery (`kekkai.*`) with debounced event watcher and API-managed site precedence.
- System health sampler (`GET /v1/system`) with cgroup v1/v2 and `/proc` support, adaptive rate-limit scaling, and resource warnings.
- Opt-in Prometheus metrics (kekkai + Caddy metrics), structured JSON logs, and JSONL audit trail.
- Control API TLS and mTLS, Unix socket listener support with configurable permissions, and per-IP/per-key control API rate limits.
- CLI key management (`key create`, `key list`, `key revoke`) with hashed storage and TTLs.
- Hardened systemd unit and distroless container image.
