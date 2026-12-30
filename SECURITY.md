# Security Policy

## Supported Versions

Only the latest release on `main` receives security fixes.

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities.
Report security issues privately to the maintainers with:

- A description of the vulnerability and its impact.
- Minimal reproduction steps or proof-of-concept.
- Any suggested remediation if known.

## Threat Model & Mitigations

- **Unauthenticated or lateral-movement access to Caddy Admin API:** Caddy's built-in Admin API is disabled (`{"admin":{"disabled":true}}`) in every generated configuration. kekkai's control API binds only to a Unix domain socket or loopback (`127.0.0.1` / `::1`) with bearer API keys and optional mTLS.
- **Arbitrary Caddy JSON injection / module abuse:** Clients never submit raw Caddy JSON. They manage constrained `Site` and `Stream` models, and kekkai compiles deterministic Caddy JSON server-side.
- **SSRF via reverse proxy upstreams:** Policy validation blocks loopback, link-local / cloud metadata (`169.254.169.254`, `fe80::/10`), private RFC 1918 / ULA / CGNAT ranges, and `.internal` / `.local` hostnames by default unless explicitly allowed in configuration.
- **Credential leakage:** API keys are 32 random bytes, displayed once at creation, stored only as SHA-256 hashes, verified via `crypto/subtle.ConstantTimeCompare`, and never written to logs or audit trails.
- **UI session & browser security:** The opt-in HTMX admin UI serves all assets locally with zero external CDN requests, enforces `Content-Security-Policy: default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store` on HTML responses. Sessions use random 32-byte tokens stored only in memory with `HttpOnly`, `SameSite=Strict`, `Secure` (when TLS is enabled), and cookie path scoped to `<path_prefix>/ui`. Raw API keys are not stored in cookies or memory after login, and revoked/expired keys immediately invalidate active sessions.
- **Path prefix traversal & route confusion:** `path_prefix` must start with `/`, rejects traversal segments (`.`, `..`), empty segments (`//`), backslashes, query/fragment delimiters, and whitespace. Routes are registered directly with exact prefix boundaries so root paths and similarly prefixed paths do not match.
- **Partial or corrupt state on bad reloads:** `caddy.Load()` runs before `state.json` is committed. If Caddy rejects a configuration, the candidate state is discarded and the previous state remains intact.
- **Resource exhaustion / DoS:** The control API enforces a 1 MB request body limit, strict JSON decoding (`DisallowUnknownFields` and trailing-data rejection), `http.Server` timeouts, `max_sites` / `max_streams` limits, and per-IP + per-key token-bucket rate limiting.

## Operational Hardening Recommendations

- Bind the control API to a Unix domain socket with restrictive `unix_mode` (`0660`) or enable mTLS when exposing over loopback TCP.
- Keep `allow_private_upstreams`, `allow_loopback_upstreams`, `allow_link_local_upstreams`, and `enable_l4` disabled unless required.
- Enable the HTMX admin UI (`ui.enabled` / `-ui`) only when needed, and place it behind TLS/mTLS or an SSH tunnel rather than exposing it directly to untrusted networks.
- Run with least privilege using the hardened [deploy/kekkai.service](deploy/kekkai.service) unit or the distroless non-root [Dockerfile](Dockerfile).
- Rotate API keys regularly using `kekkai key create` and `kekkai key revoke` with explicit `-ttl` values.

## Resolved Upstream Advisories

- `GO-2026-6810`, `GO-2026-6811`, `GO-2026-6812`, `GO-2026-6813` (`github.com/go-jose/go-jose/v3@v3.0.5`): mitigated by upgrading `github.com/smallstep/certificates` to `v0.31.0` and `go.step.sm/crypto` to `v0.96.1`. `github.com/go-jose/go-jose/v3@v3.0.5` is still present in the module graph as an indirect dependency of `github.com/caddyserver/caddy/v2` and `github.com/mholt/caddy-l4`; `govulncheck ./...` reports 0 vulnerabilities affecting symbols called by kekkai.
