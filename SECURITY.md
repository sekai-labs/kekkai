# Security Policy

## Supported Versions

Only the latest release on `main` receives security fixes.

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities.
Report security issues privately to the maintainers with:

- A description of the vulnerability and its impact.
- Minimal reproduction steps or proof-of-concept.
- Any suggested remediation if known.

## Security Model Summary

- Caddy's built-in Admin API is disabled (`{"admin":{"disabled":true}}`) in every generated configuration.
- The control API binds only to a Unix domain socket or loopback (`127.0.0.1` / `::1`) and optionally enforces mTLS.
- API keys use 32 random bytes, are displayed once on creation, stored only as SHA-256 hashes, and verified in constant time (`crypto/subtle`).
- All site mutations pass strict JSON decoding (`DisallowUnknownFields`), 1 MB body limits, policy/SSRF validation, and atomic rollback if `caddy.Load` fails.

## Known Upstream Advisories

- `GO-2026-6810`, `GO-2026-6811`, `GO-2026-6812`, `GO-2026-6813` (`github.com/go-jose/go-jose/v3@v3.0.5`, `Fixed in: N/A`): pulled transitively by `caddy/v2/modules/caddytls` -> `smallstep/certificates` -> `go.step.sm/crypto/jose`. kekkai does not expose Caddy's internal PKI/ACME server JWK endpoints in generated configurations; CI filters only these four unfixable upstream IDs while failing on any other vulnerability.
