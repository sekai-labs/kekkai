# kekkai

kekkai embeds Caddy as a Go library, seals its built-in Admin API, and lets you change configuration only through its own authenticated API. It offers API key scopes, configuration policy validation, and audit logging, so you can add or update routes and upstreams without restarts. Plugins can be added at build time later.