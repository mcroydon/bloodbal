# ADR-0002: Cleartext HTTP/1.1 Only (Zero Crypto Dependencies)

- **Status:** Accepted
- **Date:** 2026-12-24

## Context

Blood's `std.crypto` and `pkg/tls` are explicitly unaudited pre-alpha ("do not use in production").

## Decision

`bloodbal` is strictly a cleartext HTTP/1.1 reverse proxy with **zero** direct or transitive cryptographic dependencies. Transport confidentiality and authentication are delegated to an audited edge TLS terminator (Hitch, Caddy, Envoy, HAProxy, ALB, Cloudflare) or an encrypted mesh (WireGuard, Tailscale), or eliminated via same-host Unix domain sockets / loopback.

Default listeners bind to `127.0.0.1` or `0o600` Unix domain sockets; non-loopback bindings require explicit opt-in.

## Consequences

- `bloodbal` can be hardened and audited purely on RFC 9110/9112 framing, routing, resource budgets, and OS socket semantics without carrying unaudited crypto.
- Blind `101 Switching Protocols` tunneling lets WebSockets and custom upgrades pass through without calling SHA-1 or `std.crypto`.
