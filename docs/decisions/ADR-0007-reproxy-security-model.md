# ADR-0007: Perlbal Internal Reproxy Security Model (`X-Reproxy-URL` & `X-Reproxy-File`)

- **Status:** Accepted
- **Date:** 2026-12-24

## Context

Perlbal's `X-Reproxy-URL` and `X-Reproxy-File` (and Nginx's `X-Accel-Redirect`) allow backend apps to hand off large downloads or internal fetches directly to the proxy, freeing app workers immediately. Unconstrained reproxying, however, is a classic SSRF and arbitrary-file-read vector.

## Decision

1. Strip all client-supplied `X-Reproxy-*` and `X-Accel-*` headers before forwarding requests upstream.
2. Strip all backend `X-Reproxy-*` and `X-Accel-*` headers before sending responses to clients.
3. Honor `X-Reproxy-URL` only from upstreams explicitly configured with `allow_reproxy = true`.
4. Restrict `X-Reproxy-URL` destinations to an explicit allowlist of internal pools or host/CIDR prefixes (denying loopback, link-local, and cloud metadata `169.254.169.254/32` unless explicitly allowlisted) and cap redirect chains at `max_reproxy_hops` (default `2`).
5. Resolve `X-Reproxy-File` / `X-Accel-Redirect` only through named internal mount roots, rejecting `..` segments, NUL bytes, and symlinks escaping the mount root.

## Consequences

- Delivers Perlbal's flagship performance feature with strong defense-in-depth against SSRF and directory traversal.
