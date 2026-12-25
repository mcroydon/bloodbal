# ADR-0001: Transport-Agnostic Proxy Core with Pluggable Engine

- **Status:** Accepted
- **Date:** 2026-12-24

## Context

Blood's first-party `pkg/http` is large (~1,800 public definitions across 105 files) and actively evolving on `0.0.x` with no backward-compatibility guarantee before 1.0. It also transitively depends on unaudited `pkg/tls` and `pkg/tls/io`. At the same time, `pkg/http` is likely to gain mature `io_uring`, HTTP/2, HTTP/3, and eventually audited TLS.

## Decision

Split `bloodbal` into three distinct layers connected by a narrow Blood `service` boundary:
1. `pkg/h1` (`caps: []`) — small, strict, sans-I/O RFC 9112/9110 HTTP/1.1 wire codec.
2. `pkg/proxy` (`caps: []`) — the durable proxy brain (routing, pools, load balancing, health checks, Perlbal reproxy state machine, PROXY protocol, TOML config).
3. `pkg/engine` (`caps: [.Clock, .Fs, .Net]`) — our initial standalone non-blocking `std.sys.Poll` engine, replaceable later by a `pkg/http`-backed engine layer without rewriting `pkg/proxy`, configs, or tests.

## Consequences

- Zero `pkg/tls` / `std.crypto` dependency today and insulated from `pkg/http` `0.0.x` churn.
- Full control over PROXY protocol v1/v2, blind `Upgrade` splicing, upload disk spooling, and `X-Reproxy-URL` multi-hop flows.
- A future `pkg/engine_http` adapter can be benchmarked head-to-head against `pkg/engine` on the same test suite once `pkg/http` stabilizes.
