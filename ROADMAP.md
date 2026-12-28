# Roadmap

`bloodbal` is a strict, pure-Blood HTTP/1.1 reverse proxy and internal reproxy in the spirit of Perlbal and Nginx. Architectural trade-offs are recorded in [docs/decisions/](docs/decisions/), and HTTP specification coverage is tracked in [docs/rfc-matrix.md](docs/rfc-matrix.md).

## Shipped (`v0.1.0`)
- Pure sans-I/O RFC 9110 / RFC 9112 HTTP/1.1 parser, chunked codec, hop-by-hop hygiene, and serializer (`pkg/h1`, `caps: []`).
- Host/prefix radix router, CIDR ACLs, HAProxy PROXY protocol v1/v2, smooth weighted round-robin / least-conn / EWMA load balancing, passive health ejection, and Perlbal reproxy policy (`pkg/proxy`, `caps: []`).
- Single-poller (`std.sys.Poll`) dual-socket reactor, keep-alive `IdlePool`, slow-client request buffering, `X-Reproxy-File` (`sendfile` + `206`/`416`), `X-Reproxy-URL` (SSRF-hardened), blind `101 Upgrade` splice, and `1xx` interim response forwarding (`pkg/engine`).
- Zero-config CLI + TOML config, `SIGHUP` live config hot-reload, Perlbal-style admin plane (`/status`, `/pools`, `/metrics`, live drain/weight), and interactive `pkg/tui` `--top` dashboard (`app`).
- 38-probe RFC 9112/9110 black-box conformance harness, 512-seed fuzz/property tests, native `blood bench` microbenchmarks, and automated CI + weekly Blood toolchain bump workflow.

## Shipped (`v0.2.0`)
- **Active background health checks**: Non-blocking periodic HTTP (`GET /healthz`) and TCP connect probes inside `Engine`'s `std.sys.Poll` reactor with configurable intervals, timeouts, and healthy/unhealthy thresholds.
- **Slow-client upload disk spooling**: Spills buffered request bodies larger than `buffer_threshold_bytes` (up to `max_body_bytes`) to private `0o600` unlinked temp files and streams via `sendfile` to upstreams with guaranteed cleanup.
- **Structured access logging**: Optional JSON-lines and combined-format access logs (`--access-log none|json|combined` or `access_log` in TOML) with safe escaping and zero extra capabilities in `pkg/engine`.
- **Multi-worker scaling (`--workers N`)**: Multi-core TCP scaling via `SO_REUSEPORT` parallel reactor workers (`std.tasks.PoolTasks`).
- **`--top` TUI upgrades & `POST /reload`**: Live RPS and EWMA sparkline history, pool filter cycling (`f`), active health badges, `SPOOLED` KPI, and one-key live config reload (`R` → `POST /reload`).
- **Release binaries**: Automated GitHub Releases workflow attaching `macos-arm64` and `linux-x86_64` binaries and SHA256 checksums on `v*` tags.

## Planned (`v0.3.0+`)
- **OpenTelemetry observability (`pkg/otel` — Backlog):** Optional OTLP trace & metric export with W3C `traceparent` propagation across ingress, upstream retries, reproxy hops, and active health checks.
- **TLS 1.3 termination (`pkg/tls` — Backlog, ready for crypto audit):** Sans-IO non-blocking TLS 1.3 listener support using Blood's zero-FFI `pkg/tls` (`ServerHandshake`/`Session`, SNI SAN extraction, ALPN `http/1.1`, PEM key zeroization, `X-Forwarded-Proto: https`, and handshake DoS caps) once Blood's `std.crypto`/`pkg/tls` is audited.
- **Real TCP peer IP (`ADR-0006`)**: Replace `LoopbackPeer` with real kernel peer addresses as soon as `std.sys.Net.peer_addr` lands in Blood's standard library.
- **Linux `io_uring` transport option**: Evaluate an optional Linux `std.sys.Uring` reactor path alongside `std.sys.Poll`.
- **Chunked response trailer relay & upstream `100-continue` passthrough**: Optional forwarding of validated chunked response trailers and pass-through `Expect: 100-continue` for huge uploads.
- **`pkg/http` convergence review (`ADR-0001`)**: Re-evaluate upstream `pkg/http` once Blood stabilizes toward 1.0 and crypto/TLS dependencies are optional or audited.

## Blood Edge Workers Integration (`bloodbal` + `petard` + `bloodkey`)
`bloodbal` is planned as the HTTP/1.1 ingress and routing layer for a lightweight, pure-Blood **Cloudflare Workers-style** platform running untrusted Blood/Wasm/Lua apps:
- **Native `petard` worker upstream pools**: Route `Host:` / path-prefix rules and virtual port listeners directly to warm-snapshotted [`petard`](https://github.com/mcroydon/petard) hardware-isolated worker pools over Unix sockets or loopback, with per-worker timeouts and scale-to-zero dispatch.
- **`bloodkey`-backed edge rate limiting & dynamic routes**: Optional RESP integration with [`bloodkey`](https://github.com/mcroydon/bloodkey) for distributed per-IP/per-route rate limits and live routing table updates.
- **Sandboxed edge middleware hooks**: Optional pre-upstream request/response transforms executed inside sub-millisecond `petard` Lua/Wasm cells while keeping `bloodbal`'s core proxy fast path zero-alloc.

## Explicit Non-Goals
- **No unaudited TLS/crypto**: `bloodbal` intentionally has zero `std.crypto` or `pkg/tls` dependencies until Blood's cryptography is formally audited ([ADR-0002](docs/decisions/ADR-0002-cleartext-only.md)). Terminate TLS at an audited edge proxy or run inside an encrypted mesh / Unix sockets.
- **No HTTP response caching (RFC 9111)**: `bloodbal` is a reverse proxy, load balancer, and internal reproxy — not a caching CDN.
- **No forward-proxy `CONNECT` tunneling**: `CONNECT` is explicitly refused (`405 Method Not Allowed`).
- **No `unsafe` code**: All packages remain 100% safe Blood with compile-time `caps` containment ([ADR-0005](docs/decisions/ADR-0005-capability-containment.md)).
