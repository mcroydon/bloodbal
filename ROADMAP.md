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

## Shipped (`v0.4.0`)
- **Native Pure-Blood TLS 1.3 termination (`pkg/engine/tls.blood`)**: Optional zero-FFI non-blocking TLS 1.3 listener support using Blood's `pkg/tls` (`ServerHandshake`/`Session`, SNI SAN extraction, ALPN `http/1.1`, PEM key zeroization, `X-Forwarded-Proto: https` / `Forwarded: ...;proto=https`, encrypted `X-Reproxy-File` `200`/`206` streaming, `101 Upgrade` tunneling, handshake timeout DoS caps, live `SIGHUP`/`POST /reload` cert reload, and `/status` + `/metrics` TLS counters), while keeping `pkg/h1` and `pkg/proxy` strictly `caps: []` with zero crypto dependencies.

## Shipped (`v0.4.1` – `v0.4.2`)
- **OpenTelemetry observability (`v0.4.1`, `pkg/engine/otel.blood`)**: Pure-Blood `pkg/otel` W3C `traceparent` extraction, child-span upstream propagation on both fast and general proxy paths, OTLP/HTTP JSON export (`OTEL_EXPORTER_OTLP_ENDPOINT`), and `conformance/runners/otel_probe.py` in CI.
- **Edge rate limiting (`v0.4.2`, `pkg/engine/reactor.blood`)**: Zero-allocation O(1) integer millitoken token-bucket rate limiter (`--rate-limit-rps` / `--rate-limit-burst`, `429 Too Many Requests` + `Retry-After` + `X-RateLimit-*`, `bloodbal_requests_rate_limited_total` Prometheus metric, and `conformance/runners/ratelimit_probe.py` in CI).

## Planned (`v0.4.3+`)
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
- **No HTTP response caching (RFC 9111)**: `bloodbal` is a reverse proxy, load balancer, and internal reproxy — not a caching CDN.
- **No forward-proxy `CONNECT` tunneling**: `CONNECT` is explicitly refused (`405 Method Not Allowed`).
- **No `unsafe` code**: All packages remain 100% safe Blood with compile-time `caps` containment ([ADR-0005](docs/decisions/ADR-0005-capability-containment.md)).
