# bloodbal

A strict, pure-Blood HTTP/1.1 reverse proxy and internal reproxy in the spirit of **Perlbal** and **Nginx**.

- **RFC-driven:** Built directly against **RFC 9110** (HTTP Semantics) and **RFC 9112** (HTTP/1.1 Message Syntax & Routing).
- **Zero crypto dependencies:** Intentionally cleartext HTTP/1.1 over TCP and Unix domain sockets, avoiding unaudited pre-alpha TLS/crypto libraries.
- **Transport-agnostic core:** Proxy brain (`pkg/proxy`) and RFC 9112 framing (`pkg/h1`) are pure sans-I/O packages (`caps: []`, zero `unsafe`) separated from the evented transport (`pkg/engine`) behind a narrow Blood `service` boundary.
- **Zero-config CLI + TOML:** Run one-liners (`bloodbal --listen 127.0.0.1:8080 --upstream 127.0.0.1:3000`) or full TOML configs with live pool management.

## Trust Boundary & Deployment Model

```text
  [Untrusted Internet]
           │  TLS (HTTPS)
           ▼
  ┌───────────────────────────────────────────┐
  │  Audited TLS Terminator / Encrypted Mesh  │  (Cloudflare, ALB, Caddy, Hitch,
  │                                           │   Envoy, HAProxy, WireGuard)
  └────────────────────┬──────────────────────┘
                       │  Cleartext HTTP/1.1 (Unix socket / 127.0.0.1 / Private VPC)
                       ▼
  ┌───────────────────────────────────────────┐
  │                 bloodbal                  │  Strict RFC 9112 framing, smuggling defense,
  │   (Shield, Pools, Reproxy, Admin Plane)   │  slow-client buffering, X-Reproxy-*, sendfile
  └────────────────────┬──────────────────────┘
                       │  Persistent keep-alive HTTP/1.1 (Unix socket / TCP)
                       ▼
           [Backend App Workers / Storage]
```

> **Security notice:** `bloodbal` does **not** terminate TLS or encrypt traffic on the wire. Never expose a cleartext listener directly to untrusted networks. See [SECURITY.md](SECURITY.md) for the full threat model and Blood pre-alpha caveats.

## Workspace Layout

- [`pkg/h1`](pkg/h1/) (`caps: []`) — Pure sans-I/O RFC 9112 / RFC 9110 HTTP/1.1 parser, chunked codec, hop-by-hop header hygiene, and serializer.
- [`pkg/proxy`](pkg/proxy/) (`caps: []`) — Routing, CIDR ACLs, upstream pools & load balancing, health checks, Perlbal `X-Reproxy-URL` / `X-Reproxy-File`, HAProxy PROXY protocol v1/v2, and TOML config.
- [`pkg/engine`](pkg/engine/) (`caps: [.Clock, .Fs, .Net]`) — Non-blocking single-poller (`std.sys.Poll`) dual-socket reactor, keep-alive pooling, active background HTTP/TCP health checks, slow-client upload disk spooling, `sendfile` reproxy, blind `Upgrade` splice, structured access logging, live `SIGHUP` / `POST /reload` hot-reload, and live loopback E2E + RFC 9112 conformance tests.
- [`app`](app/) (`caps: [.Clock, .Env, .Fs, .Net, .Process, .Scheduler, .Stdio]`) — `bloodbal` CLI binary (zero-config mode + TOML config, `--workers N` `SO_REUSEPORT` scaling, `--access-log`, `SIGHUP` hot-reload, graceful `SIGINT`/`SIGTERM` drain, and interactive `pkg/tui` `--top` live dashboard).
- [`docs/decisions`](docs/decisions/) — Architecture Decision Records (`ADR-0001` onward).
- [`docs/rfc-matrix.md`](docs/rfc-matrix.md) — RFC 9110 / RFC 9112 requirement traceability matrix.

## Quickstart

Fetch locked dependencies and build the standalone binary (`~2.3 MiB` with `--opt 3 --lto thin`, zero crypto dependencies):

```sh
blood pkg fetch
blood build bloodbal.main --opt 3 --lto thin -o target/bloodbal
```

Run in zero-config mode (with optional multi-worker scaling, structured access logs, and live admin):

```sh
./target/bloodbal --listen 127.0.0.1:8080 --upstream 127.0.0.1:3000 --admin 127.0.0.1:9090 --workers 4 --access-log json
```

Or with a full TOML config (see [examples/bloodbal.toml](examples/bloodbal.toml)):

```sh
./target/bloodbal --config examples/bloodbal.toml --check-config
./target/bloodbal --config examples/bloodbal.toml
```

### Live Admin Control Plane (`--admin`), `--top` TUI, & `SIGHUP` Reload

Always restricted to loopback TCP or a `0o600` Unix domain socket:
- `GET /status` — JSON engine counters, active connections, keep-alive `IdlePool` stats, and reload counters
- `GET /pools` — JSON per-pool and per-backend live health, EWMA latency, weights, and drain state
- `GET /metrics` — Prometheus text exposition (`0.0.4`)
- `POST /pools/<name>/<idx>/drain` / `undrain` — Drain or restore a backend without dropping in-flight traffic
- `POST /pools/<name>/<idx>/weight/<w>` — Adjust backend weight live
- `POST /reload` — Trigger live configuration reload across all workers (same as `SIGHUP`)

Attach the interactive `pkg/tui` live dashboard to a running instance:

```sh
./target/bloodbal --top --admin 127.0.0.1:9090
# Keys: [j/k or ↑/↓] select  [f] pool filter  [d] drain  [+/-] weight  [R] reload  [r] refresh  [q] quit
```

Reload a TOML config file live without dropping in-flight connections:

```sh
kill -HUP <bloodbal_pid>
```

Invalid TOML or policy errors on `SIGHUP` are rejected while keeping the previous active configuration running; surviving backends preserve EWMA latency, drain state, and counters across reloads.

## Benchmarks (Apple M2, single-threaded `std.sys.Poll`, `--opt 3 --lto thin`)

Reproduce with `blood bench` and `python3 bench/bench_proxy.py ./target/bloodbal`:

| Benchmark | Throughput / Median | P99 / Peak RSS |
|---|---|---|
| `h1.bench_parse_request_head` (8 headers) | `425.7 ns/iter` (~2.35M req/s) | `435.8 ns` p95 / `1.7 MiB` RSS |
| `h1.bench_parse_response_head` (7 headers) | `303.3 ns/iter` (~3.30M resp/s) | `309.2 ns` p95 / `1.7 MiB` RSS |
| `h1.bench_chunk_decode` | `25.74 ns/iter` (~38.8M chunks/s) | `29.10 ns` p95 / `1.7 MiB` RSS |
| `proxy.bench_router_resolve` | `108.4 ns/iter` (~9.2M routes/s) | `109.1 ns` p95 / `1.9 MiB` RSS |
| `proxy.bench_pool_pick_rr` (4 backends) | `13.48 ns/iter` (~74.2M ops/s) | `13.73 ns` p95 / `1.9 MiB` RSS |
| Live keep-alive proxy (1 client) | `23,383 req/s` | `42 µs` P50 / `60 µs` P99 (0 err) |
| Live keep-alive proxy (8 clients) | `60,410 req/s` | `129 µs` P50 / `190 µs` P99 (0 err) |
| Live keep-alive proxy (32 clients) | `74,829 req/s` | `417 µs` P50 / `674 µs` P99 (0 err, 99.99% `IdlePool` hit) |
| Normal proxy body relay (4 MiB × 4 clients) | `1,697.9 MB/s` (`424.5 req/s`) | `9.4 ms` P50 / `10.1 ms` P99 |
| Perlbal `X-Reproxy-File` `sendfile` (4 MiB × 4 clients) | **`7,747.0 MB/s`** (`1,936.8 req/s`, **4.56× faster**) | `2.0 ms` P50 / `2.9 ms` P99 |

## Development & Conformance

```sh
blood pkg fetch
blood test --seeds 512
blood test
blood check
blood lint
blood bench
python3 conformance/runners/rfc9112_probe.py ./target/bloodbal
python3 bench/bench_proxy.py ./target/bloodbal
```

## License

[MIT](LICENSE)
