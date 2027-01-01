# bloodbal

A strict, pure-Blood **HTTP/1.1 & HTTP/2** reverse proxy and internal reproxy (`Blood 0.0.30`, zero `unsafe`, `0` lint findings) in the spirit of **Perlbal** and **Nginx**.

- **RFC-driven HTTP/1.1 + Multiplexed HTTP/2:** Built against **RFC 9110** (HTTP Semantics), **RFC 9112** (HTTP/1.1 Message Syntax & Routing), and **RFC 9113** (HTTP/2 over `h2` ALPN & `h2c` prior knowledge) with a decoupled `ConnSlot`/`H2Exchange` architecture, streaming flow control, and **CVE-2023-44487** rapid-reset protection.
- **Statically-linked AWS-LC TLS 1.3 termination (`tls.awslc`):** Non-blocking TLS 1.3 via Blood `0.0.30`'s `tls.Tls` service (`--tls-cert`/`--tls-key` or `[tls]` in TOML, live `SIGHUP`/`POST /reload` cert reload, authoritative `X-Forwarded-Proto: https` with `trusted_proxies`, encrypted `X-Reproxy-File` `200`/`206`, and `101 Upgrade` tunneling) with zero dynamic `libssl`/`libcrypto` links — while `pkg/h1` and `pkg/proxy` remain strictly `caps: []` with zero FFI or crypto dependencies.
- **Edge Rate Limiting & OpenTelemetry:** Zero-allocation O(1) edge token-bucket rate limiting (`--rate-limit-rps`, `--rate-limit-burst`, `429 Too Many Requests` + `Retry-After`) and pure-Blood `pkg/otel` W3C `traceparent` propagation + OTLP/HTTP JSON span export (`OTEL_EXPORTER_OTLP_ENDPOINT`).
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

> **Security notice:** Cleartext HTTP listeners should only be exposed inside private networks or behind an external edge terminator (configure `trusted_proxies` to preserve `X-Forwarded-Proto: https` behind Cloudflare Tunnel / ALB / Caddy). For direct HTTPS + `h2` ALPN termination, enable `[tls]` / `--tls-cert` + `--tls-key` (backed by statically-linked **AWS-LC** via `tls.awslc` — see [SECURITY.md](SECURITY.md)).

## Workspace Layout

- [`pkg/h1`](pkg/h1/) (`caps: []`) — Pure sans-I/O RFC 9112 / RFC 9110 HTTP/1.1 parser, chunked codec, hop-by-hop header hygiene, and serializer.
- [`pkg/proxy`](pkg/proxy/) (`caps: []`) — Routing, CIDR ACLs, `trusted_proxies`, upstream pools & load balancing, health checks, Perlbal `X-Reproxy-URL` / `X-Reproxy-File`, HAProxy PROXY protocol v1/v2, and TOML config.
- [`pkg/engine`](pkg/engine/) — Non-blocking single-poller (`std.sys.Poll`) dual-socket reactor with statically-linked AWS-LC TLS 1.3 (`tls.awslc`), decoupled multiplexed HTTP/2 (`h2` ALPN + `h2c` with rapid-reset protection), O(1) token-bucket rate limiting, OpenTelemetry (`pkg/otel`) W3C `traceparent` + OTLP export, keep-alive pooling, active background HTTP/TCP health checks, slow-client upload disk spooling, `sendfile` / encrypted TLS reproxy, blind `Upgrade` splice, structured access logging, live `SIGHUP` / `POST /reload` hot-reload, and live loopback E2E + RFC 9112 + HTTP/2 + TLS 1.3 conformance tests.
- [`app`](app/) — `bloodbal` CLI binary (zero-config mode + TOML config, `--tls-cert`/`--tls-key`, `--rate-limit-rps`/`--rate-limit-burst`, `--workers N` cross-platform round-robin worker scaling, `--access-log`, `SIGHUP` hot-reload, graceful `SIGINT`/`SIGTERM` drain, and interactive `pkg/tui` `--top` live dashboard).
- [`docs/decisions`](docs/decisions/) — Architecture Decision Records (`ADR-0001` onward).
- [`docs/rfc-matrix.md`](docs/rfc-matrix.md) — RFC 9110 / RFC 9112 requirement traceability matrix.
- [`docs/NOT-SUPPORTED.md`](docs/NOT-SUPPORTED.md) — Explicit "strict on purpose" specification of refused HTTP/1.1 features and the CVE classes they eliminate.
- [`security/CVE-MATRIX.md`](security/CVE-MATRIX.md) — Auto-generated verification matrix for 26 tracked HTTP/1.1 & reverse-proxy CVEs (backed by [`security/cve-index.json`](security/cve-index.json) and live wire probes).

## Quickstart

Fetch locked dependencies and build the standalone binary (`--opt 3 --lto thin`, zero dynamic `libssl`/`libcrypto` links):

```sh
blood pkg fetch
blood build bloodbal.main --opt 3 --lto thin -o target/bloodbal
```

Run in zero-config mode (with optional TLS 1.3 + `h2`, rate limiting, multi-worker scaling, structured access logs, and live admin):

```sh
./target/bloodbal --listen 127.0.0.1:8080 --upstream 127.0.0.1:3000 --admin 127.0.0.1:9090 --workers 4 --rate-limit-rps 200 --access-log json
./target/bloodbal --listen 127.0.0.1:8443 --upstream 127.0.0.1:3000 --tls-cert cert.pem --tls-key key.pem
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

*(On loopback TCP `--admin`, requests require a loopback `Host` header, and mutating `POST` requests require `-H "X-Bloodbal-Admin: 1"` or `Content-Type: application/json` to prevent browser CSRF / DNS rebinding.)*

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

## Benchmarks (measured on Apple M2, Blood `0.0.23`, `--opt 3 --lto thin`)

Reproduce with `blood bench` and `python3 bench/bench_proxy.py ./target/bloodbal` (powered by native [`bloodwrk`](https://github.com/mcroydon/bloodwrk)):

| Benchmark | Throughput / Median | P99 / Peak RSS |
|---|---|---|
| `h1.bench_parse_request_head_into` (8 headers, zero-alloc) | `357.5 ns/iter` (~2.80M req/s) | `374.4 ns` p95 / `1.6 MiB` RSS |
| `h1.bench_parse_response_head` (7 headers) | `262.8 ns/iter` (~3.81M resp/s) | `268.5 ns` p95 / `1.7 MiB` RSS |
| `h1.bench_chunk_decode` | `18.76 ns/iter` (~53.3M chunks/s) | `21.84 ns` p95 / `1.6 MiB` RSS |
| `proxy.bench_router_resolve_ref` (zero-alloc) | `42.14 ns/iter` (~23.7M routes/s) | `43.66 ns` p95 / `1.9 MiB` RSS |
| `proxy.bench_pool_pick_rr` (4 backends) | `13.56 ns/iter` (~73.7M ops/s) | `14.02 ns` p95 / `1.9 MiB` RSS |
| Live keep-alive proxy (1-worker, 1 client) | `24,916 req/s` | `38 µs` P50 / `61 µs` P99 (0 err) |
| Live keep-alive proxy (1-worker, 8 clients) | `79,498 req/s` | `96 µs` P50 / `166 µs` P99 (0 err) |
| Live keep-alive proxy (1-worker, 32 clients) | `117,802–119,728 req/s` (~96% of 2-hop `lo0` ceiling) | `256–260 µs` P50 / `428–450 µs` P99 (0 err, 99.99% `IdlePool` hit) |
| Normal proxy body relay (4 MiB × 4 clients) | **`5,916.7 MB/s`** (`1,479.2 req/s`) | `2.6 ms` P50 / `3.9 ms` P99 |
| Perlbal `X-Reproxy-File` `sendfile` (4 MiB × 4 clients) | **`10,577.6 MB/s`** (`2,644.4 req/s`, **~10.6 GB/s**) | `1.45 ms` P50 / `2.4 ms` P99 |

## Testing, Conformance & Coverage

Because Blood is pre-alpha and any runtime trap (`bounds_check`, integer overflow, invalid UTF-8 slice) terminates the proxy process, `bloodbal` treats testing and protocol conformance as layered defense-in-depth — enforced in CI on both **Linux (`ubuntu-24.04`)** and **macOS (`macos-15`)**:

1. **Compile-time safety & capability gates (`blood check`, `blood lint`)**
   - Verifies ownership, linear resource consumption (every `Fd`, `SignalWatcher`, and `WakeChannel` closed on every path), and least-privilege `caps` containment ([ADR-0005](docs/decisions/ADR-0005-capability-containment.md)). CI enforces **0 workspace lint findings**.
2. **Pure sans-I/O unit & security suites (`pkg/h1`, `pkg/proxy`, `caps: []`)**
   - Deterministic offline tests covering RFC 9112/9110 framing, smuggling vectors (`CL.TE`, `TE.CL`, `obs-fold`, bare CR/LF, duplicate/signed/overflowing `Content-Length`, obfuscated `Transfer-Encoding`, `Host`/URI authority mismatches, `Via` self-loops, unknown `Expect` → `417`), hop-by-hop header hygiene, HAProxy PROXY protocol v1/v2, CIDR ACL precedence, load-balancing algorithms, health thresholds, and reproxy mount/SSRF boundaries.
3. **Seeded fuzz & property tests (`blood test --seeds 512`)**
   - `std.Tape` fuzzers feed arbitrary raw bytes into request, response, chunked, PROXY protocol, Range, and host/path parsers asserting **zero runtime traps**, alongside chunked encode→decode round-trip properties at arbitrary split boundaries.
4. **Live loopback E2E & headless TUI suites (`pkg/engine`, `app`)**
   - 65 total Blood tests including live loopback integration tests for keep-alive `IdlePool` reuse, `100-continue` + chunked framing, `103 Early Hints` + `Max-Forwards`, `X-Reproxy-File` (`sendfile`, `206`/`416`, escape denial), `X-Reproxy-URL` (+ metadata SSRF block), blind `101 Upgrade` tunneling, active HTTP health checks, slow-client upload disk spooling, live config hot-reload, round-robin multi-worker balancing, security regression suites, and headless `pkg/tui` (`tui.TestApp` + `tui.lint_layout`) rendering.
5. **Black-box RFC 9112 & CVE wire probes ([rfc9112_probe.py](conformance/runners/rfc9112_probe.py), [cve_probe.py](conformance/runners/cve_probe.py))**
   - 44 raw-socket RFC 9112 probes plus **26 live HTTP/1.1 & reverse-proxy CVE probes paired with 11 valid negative controls** (38 checks total) run directly against the compiled `--opt 3 --lto thin` binary on every CI run and release build, verifying exact status codes, split-TCP framing, keep-alive desync isolation, `CVE-MATRIX.md` freshness, and zero process traps. A weekly [`cve-watch.yml`](.github/workflows/cve-watch.yml) workflow monitors NVD for new `CWE-444` / HTTP/1.1 CVEs not yet in [`security/cve-index.json`](security/cve-index.json).
6. **Third-party MIT conformance verification**
   - Validated against MIT-licensed external HTTP/1.1 test suites — including `http-arena/Http11Probe` (155 live smuggling, malformed-input, normalization, and compliance cases) and `nodejs/llhttp` strict request fixtures — with regressions folded permanently into `rfc9112_probe.py` and `cve_probe.py`.

For requirement-by-requirement RFC coverage, deliberately refused wire features, and tracked CVE evidence boundaries, see [docs/rfc-matrix.md](docs/rfc-matrix.md), [docs/NOT-SUPPORTED.md](docs/NOT-SUPPORTED.md), [security/CVE-MATRIX.md](security/CVE-MATRIX.md), [ROADMAP.md](ROADMAP.md), and [SECURITY.md](SECURITY.md).

### Running the Full Suite Locally

```sh
blood pkg fetch
blood check
blood test --seeds 512
blood test
blood lint
blood bench
blood build bloodbal.main --opt 3 --lto thin -o target/bloodbal
python3 conformance/runners/rfc9112_probe.py ./target/bloodbal
python3 conformance/runners/cve_probe.py ./target/bloodbal --check
python3 bench/bench_proxy.py ./target/bloodbal
```

## License

[MIT](LICENSE)
