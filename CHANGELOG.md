# Changelog

All notable changes to `bloodbal` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html) (`0.y.z` while Blood is pre-1.0).

## [Unreleased]

## [0.2.1] — 2026-12-25

Security hardening patch release built and verified on **Blood `0.0.23`**.

### Security
- **RFC 7239 `Forwarded` injection defense (`pkg/h1`)**: Restricted `Host` header validation to strict RFC 3986 unreserved / IPv6-literal characters (rejecting `"`, `;`, `,`, `=`) and escaped quoted-string characters in `format_forwarded_element`.
- **Peer trust & PROXY protocol hardening (`app`, `pkg/proxy`, `pkg/engine`)**: Non-loopback TCP listeners now report `PeerIdentity.Unknown` instead of `127.0.0.1` so remote clients never match loopback `trusted_proxies`; `PROXY UNKNOWN` / v2 `LOCAL` fails closed when CIDR ACLs are configured and clears peer/trust otherwise; Unix listener proxy trust is now explicit opt-in via `trust_unix_peers = true`.
- **Reproxy containment (`pkg/proxy`, `pkg/engine`)**: Enforced strict `O_NONBLOCK | O_NOFOLLOW` on `X-Reproxy-File` (removed symlink-following `.Read` fallback); validated raw and parsed `X-Reproxy-URL` targets against whitespace/`#` request-line injection; fixed IPv6 bracket handling; unconditionally blocked reproxying to `bloodbal`'s own loopback `--admin` socket.
- **TCP `--admin` CSRF, DNS rebinding, & DoS defenses (`pkg/engine`, `app`)**: Loopback TCP admin requests now require a loopback `Host` header, reject non-loopback `Origin` and cross-site `Sec-Fetch-Site`, require `X-Bloodbal-Admin` or `Content-Type: application/json` on `POST` mutations (sent automatically by `--top`), and cap concurrent admin sockets (`32`).
- **Keep-alive `IdlePool` desync & `101 Tunnel` hardening (`pkg/h1`, `pkg/engine`)**: Refused pooling upstream sockets with unread trailing `u_rx` bytes and added a non-blocking cleanliness probe before reuse to evict EOF or unsolicited-data sockets; required an `Upgrade:` header alongside `Connection: upgrade`; rejected unsolicited upstream `101` with `502`; enforced configurable `tunnel_idle_timeout_ms` (`300s` default) on active tunnels.
- **Disk spool budget & router path normalization (`pkg/proxy`, `pkg/engine`)**: Added engine-wide `max_total_spool_bytes` (`256 MiB` default, returning `503` when exceeded) and configurable `spool_dir`; rejected `\`, `%5c`, `%2f`, and `%252e` traversal variants; collapsed leading slashes after `strip_prefix` to prevent protocol-relative `//host/` targets.
- **Timeouts, config validation, & TUI resilience**: Tightened keep-alive second-request Slowloris deadlines to `header_timeout_ms` on first byte, refreshed `SendFile`/`RelayRespBody` deadlines on I/O progress, validated `pool.name` identifiers, fixed `unix:` prefix stripping, and added a `1s` non-blocking poll timeout on `--top` admin reads.
- **CI/Release supply-chain hardening**: Migrated all workflows to the SHA-pinned official `anomalyco/blood/.github/actions/setup-blood` action and SHA-pinned GitHub Actions, scoped `contents: write` strictly to the release `publish` job, and eliminated shell expression interpolation in `run:` blocks.

## [0.2.0] — 2026-12-25

Built and verified on **Blood `0.0.23`**.

### Added
- `ROADMAP.md`, `CHANGELOG.md`, and `.github/workflows/release.yml` for automated `macos-arm64` / `linux-x86_64` release binaries on `v*` tags.
- **Active background health checks**: Non-blocking periodic HTTP (`health_check_path = "/healthz"`) and TCP (`health_check_path = "tcp"`) probes inside `Engine`'s `std.sys.Poll` loop with configurable intervals, timeouts, healthy/unhealthy thresholds, `/pools` + `/metrics` (`bloodbal_backend_healthy`) visibility, `SIGHUP` state preservation, and `UNHEALTHY` status in `--top`.
- **Slow-client upload disk spooling**: Buffered request bodies (`Content-Length` or `Chunked`) exceeding `limits.buffer_threshold_bytes` spill to private `0o600` unlinked temp files and stream to upstreams via zero-copy `sendfile_step` (`req_bodies_spooled` exposed in `/status` and `/metrics`).
- **Structured access logging**: Optional `access_log = "none" | "json" | "combined"` (TOML or `--access-log` CLI flag) with control-character/JSON escaping, latency, bytes sent, backend, and reproxy attribution, emitted via callback so `pkg/engine` remains free of `.Stdio`.
- **Multi-worker scaling (`--workers N`)**: Parallel `SO_REUSEPORT` reactor worker threads (`std.tasks.PoolTasks`) with coordinated `SIGHUP` reload and graceful `SIGINT`/`SIGTERM` drain.
- **`--top` TUI upgrades & `POST /reload`**: Added live RPS and mean EWMA sparklines, pool filter cycling (`f`), `SPOOLED` KPI, `UNHEALTHY` active health badge, and one-key live config reload (`R` → `POST /reload`) working in both single-worker and multi-worker modes.

## [0.1.0] — 2026-12-25

Built and verified on **Blood `0.0.23`**.

### Added
- **Pure sans-I/O HTTP/1.1 core (`pkg/h1`, `caps: []`)**: Strict RFC 9112 / RFC 9110 request & response head parser, incremental chunked codec, hop-by-hop / `Connection`-nominated header hygiene, `Via` self-loop detection (`508 Loop Detected`), and serializer.
- **Pure sans-I/O proxy policy core (`pkg/proxy`, `caps: []`)**: Host + longest-prefix radix router (`pkg/trie`), IPv4/IPv6 CIDR peer ACLs, HAProxy PROXY protocol v1/v2 parser, Smooth Weighted Round-Robin / Least-Conn / EWMA pools with passive ejection and idempotent retry policy, RFC 9110 byte-range parser, SSRF-hardened `X-Reproxy-URL` and mount-jailed `X-Reproxy-File` / `X-Accel-Redirect` policy, and TOML + zero-config loader.
- **Evented transport engine (`pkg/engine`, `caps: [.Clock, .Fs, .Net]`)**: Single-poller (`std.sys.Poll`) dual-socket non-blocking reactor, upstream keep-alive `IdlePool`, slow-client request body buffering, zero-copy `sendfile` reproxy (`200`/`206`/`416`), blind `101 Switching Protocols` splice, interim `1xx` response forwarding (`103 Early Hints`), `Max-Forwards` handling, live `SIGHUP` config hot-reload preserving backend state, and loopback/Unix admin plane (`/status`, `/pools`, `/metrics`, live drain/undrain/weight).
- **CLI & live TUI (`app`)**: Zero-config and TOML CLI (`--check-config`, `--admin`, `--drain-ms`), `SIGINT`/`SIGTERM` graceful drain, `SIGHUP` live reload, and interactive `pkg/tui` `--top` dashboard.
- **Verification & benchmarks**: 49 unit/security/TUI/E2E tests, 512-seed fuzz/property tests, 38-probe RFC 9112/9110 black-box conformance harness (`conformance/runners/rfc9112_probe.py`), `blood bench` microbenchmarks, live loopback proxy & `X-Reproxy-File` benchmark suite (`bench/bench_proxy.py`), Linux + macOS CI, and weekly Blood toolchain bump workflow.
- **Documentation**: `README.md`, `SECURITY.md`, `docs/rfc-matrix.md`, and `docs/decisions/ADR-0001` through `ADR-0007`.
