# Changelog

All notable changes to `bloodbal` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html) (`0.y.z` while Blood is pre-1.0).

## [Unreleased]

## [0.4.5] — 2026-12-30

### Added
- **Multiplexed HTTP/2 (`h2` ALPN over AWS-LC TLS 1.3 & `h2c` prior-knowledge) (`pkg/engine/h2_exchange.blood`, `pkg/engine/reactor.blood`, `pkg/engine/tls.blood`):**
  - Decoupled transport connections (`ConnSlot` + Blood `pkg/http` `H2Conn` in `H2Mode.Streaming`) from logical exchanges (`H2Exchange` table) so each connection multiplexes up to 128 concurrent streams over the single `std.sys.Poll` reactor.
  - Negotiates ALPN `["h2", "http/1.1"]` on AWS-LC TLS 1.3 listeners and auto-detects cleartext `h2c` prior-knowledge preface (`PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n`) on non-TLS listeners.
  - End-to-end streaming flow-control backpressure (`release_stream_capacity`), `RST_STREAM` upstream cancellation, CVE-2023-44487 rapid-reset protection, `X-Reproxy-File` streaming over H2 DATA frames, RFC 9113 Cookie merging & hop-by-hop header scrubbing, shared `IdlePool` upstream keep-alive reuse, `GOAWAY` graceful shutdown draining, and OTEL tracing.
  - Exposed `http2_enabled`, `h2_connections`, `h2_streams_completed`, `h2_streams_reset` on `/status` and Prometheus `/metrics`, plus `conformance/runners/h2_probe.py` in CI.

## [0.4.4] — 2026-12-30

### Changed
- Migrated TLS 1.3 termination from unaudited pure-Blood `pkg/tls` to swappable `tls.Tls` backed by statically-linked AWS-LC (`tls.awslc.Live`) at binary root (zero dynamic `libssl` dependencies; library packages remain FFI-free).

## [0.4.2] — 2026-12-29

### Added
- **Zero-Allocation Edge Token-Bucket Rate Limiting (`pkg/engine/reactor.blood`, `app/main.blood`):**
  - Added `--rate-limit-rps` and `--rate-limit-burst` CLI flags (zero overhead when disabled; integer millitoken refill with zero float drift) rejecting excess traffic at the edge with RFC 6585 `429 Too Many Requests`, `Retry-After: 1`, `X-RateLimit-Limit`, and `X-RateLimit-Remaining: 0`.
  - Exposed `requests_rate_limited` on `/status` and `bloodbal_requests_rate_limited_total` on Prometheus `/metrics`.
  - Added `conformance/runners/ratelimit_probe.py` wired into `.github/workflows/ci.yml`.

## [0.4.1] — 2026-12-29

### Added
- **Pure-Blood OpenTelemetry (`pkg/engine/otel.blood`):** W3C `traceparent` extraction, child-span upstream propagation on both fast and general proxy paths, OTLP/HTTP JSON export (`OTEL_EXPORTER_OTLP_ENDPOINT` / `OTEL_SERVICE_NAME`), and `conformance/runners/otel_probe.py` in CI.

## [0.4.0] — 2026-12-29

Built and verified on **Blood `0.0.26`**.

### Added
- **Native Pure-Blood TLS 1.3 Termination (`pkg/engine/tls.blood`, `pkg/engine/reactor.blood`):**
  - Zero-FFI, zero-`unsafe` non-blocking TLS 1.3 termination inside `Engine`'s `std.sys.Poll` reactor using Blood's `pkg/tls` (`ServerHandshake`/`Session`, X.509 SAN DNS extraction, ALPN `["http/1.1"]`, PEM private-key buffer zeroization, and bounded per-wake record decryption / wire buffer caps).
  - Pure `pkg/h1` and `pkg/proxy` remain `caps: []` with zero crypto/TLS dependencies (`proxy.TlsConfig` added as pure config data).
  - Supports `[tls]` TOML configuration (`cert`, `key`, `handshake_timeout_ms`), top-level `tls_cert`/`tls_key`, and CLI flags (`--tls-cert`, `--tls-key`) across both single-worker and multi-worker (`--workers N`) modes, plus live cert hot-reload via `SIGHUP` / `POST /reload`.
  - Automatically sets `X-Forwarded-Proto: https` and RFC 7239 `Forwarded: ...;proto=https` on TLS connections, supports HAProxy PROXY protocol v1/v2 → TLS handoff, encrypts `X-Reproxy-File` (`200`/`206`) multi-record streams, and splices `101 Switching Protocols` (`wss://` ↔ `ws://`) tunnels over TLS 1.3.
  - Exposes `tls_enabled`, `tls_handshakes_completed`, and `tls_handshakes_failed` on `/status` and Prometheus `/metrics`.
  - Added black-box TLS 1.3 conformance suite (`conformance/runners/tls_probe.py`, portable across Linux OpenSSL 3/4 and macOS LibreSSL 3.3.6) wired into CI.

## [0.3.2] — 2026-12-28

Built and verified on **Blood `0.0.26`**.

### Changed
- **Blood `0.0.26` toolchain & dependency upgrade**: Updated `workspace.blood`, all 8 locked dependencies in `package.lock`, `SECURITY.md`, and SHA-pinned `setup-blood` workflows (`ci.yml`, `release.yml`, `blood-bump.yml`) to Blood `0.0.26` (`5e39bf1df33b6f948a10ad29dc8060682bf0233d`).
- **TUI API update (`app/dashboard.blood`)**: Updated `tui.Color` / `tui.COLOR_DEFAULT` to `ui.tokens.PackedColor` / `ui.tokens.PackedColor.default()` for Blood `0.0.26` compatibility.
- **Embeddable `pkg/h1`**: Moved `pkg/h1/bench.blood` to `pkg/h1/bench_tests.blood` so external Git consumers (such as `bloodmist`) can import `bloodbal/pkg/h1` with pure `caps: []`.

## [0.3.1] — 2026-12-27

Built and verified on **Blood `0.0.25`**.

### Changed
- **Blood `0.0.25` toolchain & dependency upgrade**: Updated `workspace.blood`, locked dependencies in `package.lock`, `SECURITY.md`, and SHA-pinned `setup-blood` workflows (`ci.yml`, `release.yml`, `blood-bump.yml`) to Blood `0.0.25` (`427981f4d5a53da52eaa1f70b75170bd23c2de46`).

## [0.3.0] — 2026-12-26

Built and verified on **Blood `0.0.24`**.

### Changed
- **Blood `0.0.24` toolchain & dependency upgrade**: Updated `workspace.blood`, all 8 locked dependencies in `package.lock`, `SECURITY.md`, and SHA-pinned `setup-blood` workflows (`ci.yml`, `release.yml`, `blood-bump.yml`) to Blood `0.0.24` (`41b020de0f8213cccfbd1d538d937ca0eb4b9c1a`).
- **API & lint refinements for `0.0.24` (`pkg/h1`, `pkg/proxy`, `pkg/engine`, `app`)**: Removed `Copy` from large parse-metadata structs (`h1.RequestHeadMeta`, `HeaderScanMeta`), grouped `proxy.write_rewritten_target` flags into `proxy.TargetRewrite`, grouped multi-worker strings into `WorkerConfig`, and removed unused `std.sys.Clock` capability requirements from `fail_client` / `fail_method_not_allowed` to maintain zero workspace `blood lint` findings.

## [0.2.4] — 2026-12-26

HTTP/1.1 CVE hardening, black-box wire verification, and continuous CVE tracking release built and verified on **Blood `0.0.23`**.

The CVE tracking ledger, `NOT-SUPPORTED.md` strict-on-purpose policy, and negative-control wire verification approach are directly inspired by [`davidfowl/wirelab`](https://github.com/davidfowl/wirelab).

### Security
- **Refuse request chunk extensions & bound aggregate chunk framing (`pkg/h1`, `pkg/engine`)**: Incoming client requests now refuse RFC 9112 §7.1.1 chunk extensions (`5;ext=1`) with `400 Bad Request` (`ChunkExtForbidden`, mitigating `CVE-2025-55315` and `CVE-2024-22019`), while upstream responses continue permitting bounded valid extensions via `ChunkDecoder.new_response`. Added cumulative chunk framing accounting (`max_chunk_framing_bytes + total_decoded / 8`, default base `65,536` bytes) returning `400` (`ChunkFramingTooLarge`) to stop tiny-chunk framing/CPU floods (`CVE-2023-39326`, `CVE-2024-22019`).
- **Reject empty `Host` labels (`pkg/h1`)**: Tightened `is_valid_host_value` to reject leading dots and consecutive dots (`.`, `..`, `.example.com`, `a..b`, `example.com..`) while keeping single trailing FQDN root dots (`example.com.`) valid and zero-alloc (`CVE-2022-24761`).
- **Guard early upstream replies against `IdlePool` desync (`pkg/engine`)**: `SendUpstream` now reads and forwards early upstream responses (such as `401`/`413` returned before the request body finishes transmitting), and `upstream_req_fully_sent` guards ensure no upstream socket is ever returned to `IdlePool` (or upgraded via `101`) when request bytes remain unsent (`CVE-2022-22720`, `CVE-2024-24791`, `CVE-2025-31699`).

### Added
- **Strict-on-purpose specification ([`docs/NOT-SUPPORTED.md`](docs/NOT-SUPPORTED.md))**: Explicitly documents every legacy or RFC-permitted HTTP/1.1 feature `bloodbal` intentionally refuses, the exact HTTP status returned, and the CVE classes eliminated.
- **Machine-readable CVE ledger & generated matrix ([`security/cve-index.json`](security/cve-index.json), [`security/CVE-MATRIX.md`](security/CVE-MATRIX.md))**: Tracks **26 HTTP/1.1 & reverse-proxy CVEs** (covering all 24 `wirelab` HTTP/1.1 CVEs plus `CVE-2019-20372` and `CVE-2022-24761`) with explicit `evidence_limits` and drift checks.
- **Black-box CVE wire probe runner ([`conformance/runners/cve_probe.py`](conformance/runners/cve_probe.py))**: Runs **26 live raw-TCP CVE probes paired with 11 valid negative controls** (38 checks total, including split-TCP `\r` packet sends, 1.2 MiB early-`413` non-pooling verification, `200 OK` + `Upgrade` non-tunneling, Slowloris/keep-alive timeouts, and `X-Reproxy-File` Range checks) against the compiled binary in CI (`ci.yml`), releases (`release.yml`), and toolchain bumps (`blood-bump.yml`).
- **Weekly HTTP/1.1 CVE watch ([`.github/workflows/cve-watch.yml`](.github/workflows/cve-watch.yml), [`scripts/cve_watch.py`](scripts/cve_watch.py))**: Scheduled SHA-pinned GitHub Action querying the NVD 2.0 API for new `CWE-444` / HTTP/1.1 CVEs not yet in `security/cve-index.json` and opening/updating a triage issue.

## [0.2.3] — 2026-12-25

Availability & reliability patch release built and verified on **Blood `0.0.23`**.

### Security & Reliability
- **Do not blame or eject healthy backends on client disconnect (`pkg/proxy`, `pkg/engine`)**: Added `UpstreamPool.release_cancel` and split `close_slot` / `close_slot_with_err` so downstream client aborts, `101` tunnel closes, and proxy shutdowns release `active_conns` cleanly without incrementing `consecutive_failures` or tripping passive backend ejection (preventing flaky or hostile clients from causing `503` storms on healthy upstreams). Genuine mid-body upstream faults (malformed chunks, premature upstream EOF, upstream `recv` failure) continue to call `release_err`. Caught live while dogfooding `bloodwrk` and covered by new unit + deterministic E2E regression tests.

### Changed
- **Native `bloodwrk` benchmark harness (`bench/bench_proxy.py`)**: Replaced the inline C load generator with native [`bloodwrk`](https://github.com/mcroydon/bloodwrk) and counted non-2xx responses alongside transport errors in the `Err` column.
- **Lint hygiene (`app/main.blood`)**: Replaced `catch { _ => () }` with `?? 0u64` in `poke_wake` to keep workspace `blood lint` at zero findings.

## [0.2.2] — 2026-12-25

Performance release built and verified on **Blood `0.0.23`** (~60% higher single-worker HTTP/1.1 keep-alive RPS, **3.7× faster** large-body proxy relay at **5.9 GB/s**, **10.5 GB/s** `sendfile` reproxy, and cross-platform multi-worker balancing).

### Performance
- **Zero-churn `Poll` reactor & `Poll`-monitored `IdlePool` (`pkg/engine`)**: Tracked per-FD poll interest bitmasks (`c_interest`/`u_interest`), kept `client_fd` persistently `.Readable`, and registered upstream FDs once under persistent FD tokens so idle pooled sockets stay monitored in `Poll` with a 2-pass eviction loop — eliminating per-request `kevent`/`epoll_ctl` churn and `recv` probes on steady-state keep-alive hits. Gated `sweep_timeouts` (100 ms) and `drive_health_checks` (25 ms) and reused a single per-tick `Clock.now()`.
- **Zero-allocation HTTP/1.1 hot path & `O(H)` header hygiene (`pkg/h1`, `pkg/proxy`, `pkg/engine`)**: Added `parse_request_head_into` / `parse_response_head_into` writing into reusable `Engine.scratch_headers`, `Router.resolve_ref` + `write_rewritten_target` (2.9× faster route resolution), direct `c_rx → u_tx` zero-alloc request streaming with replayable `u_tx_sent` offset, cached per-connection `peer_ip_str`, precomputed `Via:` lines (`write_response_head_with_via`), `push_forwarded_header_line`, and single-pass `has_custom_connection` skipping `O(H²)` `is_nominated_by_connection` when no custom tokens exist.
- **256-byte RFC LUTs & length-dispatched header matching (`pkg/h1`)**: Replaced branch chains with `TCHAR_LUT`, `FVAL_LUT`, and `HOST_REG_LUT` (exhaustively verified over `0..256`), length-dispatched header classification in `parse_headers_into` and `hygiene.blood`, and added single-pass `has_via`, `has_reproxy`, and `range_span` flags.
- **Zero-copy body relay & larger I/O buffers (`pkg/engine`)**: Added direct `u_rx → client_fd` flush in `advance_resp_body` (guarded against over-reads past `Content-Length`), bounded 8-step `RelayRespBody` drain loops, `64 KiB` socket read chunks, `256 KiB` backpressure watermarks, and `256 KiB` `sendfile_step` chunks (**1.58 → 5.92 GB/s** normal relay, **7.33 → 10.58 GB/s** `X-Reproxy-File` `sendfile`).
- **Cross-platform multi-worker dispatch (`app`, `pkg/engine`)**: Replaced `SO_REUSEPORT`-only `--workers > 1` (which left secondary workers idle on macOS/Darwin) with a single-listener acceptor dispatching accepted client FDs round-robin over bounded `std.sync.Channel<i32>` + `std.sys.Unix.pair_nonblocking()` wakeups (`1024` listen backlog), working evenly across macOS, Linux, and BSD for both TCP and Unix domain listeners.

### Security
- Preserved `peer_ip_str` across keep-alive exchanges so `X-Forwarded-For`, `X-Forwarded-Proto`, and `Forwarded` remain accurate on reused connections (with E2E regression test).
- Bounded multi-worker handoff channels with non-blocking `try_send` and divided `limits.max_connections` across workers so global connection budgets hold under `--workers N`.
- Tightened `deadline_ms` to `header_timeout_ms` when pipelined partial request bytes are already buffered in `c_rx` on exchange completion, and explicitly deregistered pooled FDs via `IdlePool.evict_all` on config reloads and shutdown.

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
