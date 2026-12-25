# Security Policy & Threat Model

## Separation of Concerns

`bloodbal` is a **cleartext HTTP/1.1 reverse proxy**. It intentionally has **zero cryptography or TLS dependencies** (neither `std.crypto` nor `pkg/tls`), because Blood's pre-alpha cryptography and TLS implementations are unaudited and not for production use.

- **Out of scope:** Wire confidentiality, integrity, and peer authentication over untrusted networks. Always terminate TLS at an audited edge proxy (Hitch, Caddy, Envoy, HAProxy, Nginx, Cloudflare, AWS ALB) or run inside an encrypted mesh (WireGuard, Tailscale) / same-host Unix domain sockets.
- **In scope:** Everything that happens to HTTP/1.1 traffic *after* TLS termination—request smuggling, header injection/spoofing, hop-by-hop header stripping attacks, SSRF via internal reproxying, path traversal via file reproxying, Slowloris / memory exhaustion DoS, HashDoS, and runtime-trap resilience.

## Safe-by-Default Posture

1. **Loopback / Unix socket default:** Default bind address is `127.0.0.1` (or a `0o600` Unix socket via `std.sys.Unix.listen_with_mode`). Listening on non-loopback interfaces requires explicit configuration.
2. **Explicit `trusted_proxies`:** `Forwarded`, `X-Forwarded-*`, and HAProxy PROXY protocol v1/v2 headers are ignored/overwritten unless the peer belongs to a configured `trusted_proxies` CIDR list.
3. **Strict RFC 9112 parsing:** Ambiguous framing (`Transfer-Encoding` + `Content-Length`, duplicate `Content-Length`, unknown `Transfer-Encoding`, `obs-fold`, bare `\r`/`\n`, NUL/CTL bytes) is unconditionally rejected with `400 Bad Request` and connection close—never guessed or repaired.
4. **Hop-by-hop protection:** Client-supplied hop-by-hop headers (including headers nominated in `Connection:`) are stripped *before* proxy-injected headers are added, preventing clients from stripping internal auth headers via `Connection: X-Auth-User`.
5. **Reproxy containment:** Client-sent `X-Reproxy-*` and `X-Accel-*` headers are stripped on ingress; backend reproxy headers are stripped before sending responses to clients. `X-Reproxy-URL` requires explicit per-upstream opt-in (`allow_reproxy = true`), an allowlist of internal targets (blocking loopback/link-local/cloud metadata by default), and a strict hop cap. `X-Reproxy-File` / `X-Accel-Redirect` maps only through named internal mount roots with canonical path containment checks.

## Blood Pre-Alpha Hardening & Caveats

Blood itself is early pre-alpha (`0.0.22`) with known ownership-checker gaps and no backward compatibility before 1.0. To mitigate language-level risks:

- **Zero-trap discipline:** In Blood, a runtime trap (`bounds_check`, `integer_overflow`, invalid UTF-8 slice) terminates the entire server process (`exit 101`). All wire parsers use checked arithmetic, explicit bounds checks, raw `[u8]` slices, and fuzz testing (`blood test --fuzz`) asserting zero traps on arbitrary bytes. Run `bloodbal` under a process supervisor (`systemd`, `launchd`, container restart policy).
- **HashDoS defense:** Blood's prelude `Map`/`Set`/`OrderedMap` are unseeded. `bloodbal` never inserts untrusted client keys into `Map`; it uses bounded linear scans (headers), deterministic `pkg/trie` radix/CIDR tables, or `std.SecureMap`.
- **Compile-time capability isolation:** `pkg/h1` and `pkg/proxy` declare `caps: []`, zero `unsafe`, and zero FFI. `pkg/engine` declares only `caps: [.Clock, .Fs, .Net]` (no `.Process`, no `.Env`, no FFI). Only `app` requests `.Process` (solely for `std.sys.Signals.Live` `SIGINT`/`SIGTERM`/`SIGHUP`; zero child-process spawning) and `Ffi {}` (solely to wire `pkg/tui`/`pkg/terminal` for `--top`). See [ADR-0005](docs/decisions/ADR-0005-capability-containment.md).
- **Peer IP visibility caveat (`ADR-0006`):** Blood `0.0.22`'s `std.sys.Net` does not yet expose `getpeername()` (`peer_addr`) for TCP listeners. Unix socket peers receive real kernel `SO_PEERCRED`/`LOCAL_PEERCRED` credentials, and TCP peers behind `proxy_protocol = true` enforce `allow_cidrs`/`deny_cidrs` against the parsed PROXY protocol v1/v2 source IP. Direct non-PROXY-protocol TCP connections currently report a loopback placeholder (`LoopbackPeer`); do not rely on TCP `allow_cidrs`/`deny_cidrs` without `proxy_protocol = true` or a host firewall until upstream `std.sys.Net.peer_addr` lands.
