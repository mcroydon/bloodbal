# Deliberately Not Supported (`bloodbal` Strict-on-Purpose Policy)

`bloodbal` is a strict RFC 9110 / RFC 9112 cleartext HTTP/1.1 reverse proxy. Many historical HTTP/1.1 vulnerabilities (request smuggling, keep-alive desynchronization, and parser amplification DoS) live in legacy or rarely used corners of the RFC grammar where two hops disagree on how to interpret ambiguous syntax.

This document records every HTTP/1.1 feature or legacy tolerance that `bloodbal` **intentionally refuses**, the exact status code returned, and the CVE classes that refusal eliminates.

> **Scope note:** `bloodbal` does **not** terminate TLS or ship cryptographic primitives. See [`SECURITY.md`](../SECURITY.md) for the trust boundary and deployment model, and [`security/CVE-MATRIX.md`](../security/CVE-MATRIX.md) for the live-verified CVE coverage ledger.

## Refused Wire Syntax & Framing

| Feature / Legacy Tolerance | RFC Reference | `bloodbal` Behavior | CVE Classes Mitigated |
|---|---|---|---|
| **Chunk extensions on client requests** (`5;ext=1\r\n`) | RFC 9112 §7.1.1 (permitted by grammar, unused by browsers/standard clients) | Refused with `400 Bad Request` (`Connection: close`). Upstream responses still permit bounded valid extensions (`max_chunk_ext_bytes = 1024`) within the aggregate framing budget. | `CVE-2025-55315` (Kestrel chunk-ext smuggling), `CVE-2024-22019` (Node.js chunk-ext exhaustion) |
| **Unbounded chunk framing overhead** (tiny 1-byte chunk floods / padded hex) | RFC 9112 §7.1 | Refused with `400 Bad Request` (`Connection: close`) once cumulative framing bytes (size lines, CRLFs, trailers) exceed `max_chunk_framing_bytes + (payload / 8)` (default base `65,536` bytes). | `CVE-2023-39326`, `CVE-2024-22019` |
| **Bare LF (`\n`) or bare CR (`\r`) line endings** | RFC 9112 §2.2 (MAY recognize bare LF) | Refused with `400 Bad Request` everywhere: start-line, headers, chunk-size lines, chunk-data terminators, and trailers — including across split TCP packets. | `CVE-2022-35256`, `CVE-2023-30589`, `CVE-2025-22871`, `CVE-2025-43859` |
| **Leading empty CRLF lines before request-line** | RFC 9112 §2.2 (SHOULD ignore at least one empty line) | Refused with `400 Bad Request` (`Connection: close`). | `CVE-2003-0132` |
| **Obsolete line folding (`obs-fold`)** | RFC 9112 §5.2 | Refused with `400 Bad Request` (`Connection: close`) in both requests and trailers. | `CVE-2022-32215` |
| **Simultaneous `Content-Length` + `Transfer-Encoding`** | RFC 9112 §6.3 | Refused with `400 Bad Request` (`Connection: close`) regardless of header order (`CL.TE` or `TE.CL`). | `CVE-2022-32213`, `CVE-2024-1135`, classic `CL.TE`/`TE.CL` smuggling |
| **Duplicate `Content-Length` headers** (even with identical values) | RFC 9112 §6.3 | Refused with `400 Bad Request` (`Connection: close`). Signed (`+5`, `-5`) and overflowing values are also refused. | `CVE-2022-24761` (framing ambiguity), duplicate-CL smuggling |
| **Non-`chunked`, stacked, duplicate, or HTTP/1.0 `Transfer-Encoding`** (`gzip, chunked`, `xchunked`, multiple `Transfer-Encoding` lines) | RFC 9112 §6.1 / §6.3 | Non-`chunked`, stacked, or duplicate TE refused with `501 Not Implemented`; HTTP/1.0 TE refused with `400 Bad Request` (`Connection: close`). | `CVE-2022-32213`, `CVE-2024-1135`, `TE.TE` obfuscation |
| **Whitespace before header colon** (`Header : value`) | RFC 9112 §5.1 | Refused with `400 Bad Request` (`Connection: close`). | Request-header smuggling |
| **Empty labels, userinfo, quotes, or whitespace in `Host`** (`a..b`, `.example.com`, `user@host`, `a"b`) | RFC 9110 §7.2 / RFC 3986 §3.2.2 | Refused with `400 Bad Request` (`Connection: close`). A single trailing FQDN root dot (`example.com.`) is allowed. | Host-routing & `Forwarded` header injection, `CVE-2022-24761` |
| **Missing `Host` or duplicate `Host` in HTTP/1.1, or `absolute-form` vs `Host` mismatch** | RFC 9112 §3.2 / §3.2.2 | Refused with `400 Bad Request` (`Connection: close`). | Host confusion / cache-poisoning routing |
| **Path traversal & encoded-separator ambiguity** (`/../`, `%2e%2e`, `%2f`, `%5c`, `\`, `%252e`, `#fragment`) | RFC 3986 / Reverse-proxy routing hygiene | Refused with `400 Bad Request` (`Connection: close`) before routing or `strip_prefix` evaluation. | Path-confusion & ACL bypass |
| **HTTP/2, HTTP/3, or HTTP/0.9** | RFC 9112 §2.3 | `HTTP/2.x`+ or invalid HTTP/x.y refused with `505 HTTP Version Not Supported` (or `400` if malformed). | Cleartext protocol-confusion attacks |

## Refused Connection, Upgrade, and Proxy Behaviors

| Behavior | RFC Reference | `bloodbal` Behavior | CVE Classes Mitigated |
|---|---|---|---|
| **HTTP pipelining with error recovery / keep-alive after error** | RFC 9112 §9.3.2 | Every `4xx`/`5xx` locally generated error response forces `Connection: close` and closes the client socket immediately. | `CVE-2025-55702`, `CVE-2022-22720`, `CVE-2023-46589` |
| **Pooling upstream sockets after early responses or trailing unread bytes** | RFC 9112 §9.6 | Upstream sockets are returned to `IdlePool` **only** when `resp_keep_alive` is true, `u_rx` has zero trailing bytes, **and** every byte of the request head and body (`u_tx` + disk spool) was transmitted. | `CVE-2022-22720`, `CVE-2024-24791`, `CVE-2025-31699` |
| **Tunneling on `200 OK` + `Upgrade` or unsolicited `101 Switching Protocols`** | RFC 9110 §7.8 | Blind upgrade splicing enters `.Tunnel` **only** when the client sent both `Connection: upgrade` and `Upgrade`, the entire request was transmitted, and the upstream answered `101 Switching Protocols` + `Upgrade`. Unsolicited `101` returns `502 Bad Gateway`; `200 OK` + `Upgrade` stays normal HTTP. | `CVE-2024-23326`, `CVE-2026-43974` |
| **Excessive `1xx` interim responses** (`100`/`102`/`103` flood) | RFC 9110 §15.2 | Capped at `MAX_INTERIM_RESPONSES` (8) per exchange; exceeding closes upstream and returns `502 Bad Gateway`. | `CVE-2008-2364` |
| **Unknown `Expect:` tokens** | RFC 9110 §10.1.1 | Only `Expect: 100-continue` (case-insensitive) on HTTP/1.1 is supported; any other token returns `417 Expectation Failed`. | `CVE-2024-24791` |
| **Forward proxy `CONNECT` & `TRACE` reflection** | RFC 9110 §9.3.6 / §9.3.8 | Refused with `405 Method Not Allowed` (`Allow: GET, HEAD, POST, PUT, DELETE, OPTIONS, PATCH`, `Connection: close`). | Open-proxy SSRF & Cross-Site Tracing |
| **Multi-range `Range:` headers on `X-Reproxy-File`** (`bytes=0-1,2-3,...`) | RFC 9110 §14.1.2 | Only a single byte range (`bytes=a-b`, `bytes=a-`, `bytes=-n`) is served as `206 Partial Content`; multi-range lists are ignored and served as a normal `200 OK` full file. Negative or overflowing ranges are rejected safely. | `CVE-2011-3192`, `CVE-2017-7529` |
| **Client-injected `X-Reproxy-*` / `X-Accel-Redirect` headers & untrusted `X-Reproxy-URL` targets** | Perlbal internal reproxy | Client-supplied reproxy headers are always stripped before forwarding upstream. Upstream `X-Reproxy-URL` requires explicit pool opt-in (`allow_reproxy = true`) + host/CIDR allowlist, blocks loopback, cloud metadata (`169.254.169.254`), userinfo, and excess hops, and never pools an upstream socket with unread trailing bytes. | Internal-redirect smuggling (`CVE-2019-20372`) & SSRF (`CWE-918`) |
| **Client-supplied `Connection:` stripping proxy-injected headers** | RFC 9110 §7.6.1 | `Connection`-nominated headers are scrubbed **only** from the incoming client header list before proxy-owned headers (`Via`, `Forwarded`, `X-Forwarded-*`) are appended. | Reverse-proxy hop-by-hop header-stripping bypass |
| **Unbounded slow headers across keep-alive requests** | Operational DoS hardening | Both the initial request and every subsequent keep-alive request enforce a hard, non-resetting `header_timeout_ms` deadline once header bytes start arriving, plus `keepalive_idle_timeout_ms` between requests. | `CVE-2018-12122`, `CVE-2019-5737`, `CVE-2020-8251` |
| **RFC 9111 HTTP caching & content transcoding (gzip/brotli)** | RFC 9111 | Intentionally out of scope; `bloodbal` relays bytes transparently without caching or decompressing entity bodies. | Cache poisoning & decompression bombs |
