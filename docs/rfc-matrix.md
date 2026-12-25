# RFC 9110 / RFC 9112 Traceability Matrix

Tracking `bloodbal`'s conformance to **RFC 9110** (HTTP Semantics) and **RFC 9112** (HTTP/1.1 Message Syntax & Routing).

| Spec Ref | Requirement | bloodbal Behavior | Package / Module | Status |
|---|---|---|---|---|
| RFC 9112 §2.1 | Message format (`start-line CRLF *(field-line CRLF) CRLF [body]`) | Strict CRLF required; bare `\r` or bare `\n` rejected (`400`) | `pkg/h1/parse.blood` | Implemented & Tested |
| RFC 9112 §2.2 | Reject empty line(s) > 1 or non-CRLF before start-line | Strict: reject leading garbage; zero tolerance for bare LF | `pkg/h1/parse.blood` | Implemented & Tested |
| RFC 9112 §3.1 | `request-line = method SP request-target SP HTTP-version` | Exact single SP delimiters; method is non-empty `tchar+`; reject extra spaces/tabs | `pkg/h1/parse.blood` | Implemented & Tested |
| RFC 9112 §3.2 | `request-target` forms (`origin-form`, `absolute-form`, `asterisk-form`) | Validate VCHAR-only target; validate `absolute-form` authority & reject `Host` mismatch (`400`); preserve `OPTIONS *`; refuse `CONNECT` (`405`) | `pkg/h1/parse.blood` + `pkg/engine/reactor.blood` | Implemented & Black-Box Tested |
| RFC 9112 §2.3 | `HTTP-version = "HTTP/" DIGIT "." DIGIT` | Accept `HTTP/1.1` and `HTTP/1.0`; reject `HTTP/0.x`, `HTTP/2+`, malformed versions (`505`/`400`) | `pkg/h1/parse.blood` | Implemented & Tested |
| RFC 9112 §3.2 / 9110 §7.2 | Mandatory single `Host` header in HTTP/1.1 | Reject missing or duplicate `Host` in HTTP/1.1 (`400`); adopt URI authority on `HTTP/1.0` `absolute-form` | `pkg/h1/parse.blood` | Implemented & Tested |
| RFC 9112 §5.1 | No whitespace between `field-name` and `:` | Reject space/tab before `:` (`400`) | `pkg/h1/parse.blood` | Implemented & Tested |
| RFC 9112 §5.2 | Obsolete line folding (`obs-fold`) | Unconditionally reject lines starting with SP/HTAB (`400`) | `pkg/h1/parse.blood` | Implemented & Tested |
| RFC 9110 §5.5 | Field values (trim OWS; forbid NUL/CR/LF/CTL) | Trim leading/trailing SP/HTAB; reject NUL, bare CR/LF, CTL except HTAB | `pkg/h1/parse.blood` | Implemented & Tested |
| RFC 9112 §6.1 / §6.3 | Reject `Transfer-Encoding` + `Content-Length` and `HTTP/1.0` `Transfer-Encoding` | Reject conflicting framing or `HTTP/1.0` `TE` with `400 Bad Request` and close connection | `pkg/h1/parse.blood` | Implemented & Black-Box Tested |
| RFC 9112 §6.3 | Multiple/conflicting `Content-Length` | Reject multiple `Content-Length` headers (`400`) and non-digit values | `pkg/h1/parse.blood` | Implemented & Tested |
| RFC 9112 §6.3 | `Transfer-Encoding` parsing | Accept only exact `chunked` (case-insensitive) as sole/final coding; reject unknown/stacked (`501`/`400`) | `pkg/h1/parse.blood` | Implemented & Tested |
| RFC 9112 §6.3 | Bodyless responses (`1xx`, `204`, `304`, response to `HEAD`) | Enforce zero-length body regardless of `CL`/`TE` headers | `pkg/h1/parse.blood` | Implemented & Tested |
| RFC 9110 §15.2 | Interim `1xx` responses (`100`, `102`, `103 Early Hints`) | Forward interim `1xx` heads to `HTTP/1.1` clients, drop for `HTTP/1.0`, cap at 8 per exchange, and continue reading final response | `pkg/engine/reactor.blood` | Implemented & End-to-End Tested |
| RFC 9112 §7.1 | Chunked transfer coding (`chunk-size`, `chunk-ext`, `CRLF`, trailers) | Checked hex u64 size (no overflow/sign/spaces), bounded chunk-ext, strict CRLF, trailer syntax validated (trailers stripped on relay) | `pkg/h1/chunked.blood` | Implemented & Tested |
| RFC 9110 §7.6.1 | `Connection` & hop-by-hop header stripping | Strip RFC hop-by-hop + `Connection:` tokens *before* adding proxy headers | `pkg/h1/hygiene.blood` | Implemented & Tested |
| RFC 9110 §7.6.2 | `Max-Forwards` for `OPTIONS` and `TRACE` | Answer locally at `0` (`200 Allow` for `OPTIONS`, `405` for `TRACE`); decrement by 1 when forwarding; reject non-integer (`400`) | `pkg/engine/reactor.blood` | Implemented & End-to-End Tested |
| RFC 9110 §7.6.3 | `Via` header & loop detection | Append proxy hop token; reject forwarding loops containing own pseudonym (`508 Loop Detected`) | `pkg/h1/hygiene.blood` + `pkg/engine/reactor.blood` | Implemented & Black-Box Tested |
| RFC 7239 | `Forwarded` & `X-Forwarded-*` headers | Append/overwrite strictly based on `trusted_proxies` (`PeerPolicy`) | `pkg/h1/hygiene.blood` + `pkg/proxy/router.blood` | Implemented & Tested |
| RFC 9112 §9.3 | Persistence (`HTTP/1.1` keep-alive, `HTTP/1.0` close) | Compute keep-alive accurately from version + `Connection` header | `pkg/h1/parse.blood` | Implemented & Tested |
| RFC 9110 §9.2.2 | Safe & idempotent retry rules | Retry `ConnectFailed`/`ConnectTimeout`/`StaleConnection` per idempotency rules | `pkg/proxy/pool.blood` | Implemented & Tested |
| RFC 9110 §9.3.6 | `CONNECT` tunneling | Explicitly refused on reverse proxy with `405 Method Not Allowed` | `pkg/engine/reactor.blood` | Implemented & Black-Box Tested |
| RFC 9110 §10.1.1 | `Expect` (`100-continue` & unknown expectations) | Emit `100 Continue` for `HTTP/1.1` `100-continue` after head/size validation; reject unknown expectations with `417 Expectation Failed` | `pkg/h1/parse.blood` + `pkg/engine/reactor.blood` | Implemented & Black-Box Tested |
| RFC 9110 §7.8 | `101 Switching Protocols` (`Upgrade`) | Blind bidirectional byte splice without crypto | `pkg/engine/reactor.blood` | Implemented & End-to-End Tested |
| RFC 9110 §14 | `Range` / `206 Partial Content` / `416` | Single byte-range parsing + zero-copy `sendfile` on `X-Reproxy-File` (multi-range falls back to `200 OK` per §14.1.2) | `pkg/proxy/reproxy.blood` + `pkg/engine/reproxy_io.blood` | Implemented & End-to-End Tested |
| RFC 9111 | HTTP Caching | Intentionally out of scope (`bloodbal` is a non-caching reverse proxy/reproxy) | — | Out of Scope |

## External Conformance Suites (MIT / BSD Attribution)

- `python-hyper/h11` (MIT) — sans-I/O HTTP/1.1 state machine vectors
- `nodejs/llhttp` (MIT) — strict/lenient wire framing & chunked edge cases
- `seanmonstar/httparse` (MIT/Apache-2.0) & `h2o/picohttpparser` (MIT) — boundary & partial-read vectors
- `swisskyrepo/PayloadsAllTheThings` & `payload-box/http-request-smuggling-payloads` (MIT) — request smuggling rejection corpus
- `http-arena/Http11Probe` (MIT) & `cispa/http-conformance` (MIT) — live TCP binary conformance probes (Phase 4)
- `nginx/nginx-tests` (BSD-2-Clause) & Go `net/http/httputil` (BSD-3-Clause) — reverse-proxy integration scenarios (Phase 3–4)
- `pires/go-proxyproto` (MIT) — HAProxy PROXY protocol v1/v2 wire vectors (Phase 2)
