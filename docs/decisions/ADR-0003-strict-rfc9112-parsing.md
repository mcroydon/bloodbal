# ADR-0003: Strict RFC 9112 Parsing (Reject Ambiguity, Never Guess)

- **Status:** Accepted
- **Date:** 2026-12-24

## Context

Most HTTP request smuggling vulnerabilities (`CL.TE`, `TE.CL`, `TE.TE`, desync) arise when a reverse proxy attempts to leniently "fix up" ambiguous messages differently from an upstream or downstream server.

## Decision

`pkg/h1` implements strict RFC 9112 parsing with zero lenient fallbacks:
- Require exact `CRLF` line endings; reject bare `\r` or bare `\n`.
- Reject `obs-fold` multiline headers and whitespace before `:` in header names.
- Reject any message carrying both `Transfer-Encoding` and `Content-Length`.
- Reject duplicate `Content-Length` headers and any non-ASCII-digit `Content-Length` value.
- Accept only exact `chunked` (ASCII case-insensitive) as `Transfer-Encoding`; reject unknown or stacked codings.
- Return `400 Bad Request` (or `413`/`414`/`431`/`501`/`505` as specified) and close the connection on any framing error.

## Consequences

- Maximizes security against parser-differential smuggling at the cost of rejecting broken non-RFC clients.
- Makes parser behavior crisp, small, and directly verifiable against RFC 9112 MUST/MUST NOT rules.
