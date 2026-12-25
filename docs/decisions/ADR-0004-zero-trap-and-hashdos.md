# ADR-0004: Zero-Trap & HashDoS Discipline on Untrusted Inputs

- **Status:** Accepted
- **Date:** 2026-12-24

## Context

Two Blood runtime properties directly impact network server availability:
1. Any runtime trap (`bounds_check`, `integer_overflow`, `division_by_zero`, invalid UTF-8 string slice) exits the entire server process with code `101`, dropping all active connections.
2. Blood's prelude `Map`, `Set`, and `OrderedMap` use deterministic unseeded hashing and are vulnerable to HashDoS on attacker-controlled keys.

## Decision

- All wire parsers operate on raw `[u8]` slices with explicit length checks and overflow-safe checked arithmetic (`checked_add`, `checked_mul`, bounded hex/decimal accumulators).
- `pkg/h1` includes property and fuzz tests (`blood test --fuzz`) asserting zero runtime traps on arbitrary byte sequences.
- Untrusted client keys (headers, hostnames, IP counters) never use prelude `Map`/`Set`: headers use bounded linear arrays (`<= max_headers`), routing/CIDR tables use deterministic `pkg/trie` (`RadixMap`, `IpTable`), and dynamic untrusted lookup tables use `std.SecureMap`.

## Consequences

- Prevents remote single-packet crashes (traps) and O(n^2) hash-collision CPU exhaustion.
- Slightly more explicit bounds/overflow handling in parser code, rewarded with predictable tail latency.
