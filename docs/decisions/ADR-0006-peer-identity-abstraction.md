# ADR-0006: Peer Identity Abstraction (Working Around Missing `std.sys.Net.peer_addr`)

- **Status:** Accepted
- **Date:** 2026-12-24

## Context

In Blood `0.0.22`, `std.sys.Net.accept()` returns only `std.os.Fd` (without the peer `SocketAddr`), and `std.sys.Net` provides `local_port()` but not `peer_addr()` (`getpeername`). Meanwhile, `std.sys.Unix.peer(fd)` *does* expose peer UID/GID/PID for Unix domain sockets.

## Decision

Model `PeerIdentity` cleanly in `pkg/proxy` (covering TCP `IpAddr`, Unix `UnixPeer`, and HAProxy PROXY protocol v1/v2 client addresses) behind a small `PeerInfo` service interface:
- For `SimNet` tests: pure deterministic mock layer.
- For Unix sockets: use `std.sys.Unix.peer`.
- For TCP sockets: extract downstream client IP from PROXY protocol when enabled, and isolate any optional POSIX `getpeername` lookup in a tiny replaceable platform adapter until `std.sys.Net.peer_addr` lands in `std`.

## Consequences

- `pkg/proxy` and `pkg/h1` stay 100% pure Blood with zero FFI.
- When `std.sys.Net.peer_addr` is added upstream, only one adapter function changes.
