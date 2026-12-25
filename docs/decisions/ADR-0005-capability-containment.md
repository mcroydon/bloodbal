# ADR-0005: Compile-Time Capability Containment (`caps`)

- **Status:** Accepted
- **Date:** 2026-12-24

## Context

Blood enforces OS capabilities at compile time through `package.blood` manifests (`caps: [...]`).

## Decision

- `pkg/h1`: `caps: []`, zero `unsafe`, zero FFI, zero external dependencies.
- `pkg/proxy`: `caps: []`, zero `unsafe`, zero FFI, only pure-Blood `caps: []` deps (`trie`, `toml`).
- `pkg/engine`: `caps: [.Clock, .Fs, .Net]`, zero `unsafe`, zero FFI (no `.Process`, no `.Env`, no TUI deps).
- `app`: `caps: [.Clock, .Env, .Fs, .Net, .Process, .Scheduler, .Stdio]` with `ffi: .Some { value: Ffi {} }`:
  - `.Process` is required solely by `std.sys.Signals.Live` for POSIX `SIGINT`/`SIGTERM` graceful draining and `SIGHUP` live config hot-reload; `bloodbal` never invokes `std.sys.Process.run` or spawns child processes.
  - `.Scheduler` is used only when `--workers N` (`N > 1`) spawns parallel `SO_REUSEPORT` reactor worker threads via `std.tasks.PoolTasks`.
  - `Ffi {}` and `allow_ffi: true` on `tui`/`terminal` (0 C sources, 0 linked C libraries) are strictly isolated to `app` solely to wire terminal raw-mode/termios syscalls for `bloodbal --top`; none of the library packages (`pkg/h1`, `pkg/proxy`, `pkg/engine`) touch FFI or TUI packages.

## Consequences

- Strong least-privilege guarantees verified by `blood check` on every build.
- Every core protocol and policy module is guaranteed deterministic and offline-testable without mocks or sockets.
