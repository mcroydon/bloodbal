#!/usr/bin/env python3
"""
Black-box HTTP/1.1 CVE wire verification runner and CVE-MATRIX generator for `bloodbal`.

Inspired by `davidfowl/wirelab`: every tracked CVE in `security/cve-index.json` is paired
with both a live wire attack probe AND a valid negative control against the compiled
`bloodbal` binary, ensuring strictness cannot pass by blindly rejecting valid traffic.

Usage:
  python3 conformance/runners/cve_probe.py ./target/bloodbal
  python3 conformance/runners/cve_probe.py ./target/bloodbal --write-matrix
  python3 conformance/runners/cve_probe.py ./target/bloodbal --check

Licensed under MIT.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import threading
import time
from typing import Callable


REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
INDEX_PATH = REPO_ROOT / "security" / "cve-index.json"
MATRIX_PATH = REPO_ROOT / "security" / "CVE-MATRIX.md"


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port: int, timeout: float = 5.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"port {port} did not open within {timeout}s")


def raw_exchange(port: int, payload: bytes, timeout: float = 2.0) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as s:
        s.settimeout(timeout)
        try:
            s.sendall(payload)
        except (BrokenPipeError, ConnectionResetError):
            pass
        chunks: list[bytes] = []
        while True:
            try:
                data = s.recv(4096)
            except (socket.timeout, ConnectionResetError):
                break
            if not data:
                break
            chunks.append(data)
        return b"".join(chunks)


def recv_http_response(sock: socket.socket, timeout: float = 2.0) -> tuple[bytes, bytes]:
    """Reads one HTTP/1.1 final response (skipping any 1xx interims) over an open socket."""
    sock.settimeout(timeout)
    buf = bytearray()

    def read_more() -> bool:
        try:
            data = sock.recv(4096)
        except (socket.timeout, ConnectionResetError):
            return False
        if not data:
            return False
        buf.extend(data)
        return True

    while True:
        while b"\r\n\r\n" not in buf:
            if not read_more():
                return bytes(buf), b""
        sep = buf.index(b"\r\n\r\n")
        head = bytes(buf[: sep + 4])
        del buf[: sep + 4]
        status_line = head.split(b"\r\n", 1)[0]
        parts = status_line.split(b" ", 2)
        code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
        if 100 <= code < 200 and code != 101:
            # Skip interim response and read next head
            continue
        cl = None
        is_chunked = False
        for line in head.split(b"\r\n")[1:]:
            if b":" in line:
                k, v = line.split(b":", 1)
                kl = k.strip().lower()
                vl = v.strip().lower()
                if kl == b"content-length":
                    cl = int(vl)
                elif kl == b"transfer-encoding" and b"chunked" in vl:
                    is_chunked = True
        if code == 101 or code in (204, 304):
            return head, bytes(buf)
        if cl is not None:
            while len(buf) < cl:
                if not read_more():
                    break
            body = bytes(buf[:cl])
            del buf[:cl]
            return head, body
        if is_chunked:
            while b"0\r\n\r\n" not in buf:
                if not read_more():
                    break
            return head, bytes(buf)
        while read_more():
            pass
        return head, bytes(buf)


class MockUpstream:
    """Raw TCP mock upstream supporting keep-alive IDs, early 413, 1xx floods, Upgrade, and Reproxy."""

    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.listen(64)
        self.sock.settimeout(0.2)
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._next_conn_id = 0
        self.seen_paths: list[str] = []
        self.early_413_conn_id: int = -1
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)

    def reset_seen(self) -> None:
        with self._lock:
            self.seen_paths.clear()

    def snapshot_paths(self) -> list[str]:
        with self._lock:
            return list(self.seen_paths)

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with self._lock:
                self._next_conn_id += 1
                cid = self._next_conn_id
            t = threading.Thread(target=self._handle_conn, args=(conn, cid), daemon=True)
            t.start()

    def _handle_conn(self, conn: socket.socket, cid: int) -> None:
        conn.settimeout(2.0)
        buf = bytearray()
        try:
            while not self._stop.is_set():
                while b"\r\n\r\n" not in buf:
                    try:
                        chunk = conn.recv(4096)
                    except (socket.timeout, OSError):
                        return
                    if not chunk:
                        return
                    buf.extend(chunk)
                sep = buf.index(b"\r\n\r\n")
                head_raw = bytes(buf[:sep])
                del buf[: sep + 4]
                lines = head_raw.split(b"\r\n")
                req_line = lines[0].decode("latin1", errors="replace")
                parts = req_line.split(" ")
                method = parts[0] if len(parts) >= 1 else "GET"
                path = parts[1] if len(parts) >= 2 else "/"
                hdrs: dict[str, str] = {}
                for ln in lines[1:]:
                    if b":" in ln:
                        k, v = ln.split(b":", 1)
                        hdrs[k.strip().lower().decode("latin1")] = v.strip().decode("latin1")

                with self._lock:
                    self.seen_paths.append(path)

                # Early 413 without draining the request body (CVE-2025-31699 / CVE-2022-22720)
                if path == "/early-413-keepalive":
                    with self._lock:
                        self.early_413_conn_id = cid
                    try:
                        conn.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
                    except OSError:
                        pass
                    conn.sendall(
                        b"HTTP/1.1 413 Payload Too Large\r\n"
                        b"Content-Length: 9\r\n"
                        b"Connection: keep-alive\r\n"
                        b"\r\n"
                        b"too large"
                    )
                    # Hold socket open briefly without reading body so SendUpstream sees early reply
                    # while body bytes remain unsent; bloodbal MUST close this socket instead of pooling.
                    time.sleep(0.5)
                    return

                # Drain request body (Content-Length or chunked) for normal paths
                body_len = 0
                if "content-length" in hdrs:
                    cl = int(hdrs["content-length"])
                    while len(buf) < cl:
                        chunk = conn.recv(65536)
                        if not chunk:
                            return
                        buf.extend(chunk)
                    body_len = cl
                    del buf[:cl]
                elif "chunked" in hdrs.get("transfer-encoding", "").lower():
                    while True:
                        while b"\r\n" not in buf:
                            chunk = conn.recv(4096)
                            if not chunk:
                                return
                            buf.extend(chunk)
                        nl = buf.index(b"\r\n")
                        sz = int(buf[:nl].split(b";", 1)[0].strip(), 16)
                        del buf[: nl + 2]
                        if sz == 0:
                            while b"\r\n" not in buf:
                                chunk = conn.recv(4096)
                                if not chunk:
                                    return
                                buf.extend(chunk)
                            del buf[: buf.index(b"\r\n") + 2]
                            break
                        while len(buf) < sz + 2:
                            chunk = conn.recv(65536)
                            if not chunk:
                                return
                            buf.extend(chunk)
                        body_len += sz
                        del buf[: sz + 2]

                if path == "/interim-ok":
                    conn.sendall(
                        b"HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\n"
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok"
                    )
                elif path == "/interim-flood":
                    for i in range(12):
                        try:
                            conn.sendall(f"HTTP/1.1 103 Early Hints\r\nLink: </{i}.css>\r\n\r\n".encode("ascii"))
                        except OSError:
                            return
                    return
                elif path == "/reproxy-file":
                    conn.sendall(
                        b"HTTP/1.1 200 OK\r\n"
                        b"X-Reproxy-File: /media/hello.txt\r\n"
                        b"Content-Length: 0\r\n"
                        b"Connection: keep-alive\r\n\r\n"
                    )
                elif path == "/upgrade-200":
                    conn.sendall(
                        b"HTTP/1.1 200 OK\r\n"
                        b"Connection: upgrade\r\n"
                        b"Upgrade: websocket\r\n"
                        b"Content-Length: 7\r\n\r\n"
                        b"not-101"
                    )
                elif path == "/upgrade-101":
                    conn.sendall(
                        b"HTTP/1.1 101 Switching Protocols\r\n"
                        b"Connection: Upgrade\r\n"
                        b"Upgrade: echo\r\n\r\n"
                    )
                    # Echo tunneled bytes once
                    try:
                        data = conn.recv(1024)
                        if data:
                            conn.sendall(b"ECHO:" + data)
                    except OSError:
                        pass
                    return
                elif path == "/bad-resp-chunk-ext":
                    ext = b"a" * 2048
                    conn.sendall(
                        b"HTTP/1.1 200 OK\r\n"
                        b"Transfer-Encoding: chunked\r\n"
                        b"Connection: close\r\n\r\n"
                        b"5;" + ext + b"\r\nhello\r\n0\r\n\r\n"
                    )
                    return
                else:
                    reproxy_in = hdrs.get("x-reproxy-file", "") + hdrs.get("x-reproxy-url", "")
                    body = f"conn={cid} method={method} path={path} len={body_len} reproxy={reproxy_in}".encode("utf-8")
                    conn.sendall(
                        f"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {len(body)}\r\nConnection: keep-alive\r\n\r\n".encode("ascii")
                        + body
                    )
        except OSError:
            return
        finally:
            try:
                conn.close()
            except OSError:
                pass


class ProbeContext:
    def __init__(self, proxy_port: int, upstream: MockUpstream) -> None:
        self.proxy_port = proxy_port
        self.upstream = upstream


ProbeFn = Callable[[ProbeContext], tuple[bool, str]]


# ---------------------------------------------------------------------------
# Negative Controls (valid sibling traffic that MUST succeed)
# ---------------------------------------------------------------------------

def ctrl_valid_get(ctx: ProbeContext) -> tuple[bool, str]:
    r = raw_exchange(ctx.proxy_port, b"GET /echo HTTP/1.1\r\nHost: test.local\r\nConnection: close\r\n\r\n")
    ok = b"HTTP/1.1 200 OK" in r and b"path=/echo" in r
    return ok, repr(r[:140])


def ctrl_single_103_interim(ctx: ProbeContext) -> tuple[bool, str]:
    r = raw_exchange(ctx.proxy_port, b"GET /interim-ok HTTP/1.1\r\nHost: test.local\r\nConnection: close\r\n\r\n")
    ok = b"103 Early Hints" in r and b"HTTP/1.1 200 OK" in r and r.endswith(b"\r\n\r\nok")
    return ok, repr(r[:180])


def ctrl_single_byte_range(ctx: ProbeContext) -> tuple[bool, str]:
    r = raw_exchange(
        ctx.proxy_port,
        b"GET /reproxy-file HTTP/1.1\r\nHost: test.local\r\nRange: bytes=0-4\r\nConnection: close\r\n\r\n",
    )
    ok = b"206 Partial Content" in r and b"Content-Range: bytes 0-4/20" in r and r.endswith(b"\r\n\r\n01234")
    return ok, repr(r[:180])


def ctrl_valid_reproxy_file(ctx: ProbeContext) -> tuple[bool, str]:
    r = raw_exchange(ctx.proxy_port, b"GET /reproxy-file HTTP/1.1\r\nHost: test.local\r\nConnection: close\r\n\r\n")
    ok = b"HTTP/1.1 200 OK" in r and r.endswith(b"\r\n\r\n0123456789abcdefghij")
    return ok, repr(r[:180])


def ctrl_keepalive_two_requests(ctx: ProbeContext) -> tuple[bool, str]:
    with socket.create_connection(("127.0.0.1", ctx.proxy_port), timeout=2.0) as s:
        s.sendall(b"GET /echo?r=1 HTTP/1.1\r\nHost: test.local\r\n\r\n")
        h1, b1 = recv_http_response(s)
        s.sendall(b"GET /echo?r=2 HTTP/1.1\r\nHost: test.local\r\nConnection: close\r\n\r\n")
        h2, b2 = recv_http_response(s)
    ok = b"200 OK" in h1 and b"path=/echo?r=1" in b1 and b"200 OK" in h2 and b"path=/echo?r=2" in b2
    return ok, f"r1={b1!r} r2={b2!r}"


def ctrl_fqdn_trailing_dot_host(ctx: ProbeContext) -> tuple[bool, str]:
    r = raw_exchange(ctx.proxy_port, b"GET /echo HTTP/1.1\r\nHost: example.com.\r\nConnection: close\r\n\r\n")
    ok = b"HTTP/1.1 200 OK" in r and b"path=/echo" in r
    return ok, repr(r[:140])


def ctrl_valid_chunked_post(ctx: ProbeContext) -> tuple[bool, str]:
    wire = (
        b"POST /echo HTTP/1.1\r\nHost: test.local\r\n"
        b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
        b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
    )
    r = raw_exchange(ctx.proxy_port, wire)
    ok = b"HTTP/1.1 200 OK" in r and b"len=11" in r
    return ok, repr(r[:140])


def ctrl_valid_chunked_with_trailer(ctx: ProbeContext) -> tuple[bool, str]:
    wire = (
        b"POST /echo HTTP/1.1\r\nHost: test.local\r\n"
        b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
        b"4\r\ntest\r\n0\r\nX-Checksum: ok\r\n\r\n"
    )
    r = raw_exchange(ctx.proxy_port, wire)
    ok = b"HTTP/1.1 200 OK" in r and b"len=4" in r
    return ok, repr(r[:140])


def ctrl_split_tcp_valid_crlf(ctx: ProbeContext) -> tuple[bool, str]:
    with socket.create_connection(("127.0.0.1", ctx.proxy_port), timeout=2.0) as s:
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.sendall(b"GET /echo HTTP/1.1\r")
        time.sleep(0.03)
        s.sendall(b"\nHost: test.local\r")
        time.sleep(0.03)
        s.sendall(b"\nConnection: close\r\n\r\n")
        h, b = recv_http_response(s)
    ok = b"200 OK" in h and b"path=/echo" in b
    return ok, f"h={h[:80]!r} b={b!r}"


def ctrl_valid_101_upgrade(ctx: ProbeContext) -> tuple[bool, str]:
    with socket.create_connection(("127.0.0.1", ctx.proxy_port), timeout=2.0) as s:
        s.sendall(
            b"GET /upgrade-101 HTTP/1.1\r\nHost: test.local\r\n"
            b"Connection: upgrade\r\nUpgrade: echo\r\n\r\n"
        )
        h, extra = recv_http_response(s)
        if b"101 Switching Protocols" not in h:
            return False, f"no 101: {h!r}"
        s.sendall(b"ping")
        s.settimeout(1.5)
        reply = extra + s.recv(1024)
    ok = b"ECHO:ping" in reply
    return ok, repr(reply)


def ctrl_valid_expect_100_continue(ctx: ProbeContext) -> tuple[bool, str]:
    with socket.create_connection(("127.0.0.1", ctx.proxy_port), timeout=2.0) as s:
        s.sendall(
            b"POST /echo HTTP/1.1\r\nHost: test.local\r\n"
            b"Expect: 100-continue\r\nContent-Length: 5\r\nConnection: close\r\n\r\n"
        )
        s.settimeout(1.5)
        interim = s.recv(1024)
        if b"100 Continue" not in interim:
            return False, f"expected 100 Continue, got {interim!r}"
        s.sendall(b"hello")
        h, b = recv_http_response(s)
    ok = b"200 OK" in h and b"len=5" in b
    return ok, f"h={h[:80]!r} b={b!r}"


# ---------------------------------------------------------------------------
# CVE Wire Probes (one per CVE in security/cve-index.json)
# ---------------------------------------------------------------------------

def cve_2003_0132_leading_crlf(ctx: ProbeContext) -> tuple[bool, str]:
    r = raw_exchange(ctx.proxy_port, b"\r\n\r\nGET /echo HTTP/1.1\r\nHost: test.local\r\n\r\n")
    return b"400 Bad Request" in r and b"Connection: close" in r, repr(r[:140])


def cve_2008_2364_interim_flood(ctx: ProbeContext) -> tuple[bool, str]:
    r = raw_exchange(ctx.proxy_port, b"GET /interim-flood HTTP/1.1\r\nHost: test.local\r\nConnection: close\r\n\r\n")
    return b"502 Bad Gateway" in r, repr(r[-160:])


def cve_2011_3192_multi_range(ctx: ProbeContext) -> tuple[bool, str]:
    r = raw_exchange(
        ctx.proxy_port,
        b"GET /reproxy-file HTTP/1.1\r\nHost: test.local\r\n"
        b"Range: bytes=0-0,1-1,2-2,0-5,0-10\r\nConnection: close\r\n\r\n",
    )
    ok = b"HTTP/1.1 200 OK" in r and b"206 Partial Content" not in r and r.endswith(b"\r\n\r\n0123456789abcdefghij")
    return ok, repr(r[:180])


def cve_2017_7529_range_overflow(ctx: ProbeContext) -> tuple[bool, str]:
    r1 = raw_exchange(
        ctx.proxy_port,
        b"GET /reproxy-file HTTP/1.1\r\nHost: test.local\r\n"
        b"Range: bytes=0-99999999999999999999999999\r\nConnection: close\r\n\r\n",
    )
    r2 = raw_exchange(
        ctx.proxy_port,
        b"GET /reproxy-file HTTP/1.1\r\nHost: test.local\r\n"
        b"Range: bytes=50-10\r\nConnection: close\r\n\r\n",
    )
    ok1 = b"HTTP/1.1 200 OK" in r1 or b"416 Range Not Satisfiable" in r1
    ok2 = b"HTTP/1.1 200 OK" in r2 or b"416 Range Not Satisfiable" in r2
    return ok1 and ok2, f"r1={r1[:80]!r} r2={r2[:80]!r}"


def cve_2018_12122_slowloris_head(ctx: ProbeContext) -> tuple[bool, str]:
    # Trickle 1 byte every 80ms across the 350ms fixed header_timeout_ms; server MUST close.
    with socket.create_connection(("127.0.0.1", ctx.proxy_port), timeout=2.0) as s:
        s.settimeout(0.1)
        s.sendall(b"GET /echo HTTP/1.1\r\nHost: test.local\r\nX-Slow: ")
        closed = False
        deadline = time.time() + 1.5
        while time.time() < deadline:
            time.sleep(0.08)
            try:
                s.sendall(b"a")
                data = s.recv(1024)
                if data == b"" or b"408" in data:
                    closed = True
                    break
            except socket.timeout:
                continue
            except (BrokenPipeError, ConnectionResetError):
                closed = True
                break
        if not closed:
            s.settimeout(0.5)
            try:
                data = s.recv(1024)
                closed = (data == b"") or (b"408" in data)
            except (socket.timeout, ConnectionResetError):
                closed = False
    return closed, f"closed={closed}"


def cve_2019_5737_oversized_and_stalled_head(ctx: ProbeContext) -> tuple[bool, str]:
    big_hdr = b"GET /echo HTTP/1.1\r\nHost: test.local\r\nX-Pad: " + b"A" * 17000 + b"\r\n\r\n"
    r = raw_exchange(ctx.proxy_port, big_hdr)
    ok = b"431 Request Header Fields Too Large" in r and b"Connection: close" in r
    return ok, repr(r[:140])


def cve_2019_20372_reproxy_boundary(ctx: ProbeContext) -> tuple[bool, str]:
    # Client attempts to spoof X-Reproxy-File on ingress; must be scrubbed before upstream.
    r = raw_exchange(
        ctx.proxy_port,
        b"GET /echo HTTP/1.1\r\nHost: test.local\r\n"
        b"X-Reproxy-File: /media/hello.txt\r\n"
        b"X-Reproxy-URL: http://169.254.169.254/latest\r\n"
        b"Connection: close\r\n\r\n",
    )
    ok = b"200 OK" in r and b"reproxy=" in r and b"reproxy=/media" not in r and b"169.254" not in r
    return ok, repr(r[:180])


def cve_2020_8251_keepalive_second_req_timeout(ctx: ProbeContext) -> tuple[bool, str]:
    # Complete request #1 over keep-alive, then stall mid-header on request #2; MUST time out quickly.
    with socket.create_connection(("127.0.0.1", ctx.proxy_port), timeout=2.0) as s:
        s.sendall(b"GET /echo HTTP/1.1\r\nHost: test.local\r\n\r\n")
        h1, b1 = recv_http_response(s)
        if b"200 OK" not in h1:
            return False, f"req1 failed: {h1!r}"
        s.sendall(b"GET /echo HTTP/1.1\r\nHost: ")
        s.settimeout(1.2)
        t0 = time.time()
        closed = False
        try:
            data = s.recv(1024)
            closed = (data == b"") or (b"408" in data)
        except ConnectionResetError:
            closed = True
        except socket.timeout:
            closed = False
        dt = time.time() - t0
    return closed and dt < 1.1, f"closed={closed} dt={dt:.2f}s"


def cve_2022_22720_early_error_no_reuse(ctx: ProbeContext) -> tuple[bool, str]:
    # Send an invalid framing request followed immediately by a pipelined request on the same socket.
    # Proxy MUST reply 400 + Connection: close and close socket without forwarding the second request.
    ctx.upstream.reset_seen()
    wire = (
        b"POST /smuggle-front HTTP/1.1\r\nHost: test.local\r\n"
        b"Content-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n"
        b"GET /smuggled-second HTTP/1.1\r\nHost: test.local\r\n\r\n"
    )
    r = raw_exchange(ctx.proxy_port, wire)
    seen = ctx.upstream.snapshot_paths()
    ok = b"400 Bad Request" in r and b"Connection: close" in r and "/smuggled-second" not in seen
    return ok, f"resp={r[:120]!r} seen={seen!r}"


def cve_2022_24761_ambiguous_host_and_cl(ctx: ProbeContext) -> tuple[bool, str]:
    r_dot = raw_exchange(ctx.proxy_port, b"GET /echo HTTP/1.1\r\nHost: a..b\r\n\r\n")
    r_lead = raw_exchange(ctx.proxy_port, b"GET /echo HTTP/1.1\r\nHost: .example.com\r\n\r\n")
    r_dupcl = raw_exchange(
        ctx.proxy_port,
        b"POST /echo HTTP/1.1\r\nHost: test.local\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello",
    )
    ok = b"400 Bad Request" in r_dot and b"400 Bad Request" in r_lead and b"400 Bad Request" in r_dupcl
    return ok, f"dot={r_dot[:40]!r} lead={r_lead[:40]!r} dupcl={r_dupcl[:40]!r}"


def cve_2022_32213_obfuscated_te(ctx: ProbeContext) -> tuple[bool, str]:
    r1 = raw_exchange(
        ctx.proxy_port,
        b"POST /echo HTTP/1.1\r\nHost: test.local\r\nTransfer-Encoding: xchunked\r\n\r\n0\r\n\r\n",
    )
    r2 = raw_exchange(
        ctx.proxy_port,
        b"POST /echo HTTP/1.1\r\nHost: test.local\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
    )
    ok = b"501 Not Implemented" in r1 and b"501 Not Implemented" in r2
    return ok, f"r1={r1[:60]!r} r2={r2[:60]!r}"


def cve_2022_32215_obs_fold(ctx: ProbeContext) -> tuple[bool, str]:
    r = raw_exchange(ctx.proxy_port, b"GET /echo HTTP/1.1\r\nHost: test.local\r\nX-A: 1\r\n folded\r\n\r\n")
    return b"400 Bad Request" in r and b"Connection: close" in r, repr(r[:140])


def cve_2022_35256_bare_cr(ctx: ProbeContext) -> tuple[bool, str]:
    r = raw_exchange(ctx.proxy_port, b"GET /echo HTTP/1.1\r\nHost: test.local\rX-Smuggle: 1\r\n\r\n")
    return b"400 Bad Request" in r and b"Connection: close" in r, repr(r[:140])


def cve_2023_30589_split_tcp_bare_cr(ctx: ProbeContext) -> tuple[bool, str]:
    # Deliver `\r` in TCP segment #1 and non-`\n` (`X`) in TCP segment #2.
    with socket.create_connection(("127.0.0.1", ctx.proxy_port), timeout=2.0) as s:
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.sendall(b"GET /echo HTTP/1.1\r\nHost: test.local\r")
        time.sleep(0.05)
        try:
            s.sendall(b"X-Smuggled: 1\r\n\r\n")
        except OSError:
            pass
        h, _ = recv_http_response(s)
    return b"400 Bad Request" in h and b"Connection: close" in h, repr(h[:140])


def cve_2023_39326_tiny_chunk_flood(ctx: ProbeContext) -> tuple[bool, str]:
    # 15,000 1-byte chunks -> 75,000 framing bytes (> 65,536 + 15,000/8 = 67,411) -> 400 Bad Request.
    chunks = b"1\r\na\r\n" * 15000 + b"0\r\n\r\n"
    wire = (
        b"POST /echo HTTP/1.1\r\nHost: test.local\r\n"
        b"Transfer-Encoding: chunked\r\n\r\n" + chunks
    )
    r = raw_exchange(ctx.proxy_port, wire, timeout=3.0)
    return b"400 Bad Request" in r and b"Connection: close" in r, repr(r[:140])


def cve_2023_46589_malformed_trailer_desync(ctx: ProbeContext) -> tuple[bool, str]:
    ctx.upstream.reset_seen()
    wire = (
        b"POST /echo HTTP/1.1\r\nHost: test.local\r\n"
        b"Transfer-Encoding: chunked\r\n\r\n"
        b"1\r\na\r\n0\r\nBad Trailer Line Without Colon\r\n\r\n"
        b"GET /smuggled-trailer HTTP/1.1\r\nHost: test.local\r\n\r\n"
    )
    r = raw_exchange(ctx.proxy_port, wire)
    seen = ctx.upstream.snapshot_paths()
    ok = b"400 Bad Request" in r and b"Connection: close" in r and "/smuggled-trailer" not in seen
    return ok, f"resp={r[:120]!r} seen={seen!r}"


def cve_2024_1135_duplicate_and_h10_te(ctx: ProbeContext) -> tuple[bool, str]:
    r1 = raw_exchange(
        ctx.proxy_port,
        b"POST /echo HTTP/1.1\r\nHost: test.local\r\n"
        b"Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
    )
    r2 = raw_exchange(
        ctx.proxy_port,
        b"POST /echo HTTP/1.0\r\nHost: test.local\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
    )
    return (
        b"501 Not Implemented" in r1
        and b"Connection: close" in r1
        and b"400 Bad Request" in r2
        and b"Connection: close" in r2
    ), f"r1={r1[:60]!r} r2={r2[:60]!r}"


def cve_2024_22019_chunk_ext_exhaustion(ctx: ProbeContext) -> tuple[bool, str]:
    # 1. Oversized client chunk extension -> 400 Bad Request
    r_req = raw_exchange(
        ctx.proxy_port,
        b"POST /echo HTTP/1.1\r\nHost: test.local\r\nTransfer-Encoding: chunked\r\n\r\n"
        b"1;" + b"x" * 2048 + b"\r\na\r\n0\r\n\r\n",
    )
    # 2. Oversized upstream response chunk extension -> aborted (must NOT emit full "hello" + clean 0\r\n\r\n)
    r_resp = raw_exchange(
        ctx.proxy_port,
        b"GET /bad-resp-chunk-ext HTTP/1.1\r\nHost: test.local\r\nConnection: close\r\n\r\n",
    )
    ok_req = b"400 Bad Request" in r_req
    ok_resp = b"hello" not in r_resp
    return ok_req and ok_resp, f"req={r_req[:60]!r} resp={r_resp[:120]!r}"


def cve_2024_23326_200_ok_with_upgrade(ctx: ProbeContext) -> tuple[bool, str]:
    # Client asks for Upgrade, upstream answers 200 OK + Upgrade.
    # Proxy MUST treat it as normal HTTP (not blind tunnel) so a 2nd HTTP request on the same socket works!
    with socket.create_connection(("127.0.0.1", ctx.proxy_port), timeout=2.0) as s:
        s.sendall(
            b"GET /upgrade-200 HTTP/1.1\r\nHost: test.local\r\n"
            b"Connection: upgrade\r\nUpgrade: websocket\r\n\r\n"
        )
        h1, b1 = recv_http_response(s)
        s.sendall(b"GET /echo HTTP/1.1\r\nHost: test.local\r\nConnection: close\r\n\r\n")
        h2, b2 = recv_http_response(s)
    ok = b"200 OK" in h1 and b1 == b"not-101" and b"200 OK" in h2 and b"path=/echo" in b2
    return ok, f"h1={h1[:60]!r} b1={b1!r} b2={b2!r}"


def cve_2024_24791_expect_and_early_reply(ctx: ProbeContext) -> tuple[bool, str]:
    r = raw_exchange(
        ctx.proxy_port,
        b"POST /echo HTTP/1.1\r\nHost: test.local\r\nExpect: bogus-100\r\nContent-Length: 4\r\n\r\ntest",
    )
    return b"417 Expectation Failed" in r and b"Connection: close" in r, repr(r[:140])


def cve_2025_22871_chunk_bare_lf(ctx: ProbeContext) -> tuple[bool, str]:
    wire = (
        b"POST /echo HTTP/1.1\r\nHost: test.local\r\n"
        b"Transfer-Encoding: chunked\r\n\r\n"
        b"5\nhello\r\n0\r\n\r\n"
    )
    r = raw_exchange(ctx.proxy_port, wire)
    return b"400 Bad Request" in r and b"Connection: close" in r, repr(r[:140])


def cve_2025_31699_early_upstream_response_no_pool(ctx: ProbeContext) -> tuple[bool, str]:
    # Send a 1.2 MiB POST (spooled & larger than socket send/recv buffer) to /early-413-keepalive.
    # Upstream replies 413 Keep-Alive immediately without draining the body.
    # Proxy MUST forward 413 AND NEVER pool that upstream socket for the subsequent GET /echo!
    body = b"B" * (1200 * 1024)
    head = (
        f"POST /early-413-keepalive HTTP/1.1\r\nHost: test.local\r\n"
        f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
    ).encode("ascii")
    r_early = raw_exchange(ctx.proxy_port, head + body, timeout=4.0)
    early_cid = ctx.upstream.early_413_conn_id

    r_next = raw_exchange(ctx.proxy_port, b"GET /echo HTTP/1.1\r\nHost: test.local\r\nConnection: close\r\n\r\n")
    ok_early = b"413 Payload Too Large" in r_early and b"too large" in r_early
    ok_next = b"200 OK" in r_next and b"path=/echo" in r_next
    reused_poisoned = f"conn={early_cid} ".encode("ascii") in r_next
    return ok_early and ok_next and not reused_poisoned, (
        f"early={r_early[:80]!r} early_cid={early_cid} next={r_next[-80:]!r}"
    )


def cve_2025_43859_chunk_bad_terminator(ctx: ProbeContext) -> tuple[bool, str]:
    ctx.upstream.reset_seen()
    wire = (
        b"POST /echo HTTP/1.1\r\nHost: test.local\r\n"
        b"Transfer-Encoding: chunked\r\n\r\n"
        b"5\r\nhelloXX0\r\n\r\n"
    )
    r = raw_exchange(ctx.proxy_port, wire)
    seen = ctx.upstream.snapshot_paths()
    ok = b"400 Bad Request" in r and b"Connection: close" in r and "/echo" not in seen
    return ok, f"resp={r[:120]!r} seen={seen!r}"


def cve_2025_55315_request_chunk_ext(ctx: ProbeContext) -> tuple[bool, str]:
    ctx.upstream.reset_seen()
    r1 = raw_exchange(
        ctx.proxy_port,
        b"POST /echo HTTP/1.1\r\nHost: test.local\r\n"
        b"Transfer-Encoding: chunked\r\n\r\n"
        b"5;ext=1\r\nhello\r\n0\r\n\r\n",
    )
    r2 = raw_exchange(
        ctx.proxy_port,
        b"POST /echo HTTP/1.1\r\nHost: test.local\r\n"
        b"Transfer-Encoding: chunked\r\n\r\n"
        b"5;\r\nhello\r\n0\r\n\r\n",
    )
    seen = ctx.upstream.snapshot_paths()
    ok = b"400 Bad Request" in r1 and b"400 Bad Request" in r2 and "/echo" not in seen
    return ok, f"r1={r1[:60]!r} r2={r2[:60]!r} seen={seen!r}"


def cve_2025_55702_error_closes_connection(ctx: ProbeContext) -> tuple[bool, str]:
    ctx.upstream.reset_seen()
    wire = (
        b"CONNECT upstream.local:443 HTTP/1.1\r\nHost: upstream.local:443\r\n\r\n"
        b"GET /after-405 HTTP/1.1\r\nHost: test.local\r\n\r\n"
    )
    r = raw_exchange(ctx.proxy_port, wire)
    seen = ctx.upstream.snapshot_paths()
    ok = b"405 Method Not Allowed" in r and b"Connection: close" in r and "/after-405" not in seen
    return ok, f"resp={r[:140]!r} seen={seen!r}"


def cve_2026_43974_unsolicited_101(ctx: ProbeContext) -> tuple[bool, str]:
    # Plain GET without Connection: upgrade / Upgrade; upstream replies 101 -> proxy MUST refuse with 502.
    r = raw_exchange(ctx.proxy_port, b"GET /upgrade-101 HTTP/1.1\r\nHost: test.local\r\nConnection: close\r\n\r\n")
    ok = b"502 Bad Gateway" in r and b"101 Switching Protocols" not in r
    return ok, repr(r[:140])


CONTROLS: dict[str, ProbeFn] = {
    "ctrl_valid_get": ctrl_valid_get,
    "ctrl_single_103_interim": ctrl_single_103_interim,
    "ctrl_single_byte_range": ctrl_single_byte_range,
    "ctrl_valid_reproxy_file": ctrl_valid_reproxy_file,
    "ctrl_keepalive_two_requests": ctrl_keepalive_two_requests,
    "ctrl_fqdn_trailing_dot_host": ctrl_fqdn_trailing_dot_host,
    "ctrl_valid_chunked_post": ctrl_valid_chunked_post,
    "ctrl_valid_chunked_with_trailer": ctrl_valid_chunked_with_trailer,
    "ctrl_split_tcp_valid_crlf": ctrl_split_tcp_valid_crlf,
    "ctrl_valid_101_upgrade": ctrl_valid_101_upgrade,
    "ctrl_valid_expect_100_continue": ctrl_valid_expect_100_continue,
}

PROBES: dict[str, ProbeFn] = {
    "cve_2003_0132_leading_crlf": cve_2003_0132_leading_crlf,
    "cve_2008_2364_interim_flood": cve_2008_2364_interim_flood,
    "cve_2011_3192_multi_range": cve_2011_3192_multi_range,
    "cve_2017_7529_range_overflow": cve_2017_7529_range_overflow,
    "cve_2018_12122_slowloris_head": cve_2018_12122_slowloris_head,
    "cve_2019_5737_oversized_and_stalled_head": cve_2019_5737_oversized_and_stalled_head,
    "cve_2019_20372_reproxy_boundary": cve_2019_20372_reproxy_boundary,
    "cve_2020_8251_keepalive_second_req_timeout": cve_2020_8251_keepalive_second_req_timeout,
    "cve_2022_22720_early_error_no_reuse": cve_2022_22720_early_error_no_reuse,
    "cve_2022_24761_ambiguous_host_and_cl": cve_2022_24761_ambiguous_host_and_cl,
    "cve_2022_32213_obfuscated_te": cve_2022_32213_obfuscated_te,
    "cve_2022_32215_obs_fold": cve_2022_32215_obs_fold,
    "cve_2022_35256_bare_cr": cve_2022_35256_bare_cr,
    "cve_2023_30589_split_tcp_bare_cr": cve_2023_30589_split_tcp_bare_cr,
    "cve_2023_39326_tiny_chunk_flood": cve_2023_39326_tiny_chunk_flood,
    "cve_2023_46589_malformed_trailer_desync": cve_2023_46589_malformed_trailer_desync,
    "cve_2024_1135_duplicate_and_h10_te": cve_2024_1135_duplicate_and_h10_te,
    "cve_2024_22019_chunk_ext_exhaustion": cve_2024_22019_chunk_ext_exhaustion,
    "cve_2024_23326_200_ok_with_upgrade": cve_2024_23326_200_ok_with_upgrade,
    "cve_2024_24791_expect_and_early_reply": cve_2024_24791_expect_and_early_reply,
    "cve_2025_22871_chunk_bare_lf": cve_2025_22871_chunk_bare_lf,
    "cve_2025_31699_early_upstream_response_no_pool": cve_2025_31699_early_upstream_response_no_pool,
    "cve_2025_43859_chunk_bad_terminator": cve_2025_43859_chunk_bad_terminator,
    "cve_2025_55315_request_chunk_ext": cve_2025_55315_request_chunk_ext,
    "cve_2025_55702_error_closes_connection": cve_2025_55702_error_closes_connection,
    "cve_2026_43974_unsolicited_101": cve_2026_43974_unsolicited_101,
}


def render_matrix(index: dict) -> str:
    cves = index["cves"]
    protected_count = sum(1 for c in cves if c["bloodbal_status"] == "protected")
    lines = [
        "# HTTP/1.1 & Reverse-Proxy CVE Verification Matrix",
        "",
        "<!-- AUTO-GENERATED by `conformance/runners/cve_probe.py --write-matrix` from `security/cve-index.json`. Do not edit by hand. -->",
        "",
        f"**Tracked CVEs:** {len(cves)} ({protected_count} protected, verified live in CI on Linux & macOS against compiled `bloodbal`)",
        "",
        f"> **Evidence boundary:** {index['evidence_disclaimer']}",
        "",
        "See [`docs/NOT-SUPPORTED.md`](../docs/NOT-SUPPORTED.md) for the full list of deliberately refused HTTP/1.1 features and [`security/cve-index.json`](cve-index.json) for the machine-readable ledger.",
        "",
        "| CVE | Historical Reference | Category | RFC | Status | `bloodbal` Policy | Wire Probe / Control |",
        "|---|---|---|---|---|---|---|",
    ]
    for c in cves:
        cid = c["id"]
        nvd_link = f"[{cid}](https://nvd.nist.gov/vuln/detail/{cid})"
        policy = c["bloodbal_policy"].replace("|", "\\|")
        probe_col = f"`{c['wire_probe']}` / `{c['negative_control']}`"
        lines.append(
            f"| {nvd_link} | {c['affected_reference']} | `{c['category']}` | {c['rfc']} | **{c['bloodbal_status']}** | {policy} | {probe_col} |"
        )
    lines.extend([
        "",
        "## Reproducing Locally",
        "",
        "```sh",
        "blood build bloodbal.main --opt 3 --lto thin -o target/bloodbal",
        "python3 conformance/runners/cve_probe.py ./target/bloodbal --check",
        "```",
        "",
        "To regenerate this file after editing `security/cve-index.json`:",
        "",
        "```sh",
        "python3 conformance/runners/cve_probe.py ./target/bloodbal --write-matrix",
        "```",
        "",
    ])
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description="Run black-box HTTP/1.1 CVE wire probes against bloodbal.")
    ap.add_argument("binary", nargs="?", default="./target/bloodbal", help="Path to compiled bloodbal binary")
    ap.add_argument("--write-matrix", action="store_true", help="Regenerate security/CVE-MATRIX.md after passing")
    ap.add_argument("--check", action="store_true", help="Fail if security/CVE-MATRIX.md is out of sync with security/cve-index.json")
    args = ap.parse_args()

    if not os.path.exists(args.binary):
        print(f"error: binary not found: {args.binary}", file=sys.stderr)
        return 2

    index = json.loads(INDEX_PATH.read_text(encoding="utf-8"))
    cves = index["cves"]

    # Validate ledger integrity: every referenced probe & negative control must exist.
    missing = []
    for c in cves:
        if c["wire_probe"] not in PROBES:
            missing.append(f"{c['id']}: missing wire_probe {c['wire_probe']}")
        if c["negative_control"] not in CONTROLS:
            missing.append(f"{c['id']}: missing negative_control {c['negative_control']}")
    if missing:
        for m in missing:
            print(f"error: {m}", file=sys.stderr)
        return 2

    upstream = MockUpstream()
    upstream.start()
    proxy_port = free_port()
    admin_port = free_port()

    passed = 0
    failed = 0

    def record(label: str, ok: bool, detail: str) -> None:
        nonlocal passed, failed
        if ok:
            passed += 1
            print(f"  PASS  {label}")
        else:
            failed += 1
            print(f"  FAIL  {label}: {detail}")

    with tempfile.TemporaryDirectory(prefix="bloodbal-cve-probe-") as tmp:
        mount_dir = pathlib.Path(tmp) / "media"
        mount_dir.mkdir(parents=True, exist_ok=True)
        (mount_dir / "hello.txt").write_bytes(b"0123456789abcdefghij")

        cfg_path = pathlib.Path(tmp) / "cve_probe.toml"
        cfg_path.write_text(
            f'listen = "127.0.0.1:{proxy_port}"\n'
            f'admin = "127.0.0.1:{admin_port}"\n'
            f'pseudonym = "bloodbal"\n\n'
            f'[[pools]]\n'
            f'name = "up"\n'
            f'allow_reproxy = true\n'
            f'max_failures = 100\n'
            f'backends = ["127.0.0.1:{upstream.port}"]\n\n'
            f'[[routes]]\n'
            f'host = ""\n'
            f'path_prefix = "/"\n'
            f'pool = "up"\n\n'
            f'[[reproxy.mounts]]\n'
            f'prefix = "/media/"\n'
            f'root_dir = "{mount_dir.as_posix()}"\n\n'
            f'[limits]\n'
            f'max_body_bytes = 4194304\n'
            f'header_timeout_ms = 350\n'
            f'body_timeout_ms = 5000\n'
            f'idle_timeout_ms = 2000\n'
            f'upstream_connect_timeout_ms = 2000\n'
            f'upstream_header_timeout_ms = 5000\n',
            encoding="utf-8",
        )

        proc = subprocess.Popen(
            [args.binary, "--config", str(cfg_path), "--drain-ms", "200"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

        try:
            wait_port(proxy_port)
            wait_port(admin_port)
            ctx = ProbeContext(proxy_port, upstream)

            print("Running negative controls (valid HTTP/1.1 traffic MUST pass):")
            control_names = sorted({c["negative_control"] for c in cves})
            for cname in control_names:
                ok, detail = CONTROLS[cname](ctx)
                record(f"CONTROL {cname}", ok, detail)

            print("\nRunning CVE wire probes:")
            for c in cves:
                pname = c["wire_probe"]
                ok, detail = PROBES[pname](ctx)
                record(f"{c['id']} ({pname})", ok, detail)

            record("PROCESS alive (zero traps across all CVE probes)", proc.poll() is None, f"rc={proc.returncode}")

        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
            upstream.stop()

    print(f"\nCVE probe summary: {passed} passed, {failed} failed ({len(cves)} CVEs + {len(control_names)} negative controls)")
    if failed > 0:
        return 1

    rendered = render_matrix(index)
    if args.write_matrix:
        MATRIX_PATH.write_text(rendered, encoding="utf-8")
        print(f"Wrote {MATRIX_PATH}")
    elif args.check:
        if not MATRIX_PATH.exists() or MATRIX_PATH.read_text(encoding="utf-8") != rendered:
            print(
                f"error: {MATRIX_PATH} is out of sync with {INDEX_PATH}; "
                "run `python3 conformance/runners/cve_probe.py ./target/bloodbal --write-matrix`",
                file=sys.stderr,
            )
            return 1
        print(f"Verified {MATRIX_PATH} is in sync with {INDEX_PATH}.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
