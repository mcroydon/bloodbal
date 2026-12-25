#!/usr/bin/env python3
"""
Black-box RFC 9110 / RFC 9112 wire conformance & request-smuggling probe runner
for the compiled `bloodbal` binary.

Inspired by MIT-licensed conformance suites (`http-arena/Http11Probe`,
`cispa/http-conformance`, `python-hyper/h11`, `nodejs/llhttp`, and
`PayloadsAllTheThings`). Licensed under MIT.
"""

import http.server
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time


class EchoHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        return

    def _handle(self):
        cl = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(cl) if cl > 0 else b""
        payload = (
            f"method={self.command} path={self.path} "
            f"via={self.headers.get('Via', '')} "
            f"xauth={self.headers.get('X-Auth-User', '')} "
            f"reproxy={self.headers.get('X-Reproxy-URL', '')} "
            f"len={len(body)}"
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "keep-alive")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    def do_GET(self):
        self._handle()

    def do_HEAD(self):
        self._handle()

    def do_POST(self):
        self._handle()

    def do_PUT(self):
        self._handle()

    def do_OPTIONS(self):
        self._handle()


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def raw_exchange(port: int, payload: bytes, timeout: float = 2.0) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as s:
        s.settimeout(timeout)
        try:
            s.sendall(payload)
        except (BrokenPipeError, ConnectionResetError):
            pass
        chunks = []
        while True:
            try:
                data = s.recv(4096)
            except (socket.timeout, ConnectionResetError):
                break
            if not data:
                break
            chunks.append(data)
        return b"".join(chunks)


def wait_port(port: int, timeout: float = 5.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"port {port} did not open within {timeout}s")


def main() -> int:
    binary = sys.argv[1] if len(sys.argv) > 1 else "./target/bloodbal"
    if not os.path.exists(binary):
        print(f"error: binary not found: {binary}", file=sys.stderr)
        return 2

    up_port = free_port()
    proxy_port = free_port()
    admin_port = free_port()

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", up_port), EchoHandler)
    up_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    up_thread.start()

    proc = subprocess.Popen(
        [
            binary,
            "--listen", f"127.0.0.1:{proxy_port}",
            "--upstream", f"127.0.0.1:{up_port}",
            "--admin", f"127.0.0.1:{admin_port}",
            "--drain-ms", "500",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    passed = 0
    failed = 0

    def check(name: str, ok: bool, detail: str = "") -> None:
        nonlocal passed, failed
        if ok:
            passed += 1
            print(f"  PASS  {name}")
        else:
            failed += 1
            print(f"  FAIL  {name}: {detail}")

    try:
        wait_port(proxy_port)
        wait_port(admin_port)

        # 1. Valid RFC 9112 requests
        r = raw_exchange(proxy_port, b"GET /hello HTTP/1.1\r\nHost: test.local\r\nConnection: close\r\n\r\n")
        check("RFC 9112 valid GET + Via", b"HTTP/1.1 200 OK" in r and b"via=1.1 bloodbal" in r, repr(r[:160]))

        r = raw_exchange(proxy_port, b"HEAD /hello HTTP/1.1\r\nHost: test.local\r\nConnection: close\r\n\r\n")
        head, _, body = r.partition(b"\r\n\r\n")
        check("RFC 9112 §6.3 HEAD bodyless response", b"HTTP/1.1 200 OK" in head and body == b"", repr(r[:160]))

        r = raw_exchange(proxy_port, b"GET / HTTP/1.0\r\n\r\n")
        check("RFC 9112 HTTP/1.0 without Host", b"HTTP/1.1 200 OK" in r, repr(r[:160]))

        r = raw_exchange(proxy_port, b"OPTIONS * HTTP/1.1\r\nHost: test.local\r\nConnection: close\r\n\r\n")
        check("RFC 9112 §3.2.4 OPTIONS asterisk-form", b"HTTP/1.1 200 OK" in r and b"path=*" in r, repr(r[:160]))

        r = raw_exchange(
            proxy_port,
            b"POST /chunk HTTP/1.1\r\nHost: test.local\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
        )
        check("RFC 9112 §7.1 chunked POST", b"HTTP/1.1 200 OK" in r and b"len=11" in r, repr(r[:160]))

        # 2. Strict RFC 9112 & Request Smuggling Rejections
        reject_cases = [
            ("RFC 9112 §2.1 bare LF line ending", b"GET / HTTP/1.1\nHost: a\n\n", b"400 Bad Request"),
            ("RFC 9112 §2.1 bare CR line ending", b"GET / HTTP/1.1\rHost: a\r\n\r\n", b"400 Bad Request"),
            ("RFC 9112 §3.2 missing Host in HTTP/1.1", b"GET / HTTP/1.1\r\n\r\n", b"400 Bad Request"),
            ("RFC 9112 §3.2 duplicate Host", b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", b"400 Bad Request"),
            ("RFC 9112 §3.2 Host with userinfo@", b"GET / HTTP/1.1\r\nHost: user@a\r\n\r\n", b"400 Bad Request"),
            ("RFC 9112 §5.1 space before colon", b"GET / HTTP/1.1\r\nHost : a\r\n\r\n", b"400 Bad Request"),
            ("RFC 9112 §5.2 obs-fold header", b"GET / HTTP/1.1\r\nHost: a\r\n folded: 1\r\n\r\n", b"400 Bad Request"),
            ("RFC 9112 §6.3 CL.TE smuggling", b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n", b"400 Bad Request"),
            ("RFC 9112 §6.3 TE.CL smuggling", b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n", b"400 Bad Request"),
            ("RFC 9112 §6.3 duplicate Content-Length", b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n", b"400 Bad Request"),
            ("RFC 9112 §6.3 signed Content-Length", b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: +5\r\n\r\n", b"400 Bad Request"),
            ("RFC 9112 §6.3 overflowing Content-Length", b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 99999999999999999999999\r\n\r\n", b"400 Bad Request"),
            ("RFC 9112 §6.3 obfuscated TE (xchunked)", b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: xchunked\r\n\r\n", b"501 Not Implemented"),
            ("RFC 9112 §6.3 stacked TE (gzip, chunked)", b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip, chunked\r\n\r\n", b"501 Not Implemented"),
            ("RFC 9112 §2.3 unsupported HTTP/2.0", b"GET / HTTP/2.0\r\nHost: a\r\n\r\n", b"505 HTTP Version Not Supported"),
            ("RFC 9110 §5.5 NUL byte in header value", b"GET / HTTP/1.1\r\nHost: a\r\nX-Nul: a\x00b\r\n\r\n", b"400 Bad Request"),
            ("Path traversal dot-dot rejection", b"GET /api/../etc/passwd HTTP/1.1\r\nHost: a\r\n\r\n", b"400 Bad Request"),
            ("Encoded path traversal %2e%2e rejection", b"GET /api/%2e%2e/secret HTTP/1.1\r\nHost: a\r\n\r\n", b"400 Bad Request"),
            ("Backslash traversal rejection", b"GET /api/a\\b HTTP/1.1\r\nHost: a\r\n\r\n", b"400 Bad Request"),
            ("Encoded slash %2f rejection", b"GET /api/%2fsecret HTTP/1.1\r\nHost: a\r\n\r\n", b"400 Bad Request"),
            ("Double-encoded dot %252e rejection", b"GET /api/%252e%252e/secret HTTP/1.1\r\nHost: a\r\n\r\n", b"400 Bad Request"),
            ("RFC 7239 Host quote injection rejection", b'GET / HTTP/1.1\r\nHost: a";for=127.0.0.1;x="b\r\n\r\n', b"400 Bad Request"),
            ("RFC 9110 §7.6.3 Via self-loop detection", b"GET / HTTP/1.1\r\nHost: a\r\nVia: 1.1 edge, 1.1 bloodbal\r\n\r\n", b"508 Loop Detected"),
            ("RFC 9110 §10.1.1 unknown Expect -> 417", b"POST / HTTP/1.1\r\nHost: a\r\nExpect: bogus\r\nContent-Length: 0\r\n\r\n", b"417 Expectation Failed"),
            ("RFC 9112 §6.1 HTTP/1.0 with Transfer-Encoding", b"POST / HTTP/1.0\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n", b"400 Bad Request"),
            ("RFC 9112 §3.2.2 absolute-form vs Host mismatch", b"GET http://evil.local/ HTTP/1.1\r\nHost: good.local\r\n\r\n", b"400 Bad Request"),
            ("RFC 9110 §9.3.6 CONNECT refused on reverse proxy", b"CONNECT upstream.local:443 HTTP/1.1\r\nHost: upstream.local:443\r\n\r\n", b"405 Method Not Allowed"),
            ("RFC 9110 §15.5.6 405 includes Allow header", b"CONNECT upstream.local:443 HTTP/1.1\r\nHost: upstream.local:443\r\n\r\n", b"Allow: GET"),
            ("RFC 9110 §7.6.2 OPTIONS Max-Forwards: 0 local reply", b"OPTIONS * HTTP/1.1\r\nHost: a\r\nMax-Forwards: 0\r\nConnection: close\r\n\r\n", b"Allow: GET"),
            ("RFC 9110 §7.6.2 TRACE Max-Forwards: 0 -> 405", b"TRACE / HTTP/1.1\r\nHost: a\r\nMax-Forwards: 0\r\nConnection: close\r\n\r\n", b"405 Method Not Allowed"),
            ("RFC 9112 §7.1.1 bare semicolon chunk-ext rejected", b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n2;\r\naa\r\n0\r\n\r\n", b"400 Bad Request"),
            ("RFC 9112 §3.2.1 fragment # in target rejected", b"GET /path#frag HTTP/1.1\r\nHost: a\r\n\r\n", b"400 Bad Request"),
            ("RFC 9112 §3 oversized 16KB+ URL -> 414 URI Too Long", b"GET /" + b"A" * 16500 + b" HTTP/1.1\r\nHost: a\r\n\r\n", b"414 URI Too Long"),
        ]
        for label, wire, expected in reject_cases:
            resp = raw_exchange(proxy_port, wire)
            check(label, expected in resp, repr(resp[:120]))

        # 3. Header hygiene: client reproxy & Connection-nominated header stripped
        r = raw_exchange(
            proxy_port,
            b"GET /hygiene HTTP/1.1\r\nHost: a\r\nConnection: close, X-Auth-User\r\nX-Auth-User: forged\r\nX-Reproxy-URL: http://169.254.169.254/\r\n\r\n",
        )
        check("RFC 9110 §7.6.1 hop-by-hop & reproxy scrub", b"xauth= reproxy= " in r, repr(r[:200]))

        # 4. Admin control plane, DNS rebinding / CSRF defense, & Prometheus metrics
        st = raw_exchange(admin_port, b"GET /status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        check("Admin GET /status JSON", b"200 OK" in st and b"\"engine\":\"bloodbal-poll-h1\"" in st, repr(st[:160]))
        mt = raw_exchange(admin_port, b"GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        check("Admin GET /metrics Prometheus", b"200 OK" in mt and b"bloodbal_requests_completed_total" in mt, repr(mt[:200]))
        rebind = raw_exchange(admin_port, b"GET /status HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n")
        check("Admin DNS rebinding rejected (403)", b"403 Forbidden" in rebind, repr(rebind[:160]))
        csrf = raw_exchange(admin_port, b"POST /reload HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        check("Admin POST without X-Bloodbal-Admin CSRF rejected (403)", b"403 Forbidden" in csrf, repr(csrf[:160]))

        # 5. Process survived every probe without trapping!
        check("Zero traps (process alive after all probes)", proc.poll() is None, f"rc={proc.returncode}")

    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
        httpd.shutdown()

    print(f"\nConformance summary: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
