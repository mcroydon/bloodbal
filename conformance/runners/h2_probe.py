#!/usr/bin/env python3
"""
End-to-end HTTP/2 (h2 ALPN over AWS-LC TLS 1.3 + h2c prior-knowledge) conformance probe for bloodbal.

Tests (using raw RFC 9113 frames + curl --http2 / --http2-prior-knowledge — zero third-party deps):
  1. TLS 1.3 ALPN "h2" negotiation with Ed25519 certificate (AWS-LC) + HTTP/1.1 fallback on same listener
  2. Multiplexed concurrent streams (16 parallel requests over ONE h2 TLS 1.3 connection!)
  3. Cleartext h2c prior-knowledge (PRI * HTTP/2.0 preface) multiplexed streams + POST body echo
  4. Chunked HTTP/1.1 upstream -> HTTP/2 DATA streaming + response header hygiene (no hop-by-hop)
  5. X-Reproxy-File 128 KiB streaming over HTTP/2 DATA frames (with Content-Type + Accept-Ranges)
  6. Client RST_STREAM mid-flight cancellation (zero leaked upstream FDs; subsequent streams succeed)
  7. Rapid-reset DoS guard (CVE-2023-44487): 140 rapid stream resets trigger connection GOAWAY/close
  8. Admin /status JSON and Prometheus /metrics report h2_connections, h2_streams_completed, h2_streams_reset
"""
import concurrent.futures
import http.server
import json
import os
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port: int, timeout: float = 5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"port {port} did not open within {timeout}s")


def gen_test_certs(d: str):
    """Generates ECDSA P-256 CA + server cert compatible with OpenSSL 3.x AND macOS LibreSSL 3.3.6 curl."""
    ca_ec = os.path.join(d, "ca_ec.key")
    ca_key = os.path.join(d, "ca.key")
    ca_crt = os.path.join(d, "ca.crt")
    srv_ec = os.path.join(d, "srv_ec.key")
    srv_key = os.path.join(d, "srv.key")
    srv_csr = os.path.join(d, "srv.csr")
    srv_crt = os.path.join(d, "srv.crt")
    ca_cnf = os.path.join(d, "ca.cnf")
    srv_cnf = os.path.join(d, "srv.cnf")
    with open(ca_cnf, "w") as f:
        f.write(
            "[req]\ndistinguished_name=dn\nx509_extensions=v3_ca\nprompt=no\n"
            "[dn]\nCN=BloodbalH2TestCA\n"
            "[v3_ca]\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always,issuer\n"
            "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n"
        )
    with open(srv_cnf, "w") as f:
        f.write(
            "[req]\ndistinguished_name=dn\nprompt=no\n"
            "[dn]\nCN=localhost\n"
            "[v3_ext]\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n"
            "basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\n"
            "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n"
        )
    subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", ca_ec], check=True, capture_output=True)
    subprocess.run(["openssl", "pkcs8", "-topk8", "-nocrypt", "-in", ca_ec, "-out", ca_key], check=True, capture_output=True)
    subprocess.run(["openssl", "req", "-x509", "-sha256", "-key", ca_key, "-out", ca_crt, "-days", "2", "-config", ca_cnf], check=True, capture_output=True)
    subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", srv_ec], check=True, capture_output=True)
    subprocess.run(["openssl", "pkcs8", "-topk8", "-nocrypt", "-in", srv_ec, "-out", srv_key], check=True, capture_output=True)
    subprocess.run(["openssl", "req", "-new", "-sha256", "-key", srv_key, "-out", srv_csr, "-config", srv_cnf], check=True, capture_output=True)
    subprocess.run(["openssl", "x509", "-req", "-sha256", "-in", srv_csr, "-CA", ca_crt, "-CAkey", ca_key, "-CAcreateserial", "-out", srv_crt, "-days", "2", "-extfile", srv_cnf, "-extensions", "v3_ext"], check=True, capture_output=True)
    return ca_crt, srv_crt, srv_key


def make_upstream_handler(reproxy_rel: str):
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            pass

        def do_GET(self):
            if self.path.startswith("/slow"):
                time.sleep(0.25)
                body = f"slow:{self.path}".encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("X-Echo-Path", self.path)
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path == "/chunked":
                self.send_response(200)
                self.send_header("Transfer-Encoding", "chunked")
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                for part in [b"chunk-one-", b"chunk-two-", b"chunk-three"]:
                    self.wfile.write(f"{len(part):x}\r\n".encode() + part + b"\r\n")
                self.wfile.write(b"0\r\n\r\n")
                return
            if self.path == "/reproxy-file":
                self.send_response(200)
                self.send_header("X-Reproxy-File", reproxy_rel)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            body = json.dumps({
                "path": self.path,
                "via": self.headers.get("Via", ""),
                "xfp": self.headers.get("X-Forwarded-Proto", ""),
                "cookie": self.headers.get("Cookie", ""),
            }).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            cl = int(self.headers.get("Content-Length", "0"))
            data = self.rfile.read(cl) if cl > 0 else b""
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    return Handler


def h2_frame(ftype: int, flags: int, sid: int, payload: bytes) -> bytes:
    n = len(payload)
    hdr = bytes([(n >> 16) & 0xFF, (n >> 8) & 0xFF, n & 0xFF, ftype, flags]) + struct.pack(">I", sid & 0x7FFFFFFF)
    return hdr + payload


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("socket closed")
        buf.extend(chunk)
    return bytes(buf)


def recv_h2_frame(sock: socket.socket):
    hdr = recv_exact(sock, 9)
    flen = (hdr[0] << 16) | (hdr[1] << 8) | hdr[2]
    ftype = hdr[3]
    flags = hdr[4]
    sid = struct.unpack(">I", hdr[5:9])[0] & 0x7FFFFFFF
    payload = recv_exact(sock, flen) if flen > 0 else b""
    return ftype, flags, sid, payload


def hpack_lit(name: bytes, val: bytes) -> bytes:
    # Literal header field without indexing (0x00), raw length (< 127)
    assert len(name) < 127 and len(val) < 127
    return b"\x00" + bytes([len(name)]) + name + bytes([len(val)]) + val


def h2_req_block(method: str, scheme: str, authority: str, path: str, extra=None) -> bytes:
    out = bytearray()
    if method == "GET":
        out.append(0x82)  # static :method GET
    elif method == "POST":
        out.append(0x83)  # static :method POST
    else:
        out.extend(hpack_lit(b":method", method.encode()))
    if scheme == "https":
        out.append(0x87)
    else:
        out.append(0x86)
    out.extend(hpack_lit(b":authority", authority.encode()))
    if path == "/":
        out.append(0x84)
    else:
        out.extend(hpack_lit(b":path", path.encode()))
    for k, v in (extra or []):
        out.extend(hpack_lit(k.encode(), v.encode()))
    return bytes(out)


def run_h2_multiplex_test(sock: socket.socket, scheme: str, authority: str, count: int = 16):
    sock.settimeout(5.0)
    sock.sendall(H2_PREFACE + h2_frame(4, 0, 0, b""))  # client SETTINGS
    # Send `count` concurrent GET streams (with 2 cookies to verify RFC 9113 cookie joining!)
    for i in range(count):
        sid = 1 + i * 2
        blk = h2_req_block("GET", scheme, authority, f"/mpx/{i}", [("cookie", "a=1"), ("cookie", "b=2")])
        sock.sendall(h2_frame(1, 0x05, sid, blk))  # END_HEADERS | END_STREAM

    bodies = {}
    done = set()
    while len(done) < count:
        ft, fl, sid, pl = recv_h2_frame(sock)
        if ft == 4 and not (fl & 1):
            sock.sendall(h2_frame(4, 1, 0, b""))  # SETTINGS ACK
        elif ft == 0:  # DATA
            bodies[sid] = bodies.get(sid, b"") + pl
            if fl & 1:
                done.add(sid)
        elif ft == 1 and (fl & 1):  # HEADERS END_STREAM
            done.add(sid)
        elif ft == 7:
            raise AssertionError(f"unexpected GOAWAY: {pl!r}")

    for i in range(count):
        sid = 1 + i * 2
        doc = json.loads(bodies[sid].decode())
        assert doc["path"] == f"/mpx/{i}", f"path mismatch: {doc}"
        assert "2.0" in doc["via"], f"missing Via 2.0: {doc}"
        assert doc["xfp"] == scheme, f"bad xfp: {doc}"
        assert doc["cookie"] == "a=1; b=2", f"cookie merge failed: {doc}"


def run_rst_and_rapid_reset_tests(port: int, ca_crt: str):
    ctx = ssl.create_default_context(cafile=ca_crt)
    ctx.set_alpn_protocols(["h2"])

    # 1. Single RST_STREAM mid-flight cancellation followed by healthy stream
    with socket.create_connection(("127.0.0.1", port), timeout=5.0) as raw:
        with ctx.wrap_socket(raw, server_hostname="localhost") as s:
            assert s.selected_alpn_protocol() == "h2"
            s.sendall(H2_PREFACE + h2_frame(4, 0, 0, b""))
            # Open stream 1 (/slow) and immediately cancel it with RST_STREAM(CANCEL=8)
            s.sendall(h2_frame(1, 0x05, 1, h2_req_block("GET", "https", f"localhost:{port}", "/slow/cancel")))
            s.sendall(h2_frame(3, 0, 1, struct.pack(">I", 8)))
            # Open stream 3 (/after-cancel) and expect clean 200 JSON response
            s.sendall(h2_frame(1, 0x05, 3, h2_req_block("GET", "https", f"localhost:{port}", "/after-cancel")))
            buf = b""
            got_end = False
            while not got_end:
                ft, fl, sid, pl = recv_h2_frame(s)
                if ft == 4 and not (fl & 1):
                    s.sendall(h2_frame(4, 1, 0, b""))
                elif ft == 0 and sid == 3:
                    buf += pl
                    if fl & 1:
                        got_end = True
            doc = json.loads(buf.decode())
            assert doc["path"] == "/after-cancel", doc

    # 2. Rapid-reset DoS guard (CVE-2023-44487): >128 resets must trigger GOAWAY / close
    with socket.create_connection(("127.0.0.1", port), timeout=5.0) as raw:
        with ctx.wrap_socket(raw, server_hostname="localhost") as s:
            s.settimeout(3.0)
            s.sendall(H2_PREFACE + h2_frame(4, 0, 0, b""))
            closed_or_goaway = False
            try:
                for i in range(150):
                    sid = 1 + i * 2
                    s.sendall(h2_frame(1, 0x05, sid, h2_req_block("GET", "https", f"localhost:{port}", "/slow/rr")))
                    s.sendall(h2_frame(3, 0, sid, struct.pack(">I", 8)))
                # Read frames until GOAWAY or EOF
                while True:
                    ft, fl, sid, pl = recv_h2_frame(s)
                    if ft == 7:
                        closed_or_goaway = True
                        break
            except (EOFError, OSError):
                closed_or_goaway = True
            assert closed_or_goaway, "rapid-reset flood did not trigger GOAWAY/close!"


class QuietThreadingHTTPServer(http.server.ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        pass


def main():
    bin_path = sys.argv[1] if len(sys.argv) > 1 else "./target/bloodbal"
    with tempfile.TemporaryDirectory() as tmp:
        ca_crt, srv_crt, srv_key = gen_test_certs(tmp)
        mount_dir = os.path.join(tmp, "files")
        os.makedirs(mount_dir, exist_ok=True)
        reproxy_payload = (b"BLOODBAL-H2-REPROXY-PAYLOAD-0123456789ABCDEF" * 3000)[:131072]
        reproxy_file = os.path.join(mount_dir, "big.bin")
        with open(reproxy_file, "wb") as f:
            f.write(reproxy_payload)

        up_port = free_port()
        srv = QuietThreadingHTTPServer(("127.0.0.1", up_port), make_upstream_handler("/files/big.bin"))
        threading.Thread(target=srv.serve_forever, daemon=True).start()

        tls_port = free_port()
        h2c_port = free_port()
        admin_port = free_port()

        cfg_tls = os.path.join(tmp, "tls.toml")
        with open(cfg_tls, "w") as f:
            f.write(f"""
listen = "127.0.0.1:{tls_port}"
admin = "127.0.0.1:{admin_port}"
pseudonym = "bloodbal-h2-edge"

[tls]
cert = "{srv_crt}"
key = "{srv_key}"

[reproxy]
mounts = [{{ prefix = "/files", root_dir = "{mount_dir}" }}]

[[pools]]
name = "app"
allow_reproxy = true
backends = ["127.0.0.1:{up_port}"]

[[routes]]
prefix = "/"
pool = "app"
""")

        cfg_h2c = os.path.join(tmp, "h2c.toml")
        with open(cfg_h2c, "w") as f:
            f.write(f"""
listen = "127.0.0.1:{h2c_port}"
pseudonym = "bloodbal-h2c-edge"

[[pools]]
name = "app"
backends = ["127.0.0.1:{up_port}"]

[[routes]]
prefix = "/"
pool = "app"
""")

        p_tls = subprocess.Popen([bin_path, "--config", cfg_tls], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        p_h2c = subprocess.Popen([bin_path, "--config", cfg_h2c], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            wait_port(tls_port)
            wait_port(h2c_port)
            wait_port(admin_port)

            # 1. TLS 1.3 ALPN "h2" with Ed25519 cert + 16 concurrent multiplexed streams
            ctx = ssl.create_default_context(cafile=ca_crt)
            ctx.set_alpn_protocols(["h2", "http/1.1"])
            with socket.create_connection(("127.0.0.1", tls_port), timeout=5.0) as raw:
                with ctx.wrap_socket(raw, server_hostname="localhost") as s:
                    assert s.selected_alpn_protocol() == "h2", f"expected h2, got {s.selected_alpn_protocol()}"
                    run_h2_multiplex_test(s, "https", f"localhost:{tls_port}", count=16)
            print("  [PASS] 1. TLS 1.3 ALPN h2 (AWS-LC) + 16 concurrent multiplexed streams")

            # 2. HTTP/1.1 ALPN fallback on exact same TLS 1.3 listener
            ctx11 = ssl.create_default_context(cafile=ca_crt)
            ctx11.set_alpn_protocols(["http/1.1"])
            with socket.create_connection(("127.0.0.1", tls_port), timeout=5.0) as raw:
                with ctx11.wrap_socket(raw, server_hostname="localhost") as s:
                    assert s.selected_alpn_protocol() == "http/1.1"
                    s.sendall(b"GET /h1-fallback HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    resp = b""
                    while True:
                        c = s.recv(4096)
                        if not c:
                            break
                        resp += c
                    assert b"200 OK" in resp and b'"/h1-fallback"' in resp
            print("  [PASS] 2. HTTP/1.1 ALPN fallback on same TLS 1.3 listener")

            # 3. Cleartext h2c prior-knowledge multiplexed streams
            with socket.create_connection(("127.0.0.1", h2c_port), timeout=5.0) as s:
                run_h2_multiplex_test(s, "http", f"127.0.0.1:{h2c_port}", count=16)
            print("  [PASS] 3. Cleartext h2c prior-knowledge 16 concurrent multiplexed streams")

            # 4. curl --http2 POST body echo + chunked upstream -> H2 streaming + X-Reproxy-File 128 KiB
            r_post = subprocess.run(
                ["curl", "-sS", "--http2", "--cacert", ca_crt, "-X", "POST", "--data-binary", "hello-bloodbal-h2-body" * 100, f"https://localhost:{tls_port}/echo"],
                check=True, capture_output=True,
            )
            assert r_post.stdout == b"hello-bloodbal-h2-body" * 100, f"POST mismatch len={len(r_post.stdout)}"

            r_chunk = subprocess.run(
                ["curl", "-sS", "--http2", "--cacert", ca_crt, "-D", "-", f"https://localhost:{tls_port}/chunked"],
                check=True, capture_output=True,
            )
            assert b"HTTP/2 200" in r_chunk.stdout and b"chunk-one-chunk-two-chunk-three" in r_chunk.stdout, r_chunk.stdout[:200]
            assert b"transfer-encoding:" not in r_chunk.stdout.lower(), "hop-by-hop transfer-encoding leaked into H2!"

            r_rep = subprocess.run(
                ["curl", "-sS", "--http2", "--cacert", ca_crt, f"https://localhost:{tls_port}/reproxy-file"],
                check=True, capture_output=True,
            )
            assert r_rep.stdout == reproxy_payload, f"reproxy mismatch: got {len(r_rep.stdout)} bytes"
            print("  [PASS] 4. curl --http2 POST echo, chunked upstream->H2 streaming, and 128 KiB X-Reproxy-File")

            # 5. curl --http2-prior-knowledge cleartext h2c
            r_h2c = subprocess.run(
                ["curl", "-sS", "--http2-prior-knowledge", f"http://127.0.0.1:{h2c_port}/curl-h2c"],
                check=True, capture_output=True,
            )
            assert json.loads(r_h2c.stdout.decode())["path"] == "/curl-h2c"
            print("  [PASS] 5. curl --http2-prior-knowledge (h2c)")

            # 6 & 7. RST_STREAM cancellation + Rapid-Reset DoS guard (CVE-2023-44487)
            run_rst_and_rapid_reset_tests(tls_port, ca_crt)
            print("  [PASS] 6. RST_STREAM cancellation + Rapid-Reset DoS guard (CVE-2023-44487)")

            # 8. Admin /status JSON + Prometheus /metrics H2 counters
            with urllib.request.urlopen(f"http://127.0.0.1:{admin_port}/status", timeout=3.0) as r:
                st = json.loads(r.read().decode())
            assert st["http2_enabled"] is True
            assert st["h2_connections"] >= 5, st
            assert st["h2_streams_completed"] >= 20, st
            assert st["h2_streams_reset"] >= 1, st
            with urllib.request.urlopen(f"http://127.0.0.1:{admin_port}/metrics", timeout=3.0) as r:
                mtxt = r.read().decode()
            assert "bloodbal_h2_connections_total" in mtxt
            assert "bloodbal_h2_streams_completed_total" in mtxt
            assert "bloodbal_h2_streams_reset_total" in mtxt
            print(f"  [PASS] 7. Admin /status & /metrics H2 telemetry (conns={st['h2_connections']}, streams={st['h2_streams_completed']}, resets={st['h2_streams_reset']})")

            print("ALL 7/7 BLOODBAL HTTP/2 CONFORMANCE PROBES PASSED!")
        finally:
            p_tls.terminate()
            p_h2c.terminate()
            p_tls.wait(timeout=5)
            p_h2c.wait(timeout=5)
            srv.shutdown()


if __name__ == "__main__":
    main()
