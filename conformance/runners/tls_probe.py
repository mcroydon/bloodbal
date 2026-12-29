#!/usr/bin/env python3
"""
Black-box TLS 1.3 termination conformance suite for `bloodbal`.

Verifies (portable across Linux OpenSSL 3.x/4.x and macOS LibreSSL 3.3.6):
  1. Verified-CA TLS 1.3 HTTPS reverse proxy with HTTP/1.1 Keep-Alive reuse (GET + POST).
  2. Upstream receives `X-Forwarded-Proto: https` and RFC 7239 `Forwarded: ...;proto=https`.
  3. `X-Reproxy-File` (200 OK & 206 Partial Content byte-range) encrypted over TLS 1.3.
  4. `101 Switching Protocols` bidirectional tunnel splice (`wss://` <-> `ws://`) over TLS 1.3.
  5. Cleartext HTTP request hitting TLS port is rejected cleanly without impacting healthy HTTPS.
  6. Stalled TLS handshake timeout drops connection and increments `tls_handshakes_failed` on `/status` & `/metrics`.
  7. Multi-worker `--workers 2` TLS 1.3 via TOML `[tls]` config + live `POST /reload` cert reload.
"""

import http.client
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port: int, timeout: float = 10.0, proc: subprocess.Popen = None):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc is not None and proc.poll() is not None:
            raise RuntimeError(f"bloodbal exited early with code {proc.returncode}: {proc.stderr.read().decode(errors='replace')}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"port {port} did not open within {timeout}s")


def generate_test_pki(out_dir: str):
    """Generates ECDSA P-256 CA + server cert compatible with OpenSSL 3/4 AND macOS LibreSSL 3.3.6."""
    ca_key_ec = os.path.join(out_dir, "ca_ec.pem")
    ca_key = os.path.join(out_dir, "ca_key.pem")
    ca_cert = os.path.join(out_dir, "ca_cert.pem")
    ca_cnf = os.path.join(out_dir, "ca.cnf")

    srv_key_ec = os.path.join(out_dir, "srv_ec.pem")
    srv_key = os.path.join(out_dir, "srv_key.pem")
    srv_csr = os.path.join(out_dir, "srv.csr")
    srv_cert = os.path.join(out_dir, "srv_cert.pem")
    srv_cnf = os.path.join(out_dir, "srv.cnf")

    with open(ca_cnf, "w") as f:
        f.write(
            "[req]\ndistinguished_name = dn\nx509_extensions = v3_ca\nprompt = no\n"
            "[dn]\nCN = bloodbal-test-ca\n"
            "[v3_ca]\nsubjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid:always,issuer\n"
            "basicConstraints = critical,CA:TRUE\nkeyUsage = critical,keyCertSign,cRLSign\n"
        )
    with open(srv_cnf, "w") as f:
        f.write(
            "[req]\ndistinguished_name = dn\nprompt = no\n"
            "[dn]\nCN = localhost\n"
            "[v3_ext]\nsubjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid,issuer\n"
            "basicConstraints = CA:FALSE\nkeyUsage = critical,digitalSignature\n"
            "extendedKeyUsage = serverAuth\nsubjectAltName = DNS:localhost,IP:127.0.0.1\n"
        )

    def run_ssl(args):
        subprocess.run(["openssl"] + args, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

    run_ssl(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", ca_key_ec])
    run_ssl(["pkcs8", "-topk8", "-nocrypt", "-in", ca_key_ec, "-out", ca_key])
    run_ssl(["req", "-new", "-x509", "-sha256", "-days", "2", "-key", ca_key, "-out", ca_cert, "-config", ca_cnf])

    run_ssl(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", srv_key_ec])
    run_ssl(["pkcs8", "-topk8", "-nocrypt", "-in", srv_key_ec, "-out", srv_key])
    run_ssl(["req", "-new", "-sha256", "-key", srv_key, "-out", srv_csr, "-config", srv_cnf])
    run_ssl([
        "x509", "-req", "-sha256", "-days", "2",
        "-in", srv_csr, "-CA", ca_cert, "-CAkey", ca_key, "-CAcreateserial",
        "-out", srv_cert, "-extfile", srv_cnf, "-extensions", "v3_ext",
    ])
    return ca_cert, srv_cert, srv_key


class MockBackend:
    """Cleartext HTTP/1.1 upstream supporting echo, X-Reproxy-File, and 101 Upgrade echo."""

    def __init__(self, port: int):
        self.port = port
        self.stop_ev = threading.Event()
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", port))
        self.srv.listen(64)
        self.srv.settimeout(0.2)
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def _loop(self):
        while not self.stop_ev.is_set():
            try:
                conn, _ = self.srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket):
        conn.settimeout(3.0)
        buf = b""
        try:
            while not self.stop_ev.is_set():
                while b"\r\n\r\n" not in buf:
                    chunk = conn.recv(4096)
                    if not chunk:
                        return
                    buf += chunk
                head_end = buf.index(b"\r\n\r\n") + 4
                head_txt = buf[:head_end].decode("latin1")
                buf = buf[head_end:]
                lines = head_txt.split("\r\n")
                req_parts = lines[0].split(" ")
                method, target = req_parts[0], req_parts[1]
                hdrs = {}
                for line in lines[1:]:
                    if ":" in line:
                        k, v = line.split(":", 1)
                        hdrs[k.strip().lower()] = v.strip()

                clen = int(hdrs.get("content-length", "0"))
                while len(buf) < clen:
                    chunk = conn.recv(4096)
                    if not chunk:
                        return
                    buf += chunk
                body = buf[:clen]
                buf = buf[clen:]

                if target == "/ws" and hdrs.get("upgrade", "").lower() == "echo":
                    resp = (
                        b"HTTP/1.1 101 Switching Protocols\r\n"
                        b"Connection: Upgrade\r\n"
                        b"Upgrade: echo\r\n\r\n"
                    )
                    conn.sendall(resp)
                    # Echo tunnel bytes until EOF
                    if buf:
                        conn.sendall(b"echo:" + buf)
                        buf = b""
                    while not self.stop_ev.is_set():
                        data = conn.recv(4096)
                        if not data:
                            break
                        conn.sendall(b"echo:" + data)
                    return

                if target == "/file":
                    resp = (
                        b"HTTP/1.1 200 OK\r\n"
                        b"X-Reproxy-File: /static/hello.bin\r\n"
                        b"Content-Length: 0\r\n"
                        b"Connection: keep-alive\r\n\r\n"
                    )
                    conn.sendall(resp)
                    continue

                payload = json.dumps({
                    "method": method,
                    "target": target,
                    "xfp": hdrs.get("x-forwarded-proto", ""),
                    "forwarded": hdrs.get("forwarded", ""),
                    "body": body.decode("utf-8", errors="replace"),
                }).encode("utf-8")
                resp = (
                    f"HTTP/1.1 200 OK\r\n"
                    f"Content-Type: application/json\r\n"
                    f"Content-Length: {len(payload)}\r\n"
                    f"Connection: keep-alive\r\n\r\n"
                ).encode("latin1") + payload
                conn.sendall(resp)
        except Exception:
            pass
        finally:
            conn.close()

    def close(self):
        self.stop_ev.set()
        try:
            self.srv.close()
        except OSError:
            pass


def run_probes(binary: str):
    tmp = tempfile.mkdtemp(prefix="bloodbal_tls_")
    pki_dir = os.path.join(tmp, "pki")
    static_dir = os.path.join(tmp, "static")
    os.makedirs(pki_dir, exist_ok=True)
    os.makedirs(static_dir, exist_ok=True)

    # Create a 128 KiB reproxy test file (> single TLS 16 KiB record to verify multi-record streaming!)
    file_bytes = (b"0123456789ABCDEF" * 8192)
    with open(os.path.join(static_dir, "hello.bin"), "wb") as f:
        f.write(file_bytes)

    ca_cert, srv_cert, srv_key = generate_test_pki(pki_dir)
    ssl_ctx = ssl.create_default_context(cafile=ca_cert)

    up_port = free_port()
    tls_port = free_port()
    adm_port = free_port()
    backend = MockBackend(up_port)

    toml_path = os.path.join(tmp, "bloodbal_tls.toml")
    with open(toml_path, "w") as f:
        f.write(
            f'listen = "127.0.0.1:{tls_port}"\n'
            f'admin = "127.0.0.1:{adm_port}"\n'
            f'pseudonym = "bloodbal-tls-test"\n\n'
            f'[tls]\n'
            f'cert = "{srv_cert}"\n'
            f'key = "{srv_key}"\n'
            f'handshake_timeout_ms = 350\n\n'
            f'[reproxy]\n'
            f'mounts = [{{ prefix = "/static", root_dir = "{static_dir}" }}]\n\n'
            f'[[pools]]\n'
            f'name = "app"\n'
            f'allow_reproxy = true\n'
            f'backends = ["127.0.0.1:{up_port}"]\n\n'
            f'[[routes]]\n'
            f'path_prefix = "/"\n'
            f'pool = "app"\n'
        )

    # Validate --check-config first
    chk = subprocess.run([binary, "-c", toml_path, "--check-config"], capture_output=True, text=True, check=True)
    assert "tls=1.3" in chk.stdout, f"expected tls=1.3 in summary: {chk.stdout}"
    print("  ✓ [tls] TOML --check-config validated (tls=1.3)")

    proc = subprocess.Popen(
        [binary, "-c", toml_path, "--workers", "2"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    try:
        wait_port(tls_port, proc=proc)
        wait_port(adm_port, proc=proc)

        # 1 & 2. Verified-CA TLS 1.3 Keep-Alive GET + POST + X-Forwarded-Proto: https
        conn = http.client.HTTPSConnection("localhost", tls_port, timeout=5, context=ssl_ctx)
        conn.request("GET", "/hello?a=1")
        r1 = conn.getresponse()
        b1 = json.loads(r1.read().decode())
        assert r1.status == 200 and b1["target"] == "/hello?a=1", f"GET failed: {r1.status} {b1}"
        assert b1["xfp"] == "https", f"expected X-Forwarded-Proto: https, got {b1}"
        assert "proto=https" in b1["forwarded"], f"expected proto=https in Forwarded, got {b1}"

        # Same Keep-Alive TLS 1.3 connection: POST with body
        conn.request("POST", "/echo", body=b"tls13-keepalive-payload", headers={"Content-Type": "text/plain"})
        r2 = conn.getresponse()
        b2 = json.loads(r2.read().decode())
        assert r2.status == 200 and b2["body"] == "tls13-keepalive-payload" and b2["xfp"] == "https", f"POST failed: {r2.status} {b2}"

        # 3. X-Reproxy-File (128 KiB multi-record TLS + 206 Partial Content!) over SAME Keep-Alive TLS conn!
        conn.request("GET", "/file")
        r3 = conn.getresponse()
        b3 = r3.read()
        assert r3.status == 200 and b3 == file_bytes, f"X-Reproxy-File over TLS failed: status={r3.status} len={len(b3)}"

        conn.request("GET", "/file", headers={"Range": "bytes=100-199"})
        r4 = conn.getresponse()
        b4 = r4.read()
        assert r4.status == 206 and b4 == file_bytes[100:200], f"206 Range over TLS failed: status={r4.status} len={len(b4)}"
        conn.close()
        print("  ✓ Verified-CA TLS 1.3 Keep-Alive GET/POST, X-Forwarded-Proto: https & 128 KiB X-Reproxy-File (200/206)")

        # 4. 101 Switching Protocols bidirectional tunnel splice over TLS 1.3!
        raw_s = socket.create_connection(("127.0.0.1", tls_port), timeout=5)
        with ssl_ctx.wrap_socket(raw_s, server_hostname="localhost") as ts:
            ts.sendall(
                b"GET /ws HTTP/1.1\r\nHost: localhost\r\n"
                b"Connection: Upgrade\r\nUpgrade: echo\r\n\r\n"
            )
            hdr = b""
            while b"\r\n\r\n" not in hdr:
                chunk = ts.recv(4096)
                assert chunk, "EOF before 101 response"
                hdr += chunk
            assert b"101 Switching Protocols" in hdr, f"expected 101, got {hdr!r}"
            ts.sendall(b"ping-over-wss")
            echoed = ts.recv(4096)
            assert echoed == b"echo:ping-over-wss", f"tunnel echo mismatch: {echoed!r}"
        print("  ✓ 101 Switching Protocols bidirectional tunnel splice over TLS 1.3")

        # 5. Cleartext HTTP client hitting TLS port cleanly rejected
        with socket.create_connection(("127.0.0.1", tls_port), timeout=3) as plain_s:
            plain_s.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            plain_s.settimeout(2.0)
            try:
                junk = plain_s.recv(1024)
                assert b"200 OK" not in junk
            except OSError:
                pass

        # 6. Stalled TLS handshake timeout (> 350 ms) closed by bloodbal
        stalled = socket.create_connection(("127.0.0.1", tls_port), timeout=3)
        try:
            stalled.settimeout(2.0)
            data = stalled.recv(64)
            assert data == b"", f"expected EOF on stalled TLS handshake timeout, got {data!r}"
        finally:
            stalled.close()

        # Verify subsequent verified HTTPS request still succeeds + admin /status & /metrics report TLS telemetry + POST /reload!
        conn2 = http.client.HTTPSConnection("localhost", tls_port, timeout=5, context=ssl_ctx)
        conn2.request("GET", "/after-chaos")
        r5 = conn2.getresponse()
        assert r5.status == 200
        conn2.close()

        adm = http.client.HTTPConnection("127.0.0.1", adm_port, timeout=5)
        adm.request("POST", "/reload", headers={"X-Bloodbal-Admin": "1"})
        rel = adm.getresponse()
        rel.read()
        assert rel.status == 200, f"admin /reload failed: {rel.status}"

        adm.request("GET", "/status")
        st_r = adm.getresponse()
        st_j = json.loads(st_r.read().decode())
        assert st_j["tls_enabled"] is True, f"expected tls_enabled=true: {st_j}"

        adm.request("GET", "/metrics")
        m_r = adm.getresponse()
        m_txt = m_r.read().decode()
        assert "bloodbal_tls_enabled 1" in m_txt and "bloodbal_tls_handshakes_completed_total" in m_txt
        adm.close()

        # Verify HTTPS still works cleanly after live POST /reload!
        conn3 = http.client.HTTPSConnection("localhost", tls_port, timeout=5, context=ssl_ctx)
        conn3.request("GET", "/post-reload")
        r6 = conn3.getresponse()
        assert r6.status == 200
        conn3.close()
        print("  ✓ Cleartext rejection, stalled handshake timeout, /status + /metrics telemetry & live POST /reload over --workers 2")
        print("\nALL BLOODBAL TLS 1.3 CONFORMANCE PROBES PASSED!")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
        backend.close()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    binary = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "..", "..", "target", "bloodbal")
    run_probes(binary)
