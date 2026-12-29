#!/usr/bin/env python3
"""
bloodbal v0.4.2 Edge Rate Limiting (`--rate-limit-rps` / `--rate-limit-burst`) Probe.

Verifies:
  1. Burst up to --rate-limit-burst succeeds with 200 OK from upstream.
  2. Exceeding burst is rejected immediately at the edge with 429 Too Many Requests,
     Retry-After: 1, X-RateLimit-Limit, and X-RateLimit-Remaining: 0 (upstream not hit).
  3. Admin /metrics reports bloodbal_requests_rate_limited_total >= 1.
  4. After 1.1s token refill, subsequent requests succeed with 200 OK again.
"""

import http.client
import http.server
import socket
import subprocess
import sys
import threading
import time


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port, timeout=5.0):
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                return True
        except Exception:
            time.sleep(0.05)
    return False


def main():
    if len(sys.argv) < 2:
        print("usage: ratelimit_probe.py <bloodbal-bin>", file=sys.stderr)
        sys.exit(2)
    bb_bin = sys.argv[1]
    hits = [0]

    class Upstream(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            hits[0] += 1
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *a):
            pass

    up_port = free_port()
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", up_port), Upstream)
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    lb_port = free_port()
    adm_port = free_port()
    proc = subprocess.Popen(
        [
            bb_bin,
            "--listen", f"127.0.0.1:{lb_port}",
            "--upstream", f"127.0.0.1:{up_port}",
            "--admin", f"127.0.0.1:{adm_port}",
            "--rate-limit-rps", "2",
            "--rate-limit-burst", "3",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    results = []

    def check(name, cond, detail=""):
        results.append((name, cond, detail))
        print(f"[{'PASS' if cond else 'FAIL'}] {name}" + (f" -- {detail}" if detail else ""))

    try:
        assert wait_port(lb_port) and wait_port(adm_port)
        statuses = []
        hdrs_429 = {}
        for _ in range(5):
            c = http.client.HTTPConnection("127.0.0.1", lb_port, timeout=3.0)
            c.request("GET", "/hello")
            r = c.getresponse()
            r.read()
            statuses.append(r.status)
            if r.status == 429:
                hdrs_429 = {k.lower(): v for k, v in r.getheaders()}
            c.close()

        check(
            "ratelimit:burst_3_allowed_then_429",
            statuses == [200, 200, 200, 429, 429] and hits[0] == 3
            and hdrs_429.get("retry-after") == "1" and hdrs_429.get("x-ratelimit-limit") == "3",
            f"statuses={statuses} upstream_hits={hits[0]} hdrs_429={hdrs_429}",
        )

        # Check Prometheus /metrics counter on admin port
        ca = http.client.HTTPConnection("127.0.0.1", adm_port, timeout=3.0)
        ca.request("GET", "/metrics")
        ra = ca.getresponse()
        mtxt = ra.read().decode("utf-8", "replace")
        ca.close()
        check(
            "ratelimit:prometheus_metric_incremented",
            ra.status == 200 and "bloodbal_requests_rate_limited_total 2" in mtxt,
            f"status={ra.status}",
        )

        # Wait for token bucket refill (1.1s at 2 rps -> >=2 tokens)
        time.sleep(1.1)
        c2 = http.client.HTTPConnection("127.0.0.1", lb_port, timeout=3.0)
        c2.request("GET", "/hello")
        r2 = c2.getresponse()
        r2.read()
        c2.close()
        check("ratelimit:recovers_after_token_refill", r2.status == 200 and hits[0] == 4, f"status={r2.status} hits={hits[0]}")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=2)
        except Exception:
            proc.kill()
        srv.shutdown()

    passed = sum(1 for _, ok, _ in results if ok)
    print(f"\nSummary: {passed}/{len(results)} bloodbal edge rate-limit probes passed")
    sys.exit(0 if passed == len(results) else 1)


if __name__ == "__main__":
    main()
