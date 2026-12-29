#!/usr/bin/env python3
"""OpenTelemetry W3C traceparent & OTLP/HTTP JSON export conformance probe for bloodbal."""

import http.client
import http.server
import json
import os
import socket
import subprocess
import sys
import threading
import time


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def main():
    if len(sys.argv) < 2:
        print("usage: otel_probe.py <bloodbal-bin>", file=sys.stderr)
        sys.exit(2)
    bb_bin = sys.argv[1]

    collected = []
    seen_upstream_tp = []

    class OtlpHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            ln = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(ln)
            if self.path == "/v1/traces":
                try:
                    collected.append(json.loads(body.decode("utf-8")))
                except Exception as e:
                    collected.append({"parse_error": str(e)})
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *args):
            pass

    class BackendHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen_upstream_tp.append(self.headers.get("traceparent", ""))
            payload = b'{"ok":true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *args):
            pass

    col_port = free_port()
    be_port = free_port()
    proxy_port = free_port()

    col_srv = http.server.ThreadingHTTPServer(("127.0.0.1", col_port), OtlpHandler)
    be_srv = http.server.ThreadingHTTPServer(("127.0.0.1", be_port), BackendHandler)
    threading.Thread(target=col_srv.serve_forever, daemon=True).start()
    threading.Thread(target=be_srv.serve_forever, daemon=True).start()

    env = os.environ.copy()
    env["OTEL_EXPORTER_OTLP_ENDPOINT"] = f"http://127.0.0.1:{col_port}/v1/traces"
    env["OTEL_SERVICE_NAME"] = "bloodbal-edge"

    proc = subprocess.Popen(
        [bb_bin, "--listen", f"127.0.0.1:{proxy_port}", "--upstream", f"127.0.0.1:{be_port}"],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    incoming_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736"
    incoming_parent_id = "00f067aa0ba902b7"
    incoming_tp = f"00-{incoming_trace_id}-{incoming_parent_id}-01"

    try:
        ok = False
        for _ in range(60):
            try:
                c = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=2.0)
                c.request("GET", "/otel/test", headers={"traceparent": incoming_tp})
                r = c.getresponse()
                r.read()
                c.close()
                if r.status == 200:
                    ok = True
                    break
            except Exception:
                time.sleep(0.05)

        if not ok:
            print("FAIL: proxy did not respond 200", file=sys.stderr)
            sys.exit(1)

        # Wait up to 2.5s for scheduled 1s OTLP batch flush
        for _ in range(50):
            if collected:
                break
            time.sleep(0.05)

        if not seen_upstream_tp:
            print("FAIL: upstream did not receive request", file=sys.stderr)
            sys.exit(1)

        up_tp = seen_upstream_tp[-1]
        parts = up_tp.split("-")
        assert len(parts) == 4 and parts[0] == "00", f"bad upstream traceparent: {up_tp}"
        assert parts[1] == incoming_trace_id, f"trace_id mismatch: {parts[1]}"
        assert parts[2] != incoming_parent_id and len(parts[2]) == 16, f"expected child span_id, got: {parts[2]}"
        child_span_id = parts[2]
        print(f"[PASS] otel:w3c_traceparent_propagated -- upstream={up_tp}")

        assert collected, "FAIL: no OTLP/HTTP JSON span batch exported"
        batch = collected[0]
        rs = batch.get("resourceSpans", [])
        assert rs, f"missing resourceSpans: {batch}"
        res_attrs = {a["key"]: a["value"].get("stringValue") for a in rs[0]["resource"]["attributes"]}
        assert res_attrs.get("service.name") == "bloodbal-edge", f"wrong service.name: {res_attrs}"
        spans = rs[0]["scopeSpans"][0]["spans"]
        assert spans, "no spans in batch"
        sp = spans[0]
        assert sp["traceId"] == incoming_trace_id, f"span traceId mismatch: {sp}"
        assert sp["parentSpanId"] == incoming_parent_id, f"span parentSpanId mismatch: {sp}"
        assert sp["spanId"] == child_span_id, f"spanId mismatch: {sp}"
        attrs = {a["key"]: a["value"] for a in sp.get("attributes", [])}
        assert attrs.get("http.request.method", {}).get("stringValue") == "GET", f"missing method attr: {attrs}"
        assert str(attrs.get("http.response.status_code", {}).get("intValue")) == "200", f"missing status attr: {attrs}"
        print(f"[PASS] otel:otlp_http_json_exported -- service={res_attrs.get('service.name')} traceId={sp['traceId']} spanId={sp['spanId']}")
        print("Summary: 2/2 bloodbal OpenTelemetry probes passed")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3.0)
        except Exception:
            proc.kill()
        col_srv.shutdown()
        be_srv.shutdown()


if __name__ == "__main__":
    main()
