#!/usr/bin/env python3
"""
Weekly HTTP/1.1 & reverse-proxy CVE watch helper for `bloodbal`.

Queries the public NVD 2.0 API for recent CWE-444 (HTTP Request/Response Smuggling)
and HTTP/1.1 parser/proxy CVEs that are not yet tracked in `security/cve-index.json`,
and emits a Markdown triage report for GitHub Issues.

Usage:
  python3 scripts/cve_watch.py --days 21 --output /tmp/cve-report.md
  python3 scripts/cve_watch.py --dry-run
  python3 scripts/cve_watch.py --fixture path/to/nvd_sample.json

Licensed under MIT.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import pathlib
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
INDEX_PATH = REPO_ROOT / "security" / "cve-index.json"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

RELEVANT_TERMS = (
    "request smuggling",
    "response smuggling",
    "http/1.1",
    "transfer-encoding",
    "content-length",
    "chunked",
    "chunk extension",
    "keep-alive",
    "hop-by-hop",
    "reverse proxy",
    "obs-fold",
    "crlf",
    "bare lf",
    "bare cr",
    "upgrade header",
    "101 switching",
    "range header",
    "trailer",
    "slowloris",
)


def load_tracked_ids(index_path: pathlib.Path) -> set[str]:
    data = json.loads(index_path.read_text(encoding="utf-8"))
    ids = {entry["id"].upper() for entry in data.get("cves", [])}
    ids.update(cid.upper() for cid in data.get("dismissed_cves", []))
    return ids


def fetch_nvd(params: dict[str, str], api_key: str | None) -> dict:
    url = f"{NVD_API_URL}?{urllib.parse.urlencode(params)}"
    headers = {"User-Agent": "bloodbal-cve-watch/1.0 (+https://github.com/mcroydon/bloodbal)"}
    if api_key:
        headers["apiKey"] = api_key
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))


def extract_english_description(cve_obj: dict) -> str:
    for d in cve_obj.get("descriptions", []):
        if d.get("lang") == "en":
            return " ".join(str(d.get("value", "")).split())
    return ""


def extract_cwes(cve_obj: dict) -> list[str]:
    out: list[str] = []
    for w in cve_obj.get("weaknesses", []):
        for d in w.get("description", []):
            val = str(d.get("value", ""))
            if val.startswith("CWE-") and val not in out:
                out.append(val)
    return out


def extract_cvss(cve_obj: dict) -> str:
    metrics = cve_obj.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40"):
        entries = metrics.get(key) or []
        if entries:
            cvss = entries[0].get("cvssData", {})
            score = cvss.get("baseScore")
            sev = cvss.get("baseSeverity")
            if score is not None:
                return f"{score} ({sev})" if sev else str(score)
    return "n/a"


def filter_candidates(payloads: list[tuple[str, dict]], tracked: set[str]) -> list[dict]:
    seen: dict[str, dict] = {}
    for source, payload in payloads:
        for item in payload.get("vulnerabilities", []):
            cve = item.get("cve", {})
            cid = str(cve.get("id", "")).upper()
            if not cid or cid in tracked or cid in seen:
                continue
            status = str(cve.get("vulnStatus", ""))
            if status.upper() == "REJECTED":
                continue
            desc = extract_english_description(cve)
            cwes = extract_cwes(cve)
            low = desc.lower()
            is_cwe444 = "CWE-444" in cwes
            has_term = any(term in low for term in RELEVANT_TERMS)
            if source == "cwe-444":
                if not (is_cwe444 or has_term):
                    continue
            else:
                if not has_term:
                    continue
            seen[cid] = {
                "id": cid,
                "published": str(cve.get("published", ""))[:10],
                "cwes": cwes,
                "cvss": extract_cvss(cve),
                "description": desc[:320] + ("..." if len(desc) > 320 else ""),
            }
    return sorted(seen.values(), key=lambda x: (x["published"], x["id"]), reverse=True)


def render_report(candidates: list[dict], days: int, warnings: list[str]) -> str:
    lines = [
        f"Automated weekly scan of NVD (last {days} days) for HTTP/1.1 parser & reverse-proxy CVEs not yet recorded in `security/cve-index.json`.",
        "",
    ]
    if warnings:
        lines.append("### Feed Warnings")
        for w in warnings:
            lines.append(f"- {w}")
        lines.append("")
    if not candidates:
        lines.append("No new untracked HTTP/1.1 or CWE-444 candidate CVEs found.")
        return "\n".join(lines) + "\n"

    lines.extend([
        f"Found **{len(candidates)}** new candidate CVE(s) to triage:",
        "",
        "| CVE | Published | CWE | CVSS | Summary |",
        "|---|---|---|---|---|",
    ])
    for c in candidates:
        cid = c["id"]
        link = f"[{cid}](https://nvd.nist.gov/vuln/detail/{cid})"
        cwe_s = ", ".join(c["cwes"]) if c["cwes"] else "n/a"
        desc = c["description"].replace("|", "\\|")
        lines.append(f"| {link} | {c['published']} | {cwe_s} | {c['cvss']} | {desc} |")
    lines.extend([
        "",
        "### Triage Checklist",
        "- [ ] Check if the bug class applies to `bloodbal` (`pkg/h1`, `pkg/proxy`, or `pkg/engine`).",
        "- [ ] If applicable: add a unit test, a live wire probe + negative control in `conformance/runners/cve_probe.py`, and an entry in `security/cve-index.json`, then regenerate `security/CVE-MATRIX.md` with `--write-matrix`.",
        "- [ ] If out of scope (e.g., TLS/HTTP2/app-layer bug): add the CVE ID to `dismissed_cves` in `security/cve-index.json` so it does not re-trigger.",
        "",
    ])
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description="Check NVD for new HTTP/1.1 / CWE-444 CVEs not in security/cve-index.json.")
    ap.add_argument("--days", type=int, default=21, help="Lookback window in days (default: 21)")
    ap.add_argument("--output", type=pathlib.Path, default=None, help="Write Markdown report to file")
    ap.add_argument("--count-file", type=pathlib.Path, default=None, help="Write integer candidate count to file")
    ap.add_argument("--fixture", type=pathlib.Path, default=None, help="Offline NVD JSON fixture for testing")
    ap.add_argument("--dry-run", action="store_true", help="Validate index and run offline self-check without network")
    args = ap.parse_args()

    tracked = load_tracked_ids(INDEX_PATH)
    warnings: list[str] = []
    payloads: list[tuple[str, dict]] = []

    if args.dry_run:
        sample = {
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2025-55315",
                        "published": "2025-10-14T00:00:00.000",
                        "vulnStatus": "Analyzed",
                        "descriptions": [{"lang": "en", "value": "HTTP/1.1 request smuggling in chunk extension parser"}],
                        "weaknesses": [{"description": [{"value": "CWE-444"}]}],
                    }
                },
                {
                    "cve": {
                        "id": "CVE-2099-00001",
                        "published": "2099-01-01T00:00:00.000",
                        "vulnStatus": "Analyzed",
                        "descriptions": [{"lang": "en", "value": "Synthetic HTTP/1.1 request smuggling via chunked trailer"}],
                        "weaknesses": [{"description": [{"value": "CWE-444"}]}],
                    }
                },
            ]
        }
        candidates = filter_candidates([("cwe-444", sample)], tracked)
        assert len(candidates) == 1 and candidates[0]["id"] == "CVE-2099-00001", f"unexpected dry-run result: {candidates}"
        print(f"Dry-run OK: {len(tracked)} tracked CVEs loaded; synthetic untracked CVE filtered cleanly.")
        return 0

    if args.fixture is not None:
        payloads.append(("cwe-444", json.loads(args.fixture.read_text(encoding="utf-8"))))
    else:
        now = dt.datetime.now(dt.timezone.utc)
        start = now - dt.timedelta(days=args.days)
        fmt = "%Y-%m-%dT%H:%M:%S.000"
        start_s = start.strftime(fmt)
        end_s = now.strftime(fmt)
        api_key = os.environ.get("NVD_API_KEY") or None

        queries = [
            ("cwe-444", {"cweId": "CWE-444", "pubStartDate": start_s, "pubEndDate": end_s, "resultsPerPage": "50"}),
            ("keyword", {"keywordSearch": "HTTP/1.1", "pubStartDate": start_s, "pubEndDate": end_s, "resultsPerPage": "50"}),
        ]
        for idx, (label, params) in enumerate(queries):
            if idx > 0 and not api_key:
                time.sleep(6.5)
            try:
                payloads.append((label, fetch_nvd(params, api_key)))
            except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
                warnings.append(f"NVD query `{label}` failed: {exc}")

    candidates = filter_candidates(payloads, tracked)
    report = render_report(candidates, args.days, warnings)

    if args.output is not None:
        args.output.write_text(report, encoding="utf-8")
    else:
        print(report)

    if args.count_file is not None:
        args.count_file.write_text(str(len(candidates)), encoding="utf-8")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
