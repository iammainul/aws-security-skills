#!/usr/bin/env python3
"""Summarize Prowler CSV output. Does not print resource ARNs."""

from __future__ import annotations

import argparse
import csv
import json
import os
from collections import Counter


def _rows(path: str) -> list[dict]:
    with open(path, newline="", encoding="utf-8-sig") as handle:
        sample = handle.read(4096)
        handle.seek(0)
        try:
            dialect = csv.Sniffer().sniff(sample, delimiters=",;\t")
        except csv.Error:
            dialect = csv.excel
        return list(csv.DictReader(handle, dialect=dialect))


def _pick(row: dict, *names: str) -> str:
    lowered = {key.lower(): value for key, value in row.items() if key}
    for name in names:
        if name.lower() in lowered and lowered[name.lower()] not in (None, ""):
            return str(lowered[name.lower()])
    return ""


def summarize_file(path: str) -> dict:
    rows = _rows(path)
    status = Counter()
    severity = Counter()
    service = Counter()
    failed = []
    for row in rows:
        state = _pick(row, "STATUS", "status", "Status").upper() or "UNKNOWN"
        status[state] += 1
        if state != "FAIL":
            continue
        sev = _pick(row, "SEVERITY", "severity") or "unknown"
        svc = _pick(row, "SERVICE_NAME", "service", "ServiceName") or "unknown"
        severity[sev] += 1
        service[svc] += 1
        failed.append(
            {
                "severity": sev,
                "service": svc,
                "check_id": _pick(row, "CHECK_ID", "check_id", "CheckID"),
                "title": _pick(row, "CHECK_TITLE", "check_title", "CheckTitle"),
                "region": _pick(row, "REGION", "region"),
                "recommendation": _pick(
                    row,
                    "REMEDIATION_RECOMMENDATION_TEXT",
                    "remediation_recommendation_text",
                    "Risk",
                    "DESCRIPTION",
                )[:400],
            }
        )
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}
    failed.sort(key=lambda item: rank.get(item["severity"].lower(), 9))
    return {
        "file": path,
        "rows": len(rows),
        "status": dict(status),
        "fail_by_severity": dict(severity),
        "fail_by_service": dict(service.most_common(15)),
        "top_failures": failed[:25],
    }


def find_csvs(folder: str) -> list[str]:
    found = []
    for root, _dirs, files in os.walk(folder):
        for name in files:
            if name.lower().endswith(".csv"):
                found.append(os.path.join(root, name))
    return sorted(found)


def main() -> int:
    parser = argparse.ArgumentParser(description="Summarize a Prowler output directory")
    parser.add_argument("--output", required=True, help="Prowler output directory")
    parser.add_argument("--out", help="Write JSON summary here")
    args = parser.parse_args()
    files = find_csvs(args.output)
    if not files:
        print(f"No CSV files under {args.output}")
        return 1
    summaries = [summarize_file(path) for path in files]
    if args.out:
        parent = os.path.dirname(os.path.abspath(args.out))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as handle:
            json.dump(summaries, handle, indent=2)
    for item in summaries:
        print(f"FILE {item['file']}")
        print(f"  rows={item['rows']} status={item['status']}")
        if item["fail_by_severity"]:
            print(f"  fail severity={item['fail_by_severity']}")
        for failure in item["top_failures"][:10]:
            print(
                f"  FAIL {failure['severity']} {failure['service']} "
                f"{failure['check_id']} {failure['region']} {failure['title']}"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
