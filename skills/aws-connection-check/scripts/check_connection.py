#!/usr/bin/env python3
"""Confirm AWS credentials can call STS. Prints no secrets."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

sys.path.insert(
    0,
    os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "_shared")),
)

from aws_creds import load_accounts  # noqa: E402
from botocore.exceptions import ClientError, EndpointConnectionError, NoCredentialsError  # noqa: E402


def check(creds, region: str) -> dict:
    started = time.perf_counter()
    row = {
        "label": creds.label,
        "source": creds.source,
        "key_prefix": creds.key_prefix,
        "region": region,
    }
    try:
        ident = creds.boto_session(region).client("sts").get_caller_identity()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        row["status"] = "AUTH_FAILED"
        row["error_code"] = err.get("Code")
        row["error"] = (err.get("Message") or str(exc))[:300]
        row["seconds"] = round(time.perf_counter() - started, 2)
        return row
    except (EndpointConnectionError, NoCredentialsError, OSError) as exc:
        row["status"] = "CONNECTION_FAILED"
        row["error_code"] = type(exc).__name__
        row["error"] = str(exc)[:300]
        row["seconds"] = round(time.perf_counter() - started, 2)
        return row
    except Exception as exc:  # noqa: BLE001
        row["status"] = "CONNECTION_FAILED"
        row["error_code"] = type(exc).__name__
        row["error"] = str(exc)[:300]
        row["seconds"] = round(time.perf_counter() - started, 2)
        return row

    row["status"] = "CONNECTED"
    row["account"] = ident.get("Account")
    row["arn"] = ident.get("Arn")
    row["user_id"] = ident.get("UserId")
    row["seconds"] = round(time.perf_counter() - started, 2)
    return row


def main() -> int:
    parser = argparse.ArgumentParser(description="Check AWS STS connectivity")
    parser.add_argument("--dir", dest="csv_dir", help="Folder of access-key CSV exports")
    parser.add_argument("--csv", dest="csv_file", help="One access-key CSV")
    parser.add_argument("--profile", help="AWS shared config profile name")
    parser.add_argument("--region", default="us-east-1")
    parser.add_argument("--out", help="JSON results path (optional)")
    args = parser.parse_args()

    accounts = load_accounts(args.csv_dir, args.csv_file, args.profile)
    results = [check(creds, args.region) for creds in accounts]
    if args.out:
        os.makedirs(os.path.dirname(os.path.abspath(args.out)) or ".", exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as handle:
            json.dump(results, handle, indent=2)

    connected = sum(1 for row in results if row["status"] == "CONNECTED")
    print(f"Connected {connected}/{len(results)} region={args.region}")
    for row in results:
        if row["status"] == "CONNECTED":
            print(f"OK  {row['account']}  {row['arn']}  ({row['seconds']}s)")
        else:
            print(
                f"FAIL {row['label']}  {row['status']}  "
                f"{row.get('error_code')}  {row.get('error')}"
            )
    return 0 if connected == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
