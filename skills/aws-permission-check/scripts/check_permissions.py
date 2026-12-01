#!/usr/bin/env python3
"""Compare live AWS permissions with Prowler and Nessus read requirements."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys

sys.path.insert(
    0,
    os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "_shared")),
)

from aws_creds import load_accounts  # noqa: E402
from botocore.exceptions import ClientError  # noqa: E402

PROBES = [
    ("sts", "get_caller_identity", {}),
    ("iam", "get_user", {}),
    ("iam", "list_users", {"MaxItems": 1}),
    ("iam", "get_account_summary", {}),
    ("iam", "list_attached_user_policies", None),
    ("iam", "list_groups_for_user", None),
    ("ec2", "describe_instances", {"MaxResults": 5}),
    ("ec2", "describe_security_groups", {"MaxResults": 5}),
    ("s3", "list_buckets", {}),
    ("cloudtrail", "describe_trails", {}),
    ("config", "describe_config_rules", {}),
    ("rds", "describe_db_instances", {"MaxRecords": 20}),
    ("kms", "list_keys", {"Limit": 1}),
    ("logs", "describe_log_groups", {"limit": 1}),
    ("sns", "list_topics", {}),
    ("elbv2", "describe_load_balancers", {"PageSize": 1}),
    ("securityhub", "describe_hub", {}),
    ("guardduty", "list_detectors", {}),
]


def check(creds, region: str) -> dict:
    session = creds.boto_session(region)
    entry = {
        "label": creds.label,
        "source": creds.source,
        "key_prefix": creds.key_prefix,
        "region": region,
    }
    try:
        ident = session.client("sts").get_caller_identity()
    except ClientError as exc:
        entry["status"] = "AUTH_FAILED"
        entry["error"] = exc.response.get("Error", {}).get("Message", "")[:300]
        entry["suitability"] = {"verdict": "AUTH_FAILED", "prowler_ready": False, "nessus_ready": False}
        return entry

    entry["status"] = "OK"
    entry["account"] = ident.get("Account")
    entry["arn"] = ident.get("Arn")
    user_name = None
    arn = ident.get("Arn") or ""
    if ":user/" in arn:
        user_name = arn.split(":user/", 1)[1]

    deny_policies: set[str] = set()
    probes = {}
    for service, method, kwargs in PROBES:
        call_kwargs = kwargs
        if kwargs is None:
            if not user_name:
                probes[f"{service}:{method}"] = {"ok": False, "error": "not_an_iam_user"}
                continue
            call_kwargs = {"UserName": user_name}
        client = session.client(service)
        try:
            out = getattr(client, method)(**call_kwargs)
            probes[f"{service}:{method}"] = {"ok": True}
            if method == "list_attached_user_policies":
                entry["attached_policies"] = [
                    {"name": p["PolicyName"], "arn": p["PolicyArn"]}
                    for p in out.get("AttachedPolicies", [])
                ]
            if method == "list_groups_for_user":
                entry["groups"] = [g["GroupName"] for g in out.get("Groups", [])]
                iam = session.client("iam")
                group_policies = []
                for group in entry["groups"]:
                    try:
                        attached = iam.list_attached_group_policies(GroupName=group)
                        group_policies.extend(
                            {
                                "group": group,
                                "name": p["PolicyName"],
                                "arn": p["PolicyArn"],
                            }
                            for p in attached.get("AttachedPolicies", [])
                        )
                    except ClientError as exc:
                        group_policies.append(
                            {
                                "group": group,
                                "error": exc.response.get("Error", {}).get("Code"),
                            }
                        )
                entry["group_policies"] = group_policies
        except ClientError as exc:
            message = exc.response.get("Error", {}).get("Message", "")
            code = exc.response.get("Error", {}).get("Code", "")
            denied_codes = {
                "AccessDenied",
                "AccessDeniedException",
                "UnauthorizedOperation",
                "AuthorizationError",
                "AuthFailure",
            }
            denied = code in denied_codes or "not authorized" in message.lower() or "explicit deny" in message.lower()
            for match in re.findall(r"arn:aws:iam::\d+:policy/[A-Za-z0-9+=,.@_\-/]+", message):
                deny_policies.add(match.rstrip("."))
            if denied:
                probes[f"{service}:{method}"] = {
                    "ok": False,
                    "error": code,
                    "message": message[:220],
                }
            else:
                # Call was allowed; the service is missing or not enabled.
                probes[f"{service}:{method}"] = {"ok": True, "note": code or "service-state"}

    arns = set()
    for policy in entry.get("attached_policies") or []:
        arns.add(policy["arn"])
    for policy in entry.get("group_policies") or []:
        if "arn" in policy:
            arns.add(policy["arn"])

    has_security_audit = any("SecurityAudit" in arn for arn in arns)
    has_view_only = any("ViewOnlyAccess" in arn for arn in arns)
    has_read_only = any(arn.endswith("/ReadOnlyAccess") for arn in arns)
    has_admin = any("AdministratorAccess" in arn for arn in arns)
    mfa_block = any("MFA" in arn.upper() and "ENFORCE" in arn.upper() for arn in deny_policies)
    useful_ok = sum(
        1 for name, probe in probes.items() if probe.get("ok") and name != "sts:get_caller_identity"
    )
    prowler_ready = (
        ((has_security_audit and has_view_only) or has_read_only or has_admin)
        and useful_ok >= 8
        and not mfa_block
    )
    nessus_ready = (has_read_only or has_admin or useful_ok >= 10) and useful_ok >= 8 and not mfa_block
    if useful_ok >= 10 and not mfa_block:
        verdict = "READY"
    elif useful_ok >= 3:
        verdict = "PARTIAL"
    else:
        verdict = "NOT_READY"

    notes = []
    if mfa_block:
        notes.append("MFA enforce deny blocks long-lived access keys. Use a scanner principal exempt from that deny.")
    if not (has_security_audit and has_view_only) and not has_read_only and not has_admin:
        notes.append("Attach SecurityAudit and ViewOnlyAccess for Prowler.")
    if not has_read_only and not has_admin:
        notes.append("Attach ReadOnlyAccess for Nessus AWS compliance scans.")
    if has_admin:
        notes.append("AdministratorAccess works but is broader than a scanner needs.")

    entry["policies"] = sorted(arns)
    entry["deny_policies"] = sorted(deny_policies)
    entry["probes_ok"] = sum(1 for probe in probes.values() if probe.get("ok"))
    entry["probes_total"] = len(probes)
    entry["failed_probes"] = [name for name, probe in probes.items() if not probe.get("ok")]
    entry["suitability"] = {
        "verdict": verdict,
        "prowler_ready": prowler_ready,
        "nessus_ready": nessus_ready,
        "mfa_blocking": mfa_block,
        "has_SecurityAudit": has_security_audit,
        "has_ViewOnlyAccess": has_view_only,
        "has_ReadOnlyAccess": has_read_only,
        "has_AdministratorAccess": has_admin,
        "useful_api_ok": useful_ok,
        "notes": notes,
    }
    return entry


def main() -> int:
    parser = argparse.ArgumentParser(description="Check AWS scanner permissions")
    parser.add_argument("--dir", dest="csv_dir")
    parser.add_argument("--csv", dest="csv_file")
    parser.add_argument("--profile")
    parser.add_argument("--region", default="us-east-1")
    parser.add_argument("--out")
    args = parser.parse_args()

    results = [
        check(creds, args.region)
        for creds in load_accounts(args.csv_dir, args.csv_file, args.profile)
    ]
    if args.out:
        parent = os.path.dirname(os.path.abspath(args.out))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as handle:
            json.dump(results, handle, indent=2)
        print(f"Wrote {args.out}")
    for row in results:
        suit = row.get("suitability") or {}
        print(
            f"{row.get('account') or row['label']} | {row.get('status')} | "
            f"probes {row.get('probes_ok', 0)}/{row.get('probes_total', 0)} | "
            f"Prowler={suit.get('prowler_ready')} Nessus={suit.get('nessus_ready')} | "
            f"{suit.get('verdict')}"
        )
        for note in suit.get("notes") or []:
            print(f"  - {note}")
    ready = all((row.get("suitability") or {}).get("verdict") == "READY" for row in results)
    return 0 if ready else 1


if __name__ == "__main__":
    raise SystemExit(main())
