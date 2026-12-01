#!/usr/bin/env python3
"""List enabled regions and services in use. Prints counts, not secret material."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter

sys.path.insert(
    0,
    os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "_shared")),
)

from aws_creds import load_accounts  # noqa: E402
from botocore.config import Config  # noqa: E402
from botocore.exceptions import ClientError  # noqa: E402

CFG = Config(
    retries={"max_attempts": 2, "mode": "standard"},
    connect_timeout=5,
    read_timeout=30,
)
MAX_PER_REGION = 5000

FALLBACK = (
    ("ec2", "describe_vpcs", "Vpcs"),
    ("ec2", "describe_instances", "Reservations"),
    ("rds", "describe_db_instances", "DBInstances"),
    ("lambda", "list_functions", "Functions"),
    ("elbv2", "describe_load_balancers", "LoadBalancers"),
    ("ecs", "list_clusters", "clusterArns"),
    ("eks", "list_clusters", "clusters"),
    ("dynamodb", "list_tables", "TableNames"),
    ("sns", "list_topics", "Topics"),
    ("sqs", "list_queues", "QueueUrls"),
)


def service_from_arn(arn: str) -> str:
    parts = arn.split(":")
    if len(parts) > 2 and parts[2]:
        return parts[2]
    return "unknown"


def enabled_regions(session) -> tuple[list[dict], str | None]:
    try:
        resp = session.client("ec2", config=CFG).describe_regions(AllRegions=True)
    except ClientError as exc:
        return [], exc.response.get("Error", {}).get("Code", "Error")
    regions = []
    for item in resp.get("Regions", []):
        status = item.get("OptInStatus", "")
        if status in ("opt-in-not-required", "opted-in"):
            regions.append(
                {"region": item.get("RegionName"), "opt_in": status}
            )
    return regions, None


def tagging_counts(session, region: str) -> tuple[Counter, str | None, bool]:
    counts: Counter = Counter()
    truncated = False
    try:
        client = session.client("resourcegroupstaggingapi", region_name=region, config=CFG)
        token = None
        seen = 0
        while True:
            kwargs = {"ResourcesPerPage": 100}
            if token:
                kwargs["PaginationToken"] = token
            resp = client.get_resources(**kwargs)
            for item in resp.get("ResourceTagMappingList", []):
                arn = item.get("ResourceARN") or ""
                counts[service_from_arn(arn)] += 1
                seen += 1
            token = resp.get("PaginationToken") or ""
            if seen >= MAX_PER_REGION:
                truncated = True
                break
            if not token:
                break
    except ClientError as exc:
        return counts, exc.response.get("Error", {}).get("Code", "Error"), truncated
    return counts, None, truncated


def fallback_counts(session, region: str) -> tuple[Counter, list[str]]:
    counts: Counter = Counter()
    errors = []
    for service, method, key in FALLBACK:
        try:
            client = session.client(service, region_name=region, config=CFG)
            resp = getattr(client, method)()
            rows = resp.get(key) or []
            if service == "ec2" and method == "describe_instances":
                n = sum(len(r.get("Instances", [])) for r in rows)
            else:
                n = len(rows)
            if n:
                counts[service] += n
        except ClientError as exc:
            errors.append(f"{region}:{service}:{exc.response.get('Error', {}).get('Code')}")
    return counts, errors


def global_services(session) -> dict:
    found: dict = {}
    errors = []
    try:
        buckets = session.client("s3", config=CFG).list_buckets().get("Buckets", [])
        found["s3"] = len(buckets)
    except ClientError as exc:
        errors.append(f"s3:{exc.response.get('Error', {}).get('Code')}")
    try:
        dist = (
            session.client("cloudfront", config=CFG)
            .list_distributions()
            .get("DistributionList", {})
            .get("Items", [])
        )
        found["cloudfront"] = len(dist or [])
    except ClientError as exc:
        errors.append(f"cloudfront:{exc.response.get('Error', {}).get('Code')}")
    try:
        zones = session.client("route53", config=CFG).list_hosted_zones().get("HostedZones", [])
        found["route53"] = len(zones)
    except ClientError as exc:
        errors.append(f"route53:{exc.response.get('Error', {}).get('Code')}")
    try:
        summary = session.client("iam", config=CFG).get_account_summary().get("SummaryMap", {})
        found["iam"] = {
            "users": summary.get("Users"),
            "roles": summary.get("Roles"),
            "groups": summary.get("Groups"),
            "policies": summary.get("Policies"),
        }
    except ClientError as exc:
        errors.append(f"iam:{exc.response.get('Error', {}).get('Code')}")
    return {"services": found, "errors": errors}


def inventory_account(creds, only_regions: list[str] | None) -> dict:
    session = creds.boto_session("us-east-1")
    ident_error = None
    account = None
    arn = None
    try:
        ident = session.client("sts", config=CFG).get_caller_identity()
        account = ident.get("Account")
        arn = ident.get("Arn")
    except ClientError as exc:
        ident_error = exc.response.get("Error", {}).get("Message", "")[:200]

    regions, region_error = enabled_regions(session)
    if only_regions:
        wanted = set(only_regions)
        regions = [r for r in regions if r["region"] in wanted] or [
            {"region": name, "opt_in": "requested"} for name in only_regions
        ]

    by_region = []
    notes = []
    if region_error:
        notes.append(f"describe_regions: {region_error}")
    for item in regions:
        region = item["region"]
        counts, err, truncated = tagging_counts(session, region)
        source = "resourcegroupstaggingapi"
        extra_errors: list[str] = []
        if err:
            source = "fallback-describe"
            counts, extra_errors = fallback_counts(session, region)
            notes.append(f"{region}: tagging API {err}; used describe fallback")
        if truncated:
            notes.append(f"{region}: tagging results truncated at {MAX_PER_REGION}")
        services = [
            {"service": name, "count": count}
            for name, count in sorted(counts.items())
            if count
        ]
        by_region.append(
            {
                "region": region,
                "opt_in": item.get("opt_in"),
                "source": source,
                "services": services,
                "errors": extra_errors[:8],
            }
        )

    return {
        "label": creds.label,
        "source": creds.source,
        "key_prefix": creds.key_prefix,
        "account": account,
        "arn": arn,
        "auth_error": ident_error,
        "global": global_services(session),
        "regions": by_region,
        "notes": notes,
    }


def print_summary(result: dict) -> None:
    print(f"== {result.get('account') or result['label']}  {result.get('arn') or ''}")
    if result.get("auth_error"):
        print(f"   AUTH ERROR {result['auth_error']}")
        return
    global_services_found = result["global"]["services"]
    bits = []
    for name, value in global_services_found.items():
        if name == "iam":
            bits.append(
                f"iam users={value.get('users')} roles={value.get('roles')}"
            )
        elif value:
            bits.append(f"{name}={value}")
    print("   global: " + (", ".join(bits) or "none reported"))
    used = 0
    for region in result["regions"]:
        if not region["services"]:
            continue
        used += 1
        services = ", ".join(
            f"{item['service']}({item['count']})" for item in region["services"]
        )
        print(f"   {region['region']}: {services}")
    empty = len(result["regions"]) - used
    print(f"   regions with services: {used}; enabled regions with no tagged/fallback hits: {empty}")
    for note in result["notes"][:6]:
        print(f"   note: {note}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Inventory AWS regions and services")
    parser.add_argument("--dir", dest="csv_dir")
    parser.add_argument("--csv", dest="csv_file")
    parser.add_argument("--profile")
    parser.add_argument("--region", action="append", dest="regions", help="Limit to this region (repeatable)")
    parser.add_argument("--out", help="JSON output path")
    args = parser.parse_args()

    accounts = load_accounts(args.csv_dir, args.csv_file, args.profile)
    results = [inventory_account(creds, args.regions) for creds in accounts]
    if args.out:
        parent = os.path.dirname(os.path.abspath(args.out))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as handle:
            json.dump(results, handle, indent=2)
        print(f"Wrote {args.out}")
    for result in results:
        print_summary(result)
    return 0 if any(item.get("account") for item in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
