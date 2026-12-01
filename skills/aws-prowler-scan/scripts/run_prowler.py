#!/usr/bin/env python3
"""Install (if needed) and run Prowler. Secrets stay in the process environment."""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys

sys.path.insert(
    0,
    os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "_shared")),
)

from aws_creds import load_accounts  # noqa: E402

IMAGE = "prowlercloud/prowler:stable"


def _safe(label: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", label).strip("-")
    return cleaned or "account"


def docker_ready() -> bool:
    if not shutil.which("docker"):
        return False
    probe = subprocess.run(
        ["docker", "image", "inspect", IMAGE],
        capture_output=True,
        text=True,
    )
    if probe.returncode == 0:
        return True
    print(f"Pulling {IMAGE} ...")
    pull = subprocess.run(["docker", "pull", IMAGE])
    return pull.returncode == 0


def build_scan_args(compliance: list[str], regions: list[str], filename: str, output_in_container: str) -> list[str]:
    args = [
        "aws",
        "--no-banner",
        "--no-color",
        "--ignore-exit-code-3",
        "--output-formats",
        "csv",
        "json-ocsf",
        "html",
        "--output-directory",
        output_in_container,
        "--output-filename",
        filename,
    ]
    for name in compliance:
        args.extend(["--compliance", name])
    for region in regions:
        args.extend(["--region", region])
    return args


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Prowler AWS scan")
    parser.add_argument("--dir", dest="csv_dir")
    parser.add_argument("--csv", dest="csv_file")
    parser.add_argument("--profile")
    parser.add_argument("--compliance", action="append", default=[])
    parser.add_argument("--region", action="append", dest="regions", default=[])
    parser.add_argument("--home-region", default="us-east-1")
    parser.add_argument("--output", default="output")
    parser.add_argument("--full", action="store_true", help="All Prowler checks, not one compliance pack")
    parser.add_argument("--list-compliance", action="store_true")
    args = parser.parse_args()

    use_docker = docker_ready()
    local_bin = shutil.which("prowler")
    if not use_docker and not local_bin:
        print(
            "Prowler is not available. Install Docker and re-run, or run: "
            "python -m pip install prowler",
            file=sys.stderr,
        )
        return 2

    if args.list_compliance:
        if use_docker:
            cmd = ["docker", "run", "--rm", IMAGE, "aws", "--list-compliance", "--no-banner"]
        else:
            cmd = [local_bin, "aws", "--list-compliance", "--no-banner"]
        return subprocess.run(cmd).returncode

    if not args.compliance and not args.full:
        print("Pass --compliance <id> (repeatable) or --full.", file=sys.stderr)
        return 2

    accounts = load_accounts(args.csv_dir, args.csv_file, args.profile)
    worst = 0
    summarizer = os.path.join(os.path.dirname(__file__), "summarize_output.py")
    for creds in accounts:
        folder = os.path.abspath(os.path.join(args.output, _safe(creds.label)))
        os.makedirs(folder, exist_ok=True)
        env = os.environ.copy()
        if creds.access_key and creds.secret_key:
            env["AWS_ACCESS_KEY_ID"] = creds.access_key
            env["AWS_SECRET_ACCESS_KEY"] = creds.secret_key
            if creds.session_token:
                env["AWS_SESSION_TOKEN"] = creds.session_token
        elif creds.profile:
            env["AWS_PROFILE"] = creds.profile
        env["AWS_DEFAULT_REGION"] = args.home_region

        filename = f"prowler-{_safe(creds.label)}"
        print(f"Scanning {creds.label} -> {folder}")
        if use_docker:
            cmd = ["docker", "run", "--rm", "-e", "AWS_DEFAULT_REGION"]
            if creds.access_key and creds.secret_key:
                cmd.extend(["-e", "AWS_ACCESS_KEY_ID", "-e", "AWS_SECRET_ACCESS_KEY"])
                if creds.session_token:
                    cmd.extend(["-e", "AWS_SESSION_TOKEN"])
            elif creds.profile:
                cmd.extend(
                    [
                        "-e",
                        "AWS_PROFILE",
                        "-v",
                        f"{os.path.expanduser('~/.aws')}:/home/prowler/.aws:ro",
                    ]
                )
            cmd.extend(["-v", f"{folder}:/home/prowler/output", IMAGE])
            cmd.extend(
                build_scan_args(
                    args.compliance, args.regions, filename, "/home/prowler/output"
                )
            )
        else:
            cmd = [local_bin]
            cmd.extend(build_scan_args(args.compliance, args.regions, filename, folder))
        completed = subprocess.run(cmd, env=env)
        if completed.returncode not in (0, 3):
            worst = completed.returncode or 1
            print(f"Prowler exited {completed.returncode} for {creds.label}", file=sys.stderr)
            continue
        subprocess.run([sys.executable, summarizer, "--output", folder])
    return worst


if __name__ == "__main__":
    raise SystemExit(main())
