"""Load AWS credentials from a CSV export, a profile, or the environment.

Never print secret keys. Callers may show key_prefix only.
"""

from __future__ import annotations

import csv
import os
from dataclasses import dataclass


@dataclass
class AccountCreds:
    label: str
    source: str
    access_key: str | None = None
    secret_key: str | None = None
    session_token: str | None = None
    profile: str | None = None

    @property
    def key_prefix(self) -> str | None:
        if not self.access_key:
            return None
        return self.access_key[:10] + "..."

    def boto_session(self, region: str):
        import boto3

        if self.profile:
            return boto3.Session(profile_name=self.profile, region_name=region)
        return boto3.Session(
            aws_access_key_id=self.access_key,
            aws_secret_access_key=self.secret_key,
            aws_session_token=self.session_token,
            region_name=region,
        )


def _label_from_filename(path: str) -> str:
    base = os.path.basename(path)
    stem = base[:-4] if base.lower().endswith(".csv") else base
    if stem.endswith("_accessKeys"):
        stem = stem[: -len("_accessKeys")]
    if stem.startswith("(") and ")" in stem:
        account, _, rest = stem[1:].partition(")")
        rest = rest.lstrip("-")
        if rest:
            return rest
        return account
    return stem or base


def _from_csv(path: str) -> AccountCreds:
    with open(path, newline="", encoding="utf-8-sig") as handle:
        rows = list(csv.DictReader(handle))
    if not rows:
        raise SystemExit(f"CSV has no data rows: {path}")
    access_key = secret = None
    for key, value in rows[0].items():
        name = (key or "").strip().lower()
        if "access key id" in name and "secret" not in name:
            access_key = (value or "").strip()
        elif "secret" in name:
            secret = (value or "").strip()
    if not access_key or not secret:
        raise SystemExit(
            f"CSV must include 'Access key ID' and 'Secret access key': {path}"
        )
    return AccountCreds(
        label=_label_from_filename(path),
        source=os.path.basename(path),
        access_key=access_key,
        secret_key=secret,
    )


def load_accounts(
    csv_dir: str | None = None,
    csv_file: str | None = None,
    profile: str | None = None,
    use_env: bool = True,
) -> list[AccountCreds]:
    accounts: list[AccountCreds] = []
    if csv_file:
        accounts.append(_from_csv(csv_file))
    if csv_dir:
        if not os.path.isdir(csv_dir):
            raise SystemExit(f"Not a directory: {csv_dir}")
        for name in sorted(os.listdir(csv_dir)):
            if not name.lower().endswith(".csv") or name.startswith("_"):
                continue
            path = os.path.join(csv_dir, name)
            if os.path.isfile(path):
                accounts.append(_from_csv(path))
    if profile:
        accounts.append(
            AccountCreds(label=profile, source=f"profile:{profile}", profile=profile)
        )
    if (
        not accounts
        and use_env
        and os.environ.get("AWS_ACCESS_KEY_ID")
        and os.environ.get("AWS_SECRET_ACCESS_KEY")
    ):
        accounts.append(
            AccountCreds(
                label="env",
                source="environment",
                access_key=os.environ["AWS_ACCESS_KEY_ID"],
                secret_key=os.environ["AWS_SECRET_ACCESS_KEY"],
                session_token=os.environ.get("AWS_SESSION_TOKEN"),
            )
        )
    if not accounts:
        raise SystemExit(
            "No credentials. Pass --dir, --csv, --profile, or set "
            "AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY."
        )
    return accounts
