---
name: aws-connection-check
description: >-
  Verifies AWS credentials by calling STS GetCallerIdentity and reports
  account, principal, and auth or network errors. Use when the user asks
  whether AWS credentials connect, keys work, or a profile can reach AWS
  before inventory, permission checks, or Prowler.
disable-model-invocation: true
---

# AWS Connection Check

Confirm credentials before any other skill in this pack. Do not print secret keys. Show at most a 10-character key prefix.

## Steps

1. Locate credentials. Prefer, in order: a folder of `*.csv` access-key exports, one CSV, a named `--profile`, or `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` already in the environment.
2. Ensure boto3: `python -c "import boto3"` or `python -m pip install boto3`.
3. Run:

```bash
python skills/aws-connection-check/scripts/check_connection.py --dir "<keys-folder>" --region us-east-1
```

Resolve the script from this skill's directory. STS is global; `--region` only selects the endpoint.

4. Read the script summary.
   - `CONNECTED` plus account id and ARN: connection works.
   - `AUTH_FAILED`: key is missing, disabled, or the signature does not match. Stop. Do not start inventory or Prowler.
   - `CONNECTION_FAILED`: network, proxy, or endpoint problem. Say so. Do not treat it as an IAM deny.
5. Report one line per credential: status, account, ARN. Offer the permission skill next when the user wants scanner readiness.

Do not write secrets into chat, tickets, or git. Optional `--out` JSON stays local and gitignored.
