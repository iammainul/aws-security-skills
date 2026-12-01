---
name: aws-prowler-scan
description: >-
  Installs Prowler with Docker image prowlercloud/prowler:stable (or a local
  prowler binary) and runs an AWS scan to CSV, JSON-OCSF, and HTML. Use when
  the user asks to install Prowler, run a Prowler scan, or collect compliance
  output for FSBP, CIS, or Well-Architected reviews.
disable-model-invocation: true
---

# Prowler Scan

Run connection and permission checks first. If permission verdict is `NOT_READY`, stop and report the gap. Do not burn a full scan on a denied key.

## Install and run

The runner pulls `prowlercloud/prowler:stable` when Docker is installed and the image is missing. If Docker is missing, it uses `prowler` on PATH. If neither exists, stop and tell the user to install Docker or run `python -m pip install prowler`.

Do not pass secret keys on the command line. The script puts them in the child environment.

```bash
python skills/aws-prowler-scan/scripts/run_prowler.py \
  --dir "<keys-folder>" \
  --compliance aws_foundational_security_best_practices_aws \
  --region us-east-1 \
  --output output/prowler
```

- Repeat `--compliance` to add frameworks in one scan.
- Repeat `--region` to limit scope. Use regions from `aws-service-inventory`. If the user wants every enabled region, say the scan will take a long time, then omit `--region`.
- `--full` runs every check and is slower. Prefer a named compliance unless the user asked for a full scan.
- `--list-compliance` prints framework ids from the installed Prowler.

Exit code 3 means failed findings. The script treats 0 and 3 as a finished scan. Any other code is a failed run.

## Output

Files land in `output/prowler/<account-label>/`:

- `prowler-*.csv`, `.html`, `.ocsf.json`
- `compliance/` CSVs when `--compliance` was set

`summarize_output.py` runs at the end. In chat, report status counts, failed findings by severity, and the top failed checks with the remediation text from the CSV. Omit resource ARNs unless the user asks. Do not commit the output directory.

Framework ids and flags: [reference.md](reference.md).
