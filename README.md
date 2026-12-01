# AWS security skills

Cursor Agent Skills for an AWS Cloud Security Posture Assessment (CSPA). Explicit invoke only (`disable-model-invocation: true`). Copy the `skills/` directory onto a machine and point Cursor at it.

## Skills

| Skill | What it does |
|-------|----------------|
| `aws-connection-check` | STS `GetCallerIdentity`. Stops the rest of the pack when the key cannot connect. |
| `aws-service-inventory` | Enabled regions and services in use (tagging API, with a short describe fallback). |
| `aws-permission-check` | Live read probes plus IAM policies versus Prowler and Nessus requirements. |
| `aws-prowler-scan` | Pulls `prowlercloud/prowler:stable` (or uses a local `prowler`) and writes CSV, HTML, and JSON-OCSF. |
| `aws-cspa-fsbp` | FSBP review. Compliance id `aws_foundational_security_best_practices_aws`. |
| `aws-cspa-cis` | CIS AWS Foundations. Default id `cis_5.0_aws`. |
| `aws-cspa-well-architected` | Well-Architected Security Pillar. |
| `aws-cspa-review` | Runs connection, permissions, inventory, then the Prowler review you ask for. |
| `aws-cspa-report` | Dashboard-style Excel workbook, Word report, and executive summary from a Prowler scan. |

Shared loader: `skills/_shared/aws_creds.py`. Keep `_shared` beside the skill folders.

## Install

Personal skills (all projects):

```powershell
Copy-Item -Recurse skills\* $env:USERPROFILE\.cursor\skills\
```

```bash
cp -R skills/. ~/.cursor/skills/
```

Project skills: copy the same folders into `.cursor/skills/` in a repo.

Python dependencies: `python -m pip install -r requirements.txt` (`boto3`, `openpyxl`, `python-docx`). Prowler itself runs from Docker.

## Credentials

Pass `--dir` (folder of AWS console access-key CSVs), `--csv`, `--profile`, or environment variables. Scripts never print secret keys.

Do not commit CSVs, `.env`, or `output/`. Those patterns are in `.gitignore`.

## Example

```bash
python skills/aws-connection-check/scripts/check_connection.py --dir ./keys
python skills/aws-permission-check/scripts/check_permissions.py --dir ./keys --region us-east-1
python skills/aws-service-inventory/scripts/inventory_services.py --dir ./keys --out output/inventory.json
python skills/aws-prowler-scan/scripts/run_prowler.py --dir ./keys --compliance aws_foundational_security_best_practices_aws --region us-east-1 --output output/prowler
```

## Guidelines used

- [AWS Foundational Security Best Practices](https://docs.aws.amazon.com/securityhub/latest/userguide/fsbp-standard.html)
- [CIS AWS Foundations Benchmark](https://www.cisecurity.org/benchmark/amazon_web_services) via Prowler
- [Well-Architected Security Pillar](https://docs.aws.amazon.com/wellarchitected/latest/security-pillar/welcome.html)
- [Prowler AWS authentication](https://docs.prowler.com/user-guide/providers/aws/authentication)
- [Nessus AWS IAM policy](https://docs.tenable.com/nessus/compliance-checks-reference/Content/AWSIAMPolicy.htm)
