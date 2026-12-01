---
name: aws-cspa-cis
description: >-
  Reviews an AWS account against the CIS AWS Foundations Benchmark using
  Prowler and writes findings plus fixes. Use when the user asks for a CIS
  AWS review, a CIS Foundations CSPA, or benchmark evidence.
disable-model-invocation: true
---

# CSPA — CIS AWS Foundations

Assess the account against the CIS AWS Foundations Benchmark. Default Prowler id is `cis_5.0_aws`. Use `cis_7.0_aws` when the user asks for the newest benchmark and `run_prowler.py --list-compliance` lists it.

## Steps

1. Connection check, then permission check. Stop if the key is not Prowler-ready.
2. Inventory regions and pass only those regions unless the user wants a full regional sweep.
3. Run:

```bash
python skills/aws-prowler-scan/scripts/run_prowler.py \
  --dir "<keys-folder>" \
  --compliance cis_5.0_aws \
  --output output/cspa-cis
```

4. Read both the main CSV and `compliance/*.csv`. Recommendations must quote the remediation text. Group findings into the CIS sections in [reference.md](reference.md).
5. State the benchmark version in the first line of the report.

Do not describe a control as failed or passed unless a row in the output says so.
