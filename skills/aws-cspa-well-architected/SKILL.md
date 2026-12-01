---
name: aws-cspa-well-architected
description: >-
  Reviews an AWS account against the AWS Well-Architected Security Pillar
  using Prowler and writes findings plus fixes. Use when the user asks for
  a Well-Architected security review or a Security Pillar CSPA.
disable-model-invocation: true
---

# CSPA — Well-Architected Security Pillar

Assess against the AWS Well-Architected Framework Security Pillar. Prowler id: `aws_well_architected_framework_security_pillar_aws`.

## Steps

1. Connection check, then permission check. Stop if the key is not Prowler-ready.
2. Inventory first. Pass `--region` for regions that have services unless the user wants all regions.
3. Run:

```bash
python skills/aws-prowler-scan/scripts/run_prowler.py \
  --dir "<keys-folder>" \
  --compliance aws_well_architected_framework_security_pillar_aws \
  --output output/cspa-well-architected
```

4. Group failed checks into the pillar questions in [reference.md](reference.md). The pillar is design guidance; phrase fixes as configuration changes from the Prowler remediation text, not as a rewrite of the workload architecture.
5. Call out questions with no findings as "not evidenced by this scan", not as passed.

Official pillar: https://docs.aws.amazon.com/wellarchitected/latest/security-pillar/welcome.html
