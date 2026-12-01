---
name: aws-cspa-fsbp
description: >-
  Reviews an AWS account against AWS Foundational Security Best Practices
  using Prowler and writes findings plus fixes. Use when the user asks for
  an FSBP review, a Security Hub best-practices CSPA, or an AWS baseline
  posture assessment.
disable-model-invocation: true
---

# CSPA — AWS Foundational Security Best Practices

CSPA here means a Cloud Security Posture Assessment against AWS Foundational Security Best Practices (the Security Hub FSBP standard).

## Steps

1. Run `aws-connection-check`, then `aws-permission-check`. Stop when the key is not Prowler-ready.
2. Run `aws-service-inventory` and limit the scan to regions that contain services, unless the user wants every region.
3. Run the Prowler skill with:

```bash
python skills/aws-prowler-scan/scripts/run_prowler.py \
  --dir "<keys-folder>" \
  --compliance aws_foundational_security_best_practices_aws \
  --output output/cspa-fsbp
```

Add one `--region` flag per region from the inventory.

4. Write the report from the CSV summary, not from memory. Group failed checks by the FSBP areas in [reference.md](reference.md). For each failed check include severity, region, check id, title, and the remediation sentence from the output.
5. End with a short ordered fix list: critical and high first, one action per check, using Prowler's remediation text.

If the compliance id is rejected, run `--list-compliance` and use the FSBP id that Prowler prints.
