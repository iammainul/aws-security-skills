---
name: aws-cspa-review
description: >-
  Runs a Cloud Security Posture Assessment by chaining AWS connection,
  permission, region and service inventory, and a Prowler compliance scan,
  then writes findings and recommendations. Use when the user asks for a
  CSPA, a combined AWS security review, or posture findings with fixes.
disable-model-invocation: true
---

# CSPA Review

Orchestrate the other skills in this pack. Do not reimplement their scripts.

CSPA means Cloud Security Posture Assessment. Default framework is AWS Foundational Security Best Practices. Add CIS or the Well-Architected Security Pillar only when the user asks for them or asks for a full CSPA.

## Steps

1. `aws-connection-check`. Stop on auth or network failure.
2. `aws-permission-check`. If verdict is `NOT_READY`, send the permission gaps and do not scan.
3. `aws-service-inventory`. Choose regions that show services.
4. Pick the scan:
   - FSBP (default): follow `aws-cspa-fsbp`
   - CIS: follow `aws-cspa-cis`
   - Well-Architected Security Pillar: follow `aws-cspa-well-architected`
   - Full CSPA: one Prowler run with all three `--compliance` flags, then write three short sections
5. Recommendations come from Prowler remediation text, ordered by severity. Do not add write or admin changes that the finding does not ask for.
6. Follow `aws-cspa-report` to write the Excel dashboard, Word report, and executive summary. Keep scan files and those reports under `output/` and out of git. In chat, give the three file paths plus the posture line. Leave ARNs out unless asked.

Skill scripts live next to each other under `skills/` so the folder can be copied as one pack.
