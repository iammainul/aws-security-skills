# Security Pillar questions

Use these groupings. AWS numbers the questions in the Security Pillar; if a Prowler row names a SEC id, keep that id.

https://docs.aws.amazon.com/wellarchitected/latest/security-pillar/welcome.html

| Question | Topic |
|----------|--------|
| Operate securely | Account contacts, root, org guardrails |
| Identities | IAM users, roles, federation |
| Permissions | Least privilege, access analyzer |
| Detection | CloudTrail, GuardDuty, Security Hub, alarms |
| Network protection | VPC, security groups, public exposure |
| Compute protection | IMDSv2, patch, hardening |
| Data classification and protection | Encryption at rest and in transit, public buckets, KMS |
| Incident response | Backup, playbooks, response tooling the checks can see |

## Report shape

```text
Account
Fail counts by severity
Findings by question (check id, title, region, fix)
Fix order
```
