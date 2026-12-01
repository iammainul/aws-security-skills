# FSBP areas

Map each failed check's service into one area. AWS documents the standard as detective controls for account and resource configuration.

https://docs.aws.amazon.com/securityhub/latest/userguide/fsbp-standard.html

| Area | Typical services in findings |
|------|------------------------------|
| Identity and access | IAM, account, SSO, secrets |
| Logging | CloudTrail, Config, S3 access logging |
| Detection | Security Hub, GuardDuty, Detective, CloudWatch alarms |
| Data protection | S3, EBS, RDS, KMS, Secrets Manager |
| Infrastructure | EC2, VPC, security groups, ELB, Lambda |
| Incident response | IAM access analyzer findings called out as response gaps, backup, SSM |

Do not mark an area "pass" when Prowler returned no rows for it. Say it was not evidenced.

## Report shape

```text
Account
Regions scanned
Fail counts by severity
Findings (severity, area, check id, title, region, fix from Prowler)
Fix order
```
