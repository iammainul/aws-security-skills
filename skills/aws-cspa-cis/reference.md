# CIS AWS Foundations sections

CIS publishes the benchmark. Prowler evaluates it. Section names below match the long-standing Foundations layout; requirement numbers differ by version, so cite the check id from the CSV rather than a memorized control number.

https://www.cisecurity.org/benchmark/amazon_web_services

| Section | Topic |
|---------|--------|
| 1 | IAM |
| 2 | Storage (S3 and related public-access settings) |
| 3 | Logging (CloudTrail and log storage) |
| 4 | Monitoring (alarms on security-relevant events) |
| 5 | Networking (security groups and exposed admin ports) |

## Report shape

```text
Benchmark version
Account
Fail counts by severity
Section 1..5 findings (check id, title, region, fix)
Fix order
```
