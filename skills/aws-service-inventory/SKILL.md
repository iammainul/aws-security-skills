---
name: aws-service-inventory
description: >-
  Lists enabled AWS regions and the services in use in each region, plus
  global S3, CloudFront, Route 53, and IAM counts. Use when the user asks
  which regions or services an account uses, what is deployed where, or
  wants scope before a CSPA or Prowler scan.
disable-model-invocation: true
---

# AWS Region and Service Inventory

Run `aws-connection-check` first. If that fails, stop.

## Steps

1. Run the inventory script from this skill directory:

```bash
python skills/aws-service-inventory/scripts/inventory_services.py --dir "<keys-folder>" --out output/inventory.json
```

Narrow a long account with repeatable `--region us-east-1`.

2. The script uses `ec2:DescribeRegions` for enabled regions (`opt-in-not-required` and `opted-in` only). Per region it counts resources with the Resource Groups Tagging API. If that API is denied, it falls back to a short describe/list set (VPC, EC2, RDS, Lambda, load balancers, ECS, EKS, DynamoDB, SNS, SQS).
3. Global calls: S3 bucket count, CloudFront distributions, Route 53 zones, IAM user/role counts.
4. Tell the user:
   - Enabled regions that contain services, with service names and counts.
   - Enabled regions with no hits (say these may still have untagged resources).
   - Global service counts.
   - Any access errors, without dumping ARNs.

Tagging inventory misses untagged resources. Say that when a region looks empty but the account is known to be active. Use the service list to choose Prowler `--region` values instead of scanning every region by default.

Do not commit `output/inventory.json`.
