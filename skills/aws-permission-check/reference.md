# Scanner permissions

## Prowler

Attach both:

- `arn:aws:iam::aws:policy/SecurityAudit`
- `arn:aws:iam::aws:policy/job-function/ViewOnlyAccess`

Optional extra read-only actions: a custom `prowler-additions-policy` copied from the current Prowler scan-role template. Do not invent extra write actions.

https://docs.prowler.com/user-guide/providers/aws/authentication

## Nessus AWS compliance

Prefer:

- `arn:aws:iam::aws:policy/ReadOnlyAccess`

Tenable's narrower example is `iam:List*` / `iam:Get*`, `ec2:Describe*`, and Describe/List/Get on Auto Scaling, ELB, CloudWatch, RDS, SNS, CloudTrail, Logs, KMS, and Config.

https://docs.tenable.com/nessus/compliance-checks-reference/Content/AWSIAMPolicy.htm

## MFA

`custom_MFA_enforce_policy` (or any identity policy whose deny mentions MFA and enforce) blocks long-lived access keys. Prowler and Nessus send the access key directly. Either exempt the scanner principal or issue a different principal without that deny.

## Note you can send

State which accounts connected, which verdict each got, the deny policy name if present, and the managed policies still missing. Ask for a read-only scanner principal and written approval of regions. Do not include secret keys.
