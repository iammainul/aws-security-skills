---
name: aws-permission-check
description: >-
  Checks AWS IAM policies and live read APIs against Prowler and Nessus
  scanner requirements, including MFA explicit denies. Use when the user
  asks whether credentials have the right permissions, are scanner-ready,
  or why a security scan would fail.
disable-model-invocation: true
---

# AWS Permission Check

Run `aws-connection-check` first. A successful STS call is not scanner access.

## Steps

1. Run:

```bash
python skills/aws-permission-check/scripts/check_permissions.py --dir "<keys-folder>" --region us-east-1 --out output/permissions.json
```

Use the region where the workload actually runs so regional probes are meaningful.

2. Read `suitability.verdict` for each account.

| Verdict | Meaning |
|---------|---------|
| READY | Useful read APIs succeed and MFA is not denying the key |
| PARTIAL | Some reads work; coverage will be incomplete |
| NOT_READY | Auth works and almost all reads are denied |
| AUTH_FAILED | Key cannot call STS |

3. Prowler-ready means `SecurityAudit` + `ViewOnlyAccess`, or `ReadOnlyAccess`, or `AdministratorAccess`, at least 8 useful probes, and no MFA enforce deny. Nessus-ready means `ReadOnlyAccess` or `AdministratorAccess` or 10+ useful probes, with the same MFA rule.
4. Report attached policy names, failed probe names, and deny policy ARNs. A service error that is not AccessDenied (for example Security Hub not enabled) counts as allowed.
5. Recommendations, in this order, only for gaps you actually saw:
   - If an MFA enforce policy explicit-denies the key, ask for a scanner user or role exempt from that deny. Static keys cannot complete MFA session checks.
   - For Prowler, attach `SecurityAudit` and `ViewOnlyAccess`.
   - For Nessus AWS compliance, attach `ReadOnlyAccess`.
   - If `AdministratorAccess` is present, say it will scan but is broader than a read-only scanner.

Policy ARNs and the stakeholder note are in [reference.md](reference.md). Do not paste secret keys into that note.
