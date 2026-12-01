# Prowler flags for this pack

Image: `prowlercloud/prowler:stable` (legacy `toniblyx/prowler` is only a mirror).

The runner always sets `--ignore-exit-code-3`, `--no-banner`, `--no-color`, and `--output-formats csv json-ocsf html`.

## Compliance ids

Confirm with `run_prowler.py --list-compliance` if a scan says the id is unknown.

| Review | Prowler id |
|--------|------------|
| AWS Foundational Security Best Practices | `aws_foundational_security_best_practices_aws` |
| CIS AWS Foundations 5.0 | `cis_5.0_aws` |
| CIS AWS Foundations 7.0 (newer) | `cis_7.0_aws` |
| Well-Architected Security Pillar | `aws_well_architected_framework_security_pillar_aws` |

Default CIS in the CIS skill is `cis_5.0_aws`. Switch to `cis_7.0_aws` when the user asks for the latest benchmark and `--list-compliance` shows it.

## Docs

- Install and Docker: https://hub.docker.com/r/prowlercloud/prowler
- Compliance: https://docs.prowler.com/user-guide/compliance/tutorials/compliance
- Catalog: https://registry.prowler.com/compliances?provider=aws

HTML is for the user to open locally. Chat summaries come from the CSV via `summarize_output.py`.
