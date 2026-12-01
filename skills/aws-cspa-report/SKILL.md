---
name: aws-cspa-report
description: >-
  Turns a Prowler CSPA scan into a dashboard-style Excel workbook, a Word
  report, and a one-page executive summary in plain language. Use when the
  user asks for a human-readable report, Excel, Word, an executive summary,
  or a dashboard write-up of AWS security findings.
disable-model-invocation: true
---

# CSPA Report

Produce three files that match the scan dashboard: scorecards, severity, services, and regions. Write them for a reader who will not open the raw CSV.

Run this after `aws-prowler-scan` or `aws-cspa-review`. Do not invent findings that are not in the scan output.

## Files to deliver

Write all three under `output/reports/<account-label>/` (gitignored):

- `CSPA-Dashboard.xlsx` — dashboard sheet plus findings and actions
- `CSPA-Report.docx` — full narrative report
- `CSPA-Executive-Summary.docx` — one to two pages for a leadership reader

## Steps

1. Point `--scan-dir` at the Prowler output folder (the directory that contains the CSV and any `compliance/` files).
2. Extract the finding list:

```bash
python skills/aws-cspa-report/scripts/build_reports.py --scan-dir output/prowler/<label> --extract output/reports/<label>/findings.json
```

3. Write `output/reports/<label>/narrative.json` from that extract. Follow [reference.md](reference.md). Cover every critical and high check id. Use the check title, status detail, and remediation as facts. Rewrite them in plain sentences. Do not add risks the scan did not report.
4. Render:

```bash
python skills/aws-cspa-report/scripts/build_reports.py --scan-dir output/prowler/<label> --narrative output/reports/<label>/narrative.json --out output/reports/<label>
```

5. Open the Excel dashboard sheet and the executive summary and check that the passed, failed, and severity counts match the extract. Then tell the user the three paths.

If `python-docx` or `openpyxl` is missing: `python -m pip install openpyxl python-docx`.

Leave resource ARNs out of the prose. A resource count is enough unless the user asks for identifiers.
