# Report shape and voice

The Excel **Dashboard** sheet is the layout. The Word report and the executive summary use the same figures, in the same order.

## Dashboard sections

1. Title, account, framework, scan date
2. Scorecards: Passed, Failed, Manual, Critical, High, Medium, Low, and pass rate among pass+fail
3. Failed findings by service
4. Failed findings by region
5. Plain-language "what this means"
6. Findings sheet: what we found, why it matters, what to do
7. Actions sheet: ordered fixes

## narrative.json

```json
{
  "account_label": "Production",
  "framework": "AWS Foundational Security Best Practices",
  "posture_line": "One sentence on overall posture.",
  "executive_summary": [
    "Short paragraph on what was reviewed.",
    "Short paragraph on the main risk.",
    "Short paragraph on what to do first."
  ],
  "actions": [
    {"title": "Turn on MFA for the root user", "detail": "One or two sentences."}
  ],
  "checks": {
    "iam_root_mfa_enabled": {
      "what_we_found": "The root user can sign in without a second factor.",
      "why_it_matters": "Anyone with that password has full control of the account.",
      "what_to_do": "Turn on a hardware or virtual MFA device for root and store the recovery codes offline."
    }
  }
}
```

`actions` should be the top fixes, five to eight items, critical and high first. Do not list one action per resource.

## Voice

- Say what is wrong, why a person should care, and the next step.
- Use the scan's remediation as the fix. Do not invent a different control.
- Keep check ids out of the executive summary. They belong in the Excel findings sheet.
- Do not use the words leverage, delve, robust, or landscape.
- If a severity has zero failures, say so in one line. Do not pad the section.

## Counts

Take counts from the script extract. Do not recompute them by hand and do not round a pass rate differently from the Dashboard sheet.
