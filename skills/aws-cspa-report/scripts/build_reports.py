#!/usr/bin/env python3
"""Build a dashboard-style Excel workbook, Word report, and executive summary.

Reads Prowler CSV output. Optional narrative.json supplies plain-language text.
Does not print resource ARNs.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
from collections import Counter
from datetime import date

SEVERITY_ORDER = ("critical", "high", "medium", "low", "informational")
SEVERITY_FILL = {
    "critical": "8C1D18",
    "high": "C65911",
    "medium": "BF8F00",
    "low": "2F5496",
    "informational": "5B5B5B",
    "passed": "548235",
    "failed": "8C1D18",
    "manual": "7F6000",
}


def read_csv(path: str) -> list[dict]:
    with open(path, newline="", encoding="utf-8-sig") as handle:
        sample = handle.read(4096)
        handle.seek(0)
        try:
            dialect = csv.Sniffer().sniff(sample, delimiters=",;\t")
        except csv.Error:
            dialect = csv.excel
        return list(csv.DictReader(handle, dialect=dialect))


def pick(row: dict, *names: str) -> str:
    lowered = {(key or "").lower(): value for key, value in row.items()}
    for name in names:
        value = lowered.get(name.lower())
        if value not in (None, ""):
            return str(value).strip()
    return ""


def find_csvs(folder: str) -> tuple[list[str], list[str]]:
    main, compliance = [], []
    for root, _dirs, files in os.walk(folder):
        for name in files:
            if not name.lower().endswith(".csv"):
                continue
            path = os.path.join(root, name)
            if os.path.basename(root).lower() == "compliance":
                compliance.append(path)
            else:
                main.append(path)
    return sorted(main), sorted(compliance)


def load_findings(folder: str) -> list[dict]:
    main, _compliance = find_csvs(folder)
    findings = []
    for path in main:
        for row in read_csv(path):
            status = pick(row, "STATUS", "status", "Status").upper()
            if not status:
                continue
            findings.append(
                {
                    "status": status,
                    "severity": pick(row, "SEVERITY", "severity").lower() or "informational",
                    "service": pick(row, "SERVICE_NAME", "service", "ServiceName") or "other",
                    "region": pick(row, "REGION", "region") or "global",
                    "check_id": pick(row, "CHECK_ID", "check_id", "CheckID"),
                    "title": pick(row, "CHECK_TITLE", "check_title", "CheckTitle"),
                    "detail": pick(row, "STATUS_EXTENDED", "status_extended", "DESCRIPTION"),
                    "fix": pick(
                        row,
                        "REMEDIATION_RECOMMENDATION_TEXT",
                        "remediation_recommendation_text",
                    ),
                    "account": pick(row, "ACCOUNT_UID", "account_uid", "ACCOUNT_ID"),
                    "resource": pick(row, "RESOURCE_UID", "resource_uid", "RESOURCE_NAME"),
                }
            )
    return findings


def posture_label(failed_severity: Counter) -> str:
    if failed_severity.get("critical"):
        return "Critical issues need action before other work."
    if failed_severity.get("high"):
        return "High-severity issues need action in this cycle."
    if failed_severity.get("medium") or failed_severity.get("low"):
        return "No critical or high failures. Medium and low items remain."
    return "No failed findings in this scan."


def build_model(findings: list[dict], narrative: dict | None) -> dict:
    narrative = narrative or {}
    status = Counter(item["status"] for item in findings)
    failed = [item for item in findings if item["status"] == "FAIL"]
    failed_severity = Counter(item["severity"] for item in failed)
    by_service = Counter(item["service"] for item in failed)
    by_region = Counter(item["region"] for item in failed)
    passed = status.get("PASS", 0)
    fail_n = status.get("FAIL", 0)
    decided = passed + fail_n
    pass_rate = round(100 * passed / decided, 1) if decided else 0

    grouped: dict[tuple, dict] = {}
    for item in failed:
        key = (item["check_id"], item["region"], item["severity"])
        bucket = grouped.setdefault(
            key,
            {
                "check_id": item["check_id"],
                "title": item["title"],
                "severity": item["severity"],
                "service": item["service"],
                "region": item["region"],
                "detail": item["detail"],
                "fix": item["fix"],
                "resources": 0,
            },
        )
        bucket["resources"] += 1
        if len(item["detail"]) > len(bucket["detail"]):
            bucket["detail"] = item["detail"]
        if len(item["fix"]) > len(bucket["fix"]):
            bucket["fix"] = item["fix"]

    checks = narrative.get("checks") or {}
    rows = []
    for bucket in grouped.values():
        prose = checks.get(bucket["check_id"]) or {}
        rows.append(
            {
                **bucket,
                "what_we_found": prose.get("what_we_found") or bucket["title"] or bucket["check_id"],
                "why_it_matters": prose.get("why_it_matters") or bucket["detail"] or "The scan marked this control as failed.",
                "what_to_do": prose.get("what_to_do") or bucket["fix"] or "Follow the remediation in the scan output.",
            }
        )
    rank = {name: index for index, name in enumerate(SEVERITY_ORDER)}
    rows.sort(key=lambda item: (rank.get(item["severity"], 9), -item["resources"], item["service"]))

    account = next((item["account"] for item in findings if item["account"]), "")
    return {
        "account": narrative.get("account_label") or account or "AWS account",
        "account_id": account,
        "framework": narrative.get("framework") or "AWS security scan",
        "scan_date": narrative.get("scan_date") or date.today().isoformat(),
        "status": dict(status),
        "passed": passed,
        "failed": fail_n,
        "manual": status.get("MANUAL", 0),
        "severity": {name: failed_severity.get(name, 0) for name in SEVERITY_ORDER},
        "pass_rate": pass_rate,
        "by_service": by_service.most_common(12),
        "by_region": by_region.most_common(12),
        "posture_line": narrative.get("posture_line") or posture_label(failed_severity),
        "executive_summary": narrative.get("executive_summary")
        or [
            f"This review covers {narrative.get('framework') or 'the AWS scan'} for {narrative.get('account_label') or account or 'the account'}.",
            posture_label(failed_severity),
            "The dashboard workbook lists each failed control, where it showed up, and the fix from the scan.",
        ],
        "actions": narrative.get("actions")
        or [
            {
                "title": row["what_we_found"],
                "detail": row["what_to_do"],
            }
            for row in rows
            if row["severity"] in ("critical", "high")
        ][:8],
        "findings": rows,
    }


def extract_payload(model: dict) -> dict:
    unique = {}
    for row in model["findings"]:
        unique.setdefault(
            row["check_id"],
            {
                "severity": row["severity"],
                "service": row["service"],
                "title": row["title"],
                "detail": row["detail"][:500],
                "fix": row["fix"][:500],
                "regions": [],
                "resources": 0,
            },
        )
        entry = unique[row["check_id"]]
        if row["region"] not in entry["regions"]:
            entry["regions"].append(row["region"])
        entry["resources"] += row["resources"]
    return {
        "account_id": model["account_id"],
        "counts": {
            "passed": model["passed"],
            "failed": model["failed"],
            "manual": model["manual"],
            "pass_rate": model["pass_rate"],
            "severity": model["severity"],
        },
        "checks": unique,
    }


def _fill(cell, color: str, font_color: str = "FFFFFF", bold: bool = True):
    from openpyxl.styles import Alignment, Font, PatternFill

    cell.fill = PatternFill("solid", fgColor=color)
    cell.font = Font(color=font_color, bold=bold, name="Calibri", size=12)
    cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)


def write_xlsx(model: dict, path: str) -> None:
    from openpyxl import Workbook
    from openpyxl.chart import BarChart, Reference
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter

    wb = Workbook()
    dash = wb.active
    dash.title = "Dashboard"
    dash.sheet_view.showGridLines = False
    dash["A1"] = "Cloud security posture"
    dash["A1"].font = Font(name="Calibri", size=20, bold=True, color="1F4E79")
    dash.merge_cells("A1:H1")
    dash["A2"] = f"{model['account']}   ·   {model['framework']}   ·   {model['scan_date']}"
    dash["A2"].font = Font(name="Calibri", size=12, color="595959")
    dash.merge_cells("A2:H2")
    dash["A3"] = model["posture_line"]
    dash["A3"].font = Font(name="Calibri", size=12, italic=True)
    dash.merge_cells("A3:H3")

    cards = [
        (1, "Passed", model["passed"], SEVERITY_FILL["passed"]),
        (2, "Failed", model["failed"], SEVERITY_FILL["failed"]),
        (3, "Manual", model["manual"], SEVERITY_FILL["manual"]),
        (4, "Critical", model["severity"]["critical"], SEVERITY_FILL["critical"]),
        (5, "High", model["severity"]["high"], SEVERITY_FILL["high"]),
        (6, "Medium", model["severity"]["medium"], SEVERITY_FILL["medium"]),
        (7, "Low", model["severity"]["low"], SEVERITY_FILL["low"]),
        (8, "Pass rate", f"{model['pass_rate']}%", "1F4E79"),
    ]
    for col, label, value, color in cards:
        label_cell = dash.cell(5, col, label)
        value_cell = dash.cell(6, col, value)
        _fill(label_cell, color)
        _fill(value_cell, color)
        value_cell.font = Font(name="Calibri", size=18, bold=True, color="FFFFFF")
        dash.column_dimensions[get_column_letter(col)].width = 16
    dash.row_dimensions[6].height = 28

    dash["A8"] = "Failed findings by service"
    dash["E8"] = "Failed findings by region"
    dash["A8"].font = Font(bold=True, size=13, color="1F4E79")
    dash["E8"].font = Font(bold=True, size=13, color="1F4E79")
    dash["A9"] = "Service"
    dash["B9"] = "Failed"
    dash["E9"] = "Region"
    dash["F9"] = "Failed"
    for cell in (dash["A9"], dash["B9"], dash["E9"], dash["F9"]):
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = PatternFill("solid", fgColor="1F4E79")
    for index, (service, count) in enumerate(model["by_service"], start=10):
        dash.cell(index, 1, service)
        dash.cell(index, 2, count)
    for index, (region, count) in enumerate(model["by_region"], start=10):
        dash.cell(index, 5, region)
        dash.cell(index, 6, count)

    chart = BarChart()
    chart.type = "col"
    chart.title = "Failed by severity"
    chart.y_axis.title = None
    chart.style = 10
    sev_row = 10 + max(len(model["by_service"]), len(model["by_region"]), 1) + 2
    dash.cell(sev_row, 1, "Severity")
    dash.cell(sev_row, 2, "Failed")
    for offset, name in enumerate(("critical", "high", "medium", "low"), start=1):
        dash.cell(sev_row + offset, 1, name.capitalize())
        dash.cell(sev_row + offset, 2, model["severity"][name])
    data = Reference(dash, min_col=2, min_row=sev_row, max_row=sev_row + 4)
    cats = Reference(dash, min_col=1, min_row=sev_row + 1, max_row=sev_row + 4)
    chart.add_data(data, titles_from_data=True)
    chart.set_categories(cats)
    chart.shape = 4
    chart.legend = None
    dash.add_chart(chart, f"A{sev_row + 6}")

    note_row = sev_row + 20
    dash.cell(note_row, 1, "What this means").font = Font(bold=True, size=13, color="1F4E79")
    for offset, paragraph in enumerate(model["executive_summary"], start=1):
        cell = dash.cell(note_row + offset, 1, paragraph)
        cell.alignment = Alignment(wrap_text=True, vertical="top")
        dash.merge_cells(start_row=note_row + offset, start_column=1, end_row=note_row + offset, end_column=8)
        dash.row_dimensions[note_row + offset].height = 32

    findings = wb.create_sheet("Findings")
    headers = ["Priority", "Service", "Region", "Affected resources", "What we found", "Why it matters", "What to do", "Check"]
    for col, header in enumerate(headers, start=1):
        cell = findings.cell(1, col, header)
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = PatternFill("solid", fgColor="1F4E79")
    for index, row in enumerate(model["findings"], start=2):
        values = [
            row["severity"].capitalize(),
            row["service"],
            row["region"],
            row["resources"],
            row["what_we_found"],
            row["why_it_matters"],
            row["what_to_do"],
            row["check_id"],
        ]
        for col, value in enumerate(values, start=1):
            cell = findings.cell(index, col, value)
            cell.alignment = Alignment(wrap_text=True, vertical="top")
        color = SEVERITY_FILL.get(row["severity"])
        if color:
            findings.cell(index, 1).fill = PatternFill("solid", fgColor=color)
            findings.cell(index, 1).font = Font(color="FFFFFF", bold=True)
    widths = [14, 18, 16, 20, 42, 42, 42, 32]
    for col, width in enumerate(widths, start=1):
        findings.column_dimensions[get_column_letter(col)].width = width
    findings.auto_filter.ref = f"A1:H{max(1, len(model['findings']) + 1)}"
    findings.freeze_panes = "A2"

    actions = wb.create_sheet("Actions")
    actions["A1"] = "Do these first"
    actions["A1"].font = Font(bold=True, size=14, color="1F4E79")
    actions["A2"] = "Action"
    actions["B2"] = "Detail"
    actions["A2"].font = Font(bold=True, color="FFFFFF")
    actions["B2"].font = Font(bold=True, color="FFFFFF")
    actions["A2"].fill = PatternFill("solid", fgColor="1F4E79")
    actions["B2"].fill = PatternFill("solid", fgColor="1F4E79")
    for index, action in enumerate(model["actions"], start=3):
        actions.cell(index, 1, action.get("title", ""))
        actions.cell(index, 2, action.get("detail", ""))
        actions.cell(index, 2).alignment = Alignment(wrap_text=True)
    actions.column_dimensions["A"].width = 48
    actions.column_dimensions["B"].width = 80
    wb.save(path)


def _add_kpi_table(doc, model: dict) -> None:
    table = doc.add_table(rows=2, cols=8)
    table.style = "Table Grid"
    labels = ["Passed", "Failed", "Manual", "Critical", "High", "Medium", "Low", "Pass rate"]
    values = [
        model["passed"],
        model["failed"],
        model["manual"],
        model["severity"]["critical"],
        model["severity"]["high"],
        model["severity"]["medium"],
        model["severity"]["low"],
        f"{model['pass_rate']}%",
    ]
    for index, label in enumerate(labels):
        table.rows[0].cells[index].text = label
        table.rows[1].cells[index].text = str(values[index])


def write_report_docx(model: dict, path: str) -> None:
    from docx import Document

    doc = Document()
    doc.add_heading("Cloud security posture report", 0)
    doc.add_paragraph(f"{model['account']}  ·  {model['framework']}  ·  {model['scan_date']}")
    doc.add_paragraph(model["posture_line"])
    doc.add_heading("Dashboard", 1)
    _add_kpi_table(doc, model)
    doc.add_heading("Executive summary", 1)
    for paragraph in model["executive_summary"]:
        doc.add_paragraph(paragraph)
    doc.add_heading("Where the failures are", 1)
    doc.add_paragraph("By service")
    for service, count in model["by_service"]:
        doc.add_paragraph(f"{service}: {count} failed finding groups", style="List Bullet")
    doc.add_paragraph("By region")
    for region, count in model["by_region"]:
        doc.add_paragraph(f"{region}: {count} failed finding groups", style="List Bullet")
    doc.add_heading("What to do first", 1)
    for action in model["actions"]:
        doc.add_paragraph(action.get("title", ""), style="List Number")
        doc.add_paragraph(action.get("detail", ""))
    doc.add_heading("Findings", 1)
    current = None
    for row in model["findings"]:
        if row["severity"] != current:
            current = row["severity"]
            doc.add_heading(current.capitalize(), 2)
        doc.add_paragraph(row["what_we_found"], style="List Bullet")
        doc.add_paragraph(f"Why it matters: {row['why_it_matters']}")
        doc.add_paragraph(
            f"Where: {row['region']} · {row['service']} · {row['resources']} resource(s). {row['what_to_do']}"
        )
    doc.add_paragraph(
        "Figures on the dashboard match this report. Check identifiers are in the Excel findings sheet."
    )
    doc.save(path)


def write_exec_docx(model: dict, path: str) -> None:
    from docx import Document

    doc = Document()
    doc.add_heading("Executive summary", 0)
    doc.add_paragraph(f"{model['account']}  ·  {model['framework']}  ·  {model['scan_date']}")
    doc.add_paragraph(model["posture_line"])
    _add_kpi_table(doc, model)
    for paragraph in model["executive_summary"]:
        doc.add_paragraph(paragraph)
    doc.add_heading("Do these first", 1)
    for action in model["actions"][:5]:
        doc.add_paragraph(action.get("title", ""), style="List Number")
        doc.add_paragraph(action.get("detail", ""))
    if not model["actions"]:
        doc.add_paragraph("This scan did not produce failed findings to act on.")
    doc.add_paragraph(
        "The accompanying workbook holds the same scorecards, service and region breakdown, and the full finding list."
    )
    doc.save(path)


def main() -> int:
    parser = argparse.ArgumentParser(description="Build CSPA dashboard reports")
    parser.add_argument("--scan-dir", required=True)
    parser.add_argument("--narrative")
    parser.add_argument("--extract")
    parser.add_argument("--out")
    args = parser.parse_args()

    findings = load_findings(args.scan_dir)
    if not findings:
        print(f"No Prowler CSV rows under {args.scan_dir}", flush=True)
        return 1
    narrative = None
    if args.narrative:
        with open(args.narrative, encoding="utf-8") as handle:
            narrative = json.load(handle)
    model = build_model(findings, narrative)

    if args.extract:
        os.makedirs(os.path.dirname(os.path.abspath(args.extract)) or ".", exist_ok=True)
        with open(args.extract, "w", encoding="utf-8") as handle:
            json.dump(extract_payload(model), handle, indent=2)
        print(f"Wrote {args.extract}")

    if args.out:
        os.makedirs(args.out, exist_ok=True)
        xlsx = os.path.join(args.out, "CSPA-Dashboard.xlsx")
        report = os.path.join(args.out, "CSPA-Report.docx")
        summary = os.path.join(args.out, "CSPA-Executive-Summary.docx")
        write_xlsx(model, xlsx)
        write_report_docx(model, report)
        write_exec_docx(model, summary)
        print(xlsx)
        print(report)
        print(summary)
        if not args.narrative:
            print("Rendered with scan text only. Add --narrative before sending the report.")
    elif not args.extract:
        print("Pass --extract, --out, or both.", flush=True)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
