"""Write escaped, offline reports and a review queue."""
from __future__ import annotations
import csv
import html
import json
from pathlib import Path
from typing import Any


def md(value: Any) -> str:
    # Escape HTML and Markdown table/control syntax from untrusted input.
    value = html.escape(str(value), quote=True).replace("\n", " ").replace("\r", " ")
    for char in ("\\", "`", "|", "[", "]", "*", "_", "~"):
        value = value.replace(char, "\\" + char)
    return value


def csv_safe(value: Any) -> str:
    value = str(value)
    return "'" + value if value.lstrip().startswith(("=", "+", "-", "@")) or value.startswith(("\t", "\r", "\n")) else value


def write_reports(report: dict[str, Any], out: Path) -> None:
    # Reports are sensitive evidence. Refuse to overwrite a run directory.
    out.mkdir(parents=True, exist_ok=False)
    (out / "report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False) + "\n", encoding="utf-8")
    summary = report["summary"]
    scope = "SYNTHETIC DEMONSTRATION — NOT RESEARCH RESULTS" if report["synthetic"] else "USER-SUPPLIED DATA — NOT INDEPENDENTLY VERIFIED"
    lines = ["# Detection Evidence Kit", "", f"**{scope}**", "", f"Dataset: {md(report['dataset_label'])}", "", f"Tool version: {report['tool_version']}", "", "## Summary", "", f"Tests: {summary['tests']} · Alerts: {summary['alerts']}", "", f"Reviewer-supported adversary cases: {summary['reviewer_supported_adversary_tests']} / {summary['eligible_adversary_tests']} eligible cases.", "", "This is a test-case accounting measure, not detection accuracy or ATT&CK coverage.", "", "| Test | Scenario | Kind | Outcome | Candidates |", "|---|---|---|---|---|"]
    for result in report["results"]:
        lines.append("| " + " | ".join(md(v) for v in [result["test_id"], result["scenario"], result["kind"], result["outcome"], len(result["candidates"])]) + " |")
    lines += ["", "## Evidence details", ""]
    for result in report["results"]:
        lines += [f"### {md(result['test_id'])}: {md(result['scenario'])}", "", f"Outcome: **{md(result['outcome'])}**. {md(result['reason'])}", "", f"Asset: {md(result['asset_id'])}. Window: {md(result['started_at'])} to {md(result['ended_at'])}. Expected rules: {md(', '.join(result['expected_rule_ids']))}.", ""]
        if result["notes"]:
            lines += [f"Test notes: {md(result['notes'])}", ""]
        for candidate in result["candidates"]:
            lines += [f"- Alert {md(candidate['alert_id'])}; rule {md(candidate['rule_id'])}; {md(candidate['timestamp'])}; decision **{md(candidate['decision'])}**; reviewer: {md(candidate['reviewer'] or 'not supplied')}. Shared with: {md(', '.join(candidate['shared_with_tests']) or 'none')}. {md(candidate['rationale'])}"]
        lines.append("")
    lines += ["## Limitations", ""] + [f"- {md(v)}" for v in report["limitations"]]
    lines += ["", "## Input manifest", "", "File hashes identify the bytes supplied to this run, not their authenticity.", ""]
    for name, info in report["inputs"].items():
        lines.append(f"- {md(name)}: `{info['sha256']}` ({info['bytes']} bytes)")
    (out / "report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    e = lambda v: html.escape(str(v), quote=True)
    table = "".join(f"<tr><td>{e(r['test_id'])}</td><td>{e(r['scenario'])}</td><td>{e(r['kind'])}</td><td><code>{e(r['outcome'])}</code></td><td>{len(r['candidates'])}</td></tr>" for r in report["results"])
    details = []
    for r in report["results"]:
        alerts = "".join(f"<tr><td>{e(c['alert_id'])}</td><td>{e(c['rule_id'])}</td><td>{e(c['timestamp'])}</td><td>{e(c['decision'])}</td><td>{e(c['reviewer'] or '—')}</td><td>{e(', '.join(c['shared_with_tests']) or 'none')}</td><td>{e(c['rationale'])}</td></tr>" for c in r["candidates"])
        details.append(f"<details><summary>{e(r['test_id'])} — {e(r['scenario'])}</summary><p>{e(r['reason'])}</p><p>Asset: {e(r['asset_id'])} · {e(r['started_at'])} to {e(r['ended_at'])}</p><p>{e(r['notes'])}</p><div class='scroll'><table><thead><tr><th>Alert</th><th>Rule</th><th>Time</th><th>Decision</th><th>Reviewer</th><th>Shared with</th><th>Rationale</th></tr></thead><tbody>{alerts}</tbody></table></div></details>")
    page = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"><title>Detection Evidence Kit — report</title><style>
body{font:16px/1.6 system-ui,sans-serif;margin:0;background:#f5f5f3;color:#202623}main{max-width:1120px;margin:40px auto;padding:0 24px}h1{font-size:38px;letter-spacing:-1.5px;margin-bottom:0}h2{margin-top:36px}header{border-bottom:2px solid #202623;padding-bottom:24px}.kicker{letter-spacing:2px;font-size:12px;font-weight:700}.notice{border:1px solid #787e79;padding:14px 18px;background:#fff;font-weight:600}.metrics{display:flex;gap:20px;flex-wrap:wrap;margin:24px 0}.metric{background:#fff;padding:18px 24px;flex:1;min-width:170px}.value{font-size:32px;font-weight:700;display:block}.label{font-size:13px;color:#505852}table{width:100%;border-collapse:collapse;background:white;text-align:left}th,td{padding:12px;border-bottom:1px solid #ddd;vertical-align:top}th{font-size:12px;text-transform:uppercase;letter-spacing:.7px}td{font-size:14px}code{font-size:12px;overflow-wrap:anywhere}.scroll{overflow-x:auto}details{background:#fff;padding:16px;margin:12px 0}summary{cursor:pointer;font-weight:600}.foot{font-size:13px;color:#505852;margin:28px 0}pre{white-space:pre-wrap;word-break:break-all}li{margin:8px 0}@media print{body{background:#fff}main{margin:0}details{break-inside:avoid}}
</style></head><body><main>"""
    page += f"<header><div class='kicker'>OFFLINE SECURITY EVIDENCE · VERSION {e(report['tool_version'])}</div><h1>Detection Evidence Kit</h1><p>{e(report['dataset_label'])}</p></header><p class='notice'>{e(scope)}</p>"
    page += f"<div class='metrics'><div class='metric'><span class='value'>{summary['tests']}</span><span class='label'>Test cases</span></div><div class='metric'><span class='value'>{summary['alerts']}</span><span class='label'>Input alerts</span></div><div class='metric'><span class='value'>{summary['reviewer_supported_adversary_tests']} / {summary['eligible_adversary_tests']}</span><span class='label'>Reviewer-supported / eligible adversary cases</span></div><div class='metric'><span class='value'>{summary['shared_alerts']}</span><span class='label'>Alerts linked to overlapping tests</span></div></div>"
    page += "<p>These are case counts, not detector accuracy. A candidate is a correlation; support depends on a supplied human review.</p><h2>Test outcomes</h2><div class='scroll'><table><thead><tr><th>Test</th><th>Scenario</th><th>Kind</th><th>Outcome</th><th>Candidates</th></tr></thead><tbody>" + table + "</tbody></table></div><h2>Evidence and reviews</h2>" + "".join(details)
    page += "<h2>Limitations</h2><ul>" + "".join(f"<li>{e(v)}</li>" for v in report["limitations"]) + "</ul>"
    page += "<h2>Input fingerprints</h2><pre>" + e(json.dumps(report["inputs"], indent=2)) + "</pre><p class='foot'>Generated locally. No scripts, external assets or telemetry. Input assertions and reviewer identity are not independently authenticated.</p></main></body></html>"
    (out / "report.html").write_text(page, encoding="utf-8")
    with (out / "results.csv").open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(["test_id", "scenario", "kind", "outcome", "candidate_count", "eligible"])
        for r in report["results"]:
            writer.writerow([csv_safe(v) for v in (r["test_id"], r["scenario"], r["kind"], r["outcome"], len(r["candidates"]), r["eligible"])])
    with (out / "review_queue.csv").open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(["test_id", "alert_id", "decision", "reviewer", "rationale"])
        for r in report["results"]:
            for c in r["candidates"]:
                if c["decision"] == "unreviewed":
                    writer.writerow([r["test_id"], c["alert_id"], "uncertain", "", ""])
