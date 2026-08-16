"""Report generation: HTML (human), JSON (dashboard), JUnit XML (CI)."""
from __future__ import annotations

import html
import json
import time
from pathlib import Path
from xml.sax.saxutils import escape

from .model import SEVERITY_RANK, Finding, Severity, Status

_STATUS_COLOR = {
    Status.FAIL: "#e5484d",
    Status.WARN: "#f5a623",
    Status.PASS: "#30a46c",
    Status.SKIP: "#8b8d98",
}


def summarize(findings: list[Finding]) -> dict:
    by_status: dict[str, int] = {}
    for f in findings:
        by_status[f.status.value] = by_status.get(f.status.value, 0) + 1
    worst = max((f.severity for f in findings if f.failed),
                key=lambda s: SEVERITY_RANK[s], default=Severity.INFO)
    return {
        "total": len(findings),
        "by_status": by_status,
        "failed": sum(1 for f in findings if f.failed),
        "worst_severity": worst.value,
    }


def write_json(findings: list[Finding], target: str, path: Path) -> None:
    payload = {
        "target": target,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "summary": summarize(findings),
        "findings": [
            {
                "test_id": f.test_id, "title": f.title, "status": f.status.value,
                "severity": f.severity.value, "evidence": f.evidence,
                "remediation": f.remediation, "duration_s": f.duration_s,
                "controls": [
                    {"framework": c.framework, "control": c.control, "title": c.title}
                    for c in f.controls
                ],
            }
            for f in findings
        ],
    }
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def write_junit(findings: list[Finding], path: Path) -> None:
    """Emit JUnit XML so CI can gate on FAIL findings."""
    failures = sum(1 for f in findings if f.failed)
    skipped = sum(1 for f in findings if f.status == Status.SKIP)
    lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        f'<testsuite name="5g-security-harness" tests="{len(findings)}" '
        f'failures="{failures}" skipped="{skipped}">',
    ]
    for f in findings:
        name = escape(f"{f.test_id}: {f.title}")
        lines.append(f'  <testcase classname="5g.security" name="{name}" '
                     f'time="{f.duration_s}">')
        if f.status == Status.FAIL:
            msg = escape(f"[{f.severity.value}] {f.evidence}", {'"': "&quot;"})
            lines.append(f'    <failure message="{msg}"/>')
        elif f.status == Status.SKIP:
            lines.append("    <skipped/>")
        lines.append("  </testcase>")
    lines.append("</testsuite>")
    path.write_text("\n".join(lines), encoding="utf-8")


def write_html(findings: list[Finding], target: str, path: Path) -> None:
    s = summarize(findings)
    ordered = sorted(
        findings,
        key=lambda f: (f.status != Status.FAIL, -SEVERITY_RANK[f.severity]),
    )
    rows = []
    for f in ordered:
        color = _STATUS_COLOR[f.status]
        ctrls = "<br>".join(
            f"<span class='ctrl'>{html.escape(c.framework)} "
            f"<b>{html.escape(c.control)}</b> — {html.escape(c.title)}</span>"
            for c in f.controls
        ) or "—"
        rows.append(f"""
      <tr>
        <td><code>{html.escape(f.test_id)}</code></td>
        <td>{html.escape(f.title)}</td>
        <td><span class="pill" style="background:{color}">{f.status.value.upper()}</span></td>
        <td>{f.severity.value}</td>
        <td class="ev">{html.escape(f.evidence)}</td>
        <td>{ctrls}</td>
        <td class="ev">{html.escape(f.remediation)}</td>
      </tr>""")

    doc = f"""<!doctype html><html><head><meta charset="utf-8">
<title>5G Security Testbed Report</title>
<style>
  body {{ font-family: -apple-system, Segoe UI, Roboto, sans-serif; margin: 2rem;
         color: #1a1a1a; background: #fafafa; }}
  h1 {{ margin-bottom: .2rem; }}
  .sub {{ color: #666; margin-bottom: 1.5rem; }}
  .cards {{ display: flex; gap: 1rem; margin-bottom: 1.5rem; flex-wrap: wrap; }}
  .card {{ background: #fff; border: 1px solid #e5e5e5; border-radius: 10px;
          padding: 1rem 1.4rem; min-width: 120px; }}
  .card b {{ font-size: 1.8rem; display: block; }}
  table {{ width: 100%; border-collapse: collapse; background: #fff;
          border-radius: 10px; overflow: hidden; box-shadow: 0 1px 3px rgba(0,0,0,.06); }}
  th, td {{ text-align: left; padding: .6rem .7rem; border-bottom: 1px solid #eee;
           vertical-align: top; font-size: .86rem; }}
  th {{ background: #f0f0f3; }}
  .ev {{ white-space: pre-wrap; max-width: 340px; color: #333; }}
  .pill {{ color: #fff; padding: .1rem .5rem; border-radius: 999px; font-size: .75rem; }}
  .ctrl {{ font-size: .78rem; color: #444; }}
  code {{ background: #f0f0f3; padding: 0 .25rem; border-radius: 4px; }}
</style></head><body>
  <h1>5G Security Micro Cloud Testbed — Report</h1>
  <div class="sub">Target: <code>{html.escape(target)}</code> ·
     Generated {time.strftime("%Y-%m-%d %H:%M:%S")}</div>
  <div class="cards">
    <div class="card"><b>{s['total']}</b>tests run</div>
    <div class="card"><b style="color:#e5484d">{s['failed']}</b>failed</div>
    <div class="card"><b>{s['worst_severity']}</b>worst severity</div>
    <div class="card"><b>{s['by_status'].get('pass',0)}</b>passed</div>
  </div>
  <table>
    <tr><th>ID</th><th>Test</th><th>Status</th><th>Severity</th>
        <th>Evidence</th><th>Control mapping</th><th>Remediation</th></tr>
    {''.join(rows)}
  </table>
  <p class="sub" style="margin-top:1.5rem">Controls: NIST SP 800-53 ·
     ETSI TS 133-501 · 3GPP TS 33.501</p>
</body></html>"""
    path.write_text(doc, encoding="utf-8")
