"""CLI entrypoint for the 5G security harness.

Usage:
    python -m core.runner --target mock --suite baseline --report out/report.html
    python -m core.runner --target 10.10.0.10 --suite full
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import yaml

# Allow running as `python -m core.runner` from the harness/ dir.
_HARNESS_ROOT = Path(__file__).resolve().parent.parent
if str(_HARNESS_ROOT) not in sys.path:
    sys.path.insert(0, str(_HARNESS_ROOT))

from core.model import Status, Target  # noqa: E402
from core import report as report_mod  # noqa: E402
import testcases  # noqa: E402  (importing registers all cases)

_MAPPINGS = _HARNESS_ROOT / "mappings"

_STATUS_GLYPH = {
    Status.PASS: "PASS",
    Status.FAIL: "FAIL",
    Status.WARN: "WARN",
    Status.SKIP: "SKIP",
}


def load_suite(name: str) -> list[str]:
    data = yaml.safe_load((_MAPPINGS / "suite.yaml").read_text(encoding="utf-8"))
    suites = data.get("suites", {})
    if name not in suites:
        raise SystemExit(f"Unknown suite '{name}'. Available: {', '.join(suites)}")
    return suites[name]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="5g-security-harness",
        description="Run 5G core security test cases mapped to NIST/ETSI/3GPP.",
    )
    ap.add_argument("--target", required=True,
                    help="Target host/IP, or 'mock' for the in-process fake core.")
    ap.add_argument("--suite", default="baseline",
                    help="Suite name from mappings/suite.yaml (default: baseline).")
    ap.add_argument("--report", default="out/report.html",
                    help="HTML report path (JSON + JUnit written alongside).")
    ap.add_argument("--fail-on", default="fail",
                    choices=["fail", "never"],
                    help="Exit non-zero if any test has this status (default: fail).")
    args = ap.parse_args(argv)

    target = Target.parse(args.target)
    test_ids = load_suite(args.suite)

    print(f"== 5G Security Micro Cloud Testbed ==")
    print(f"Target: {target.host}{'  (mock)' if target.is_mock else ''}")
    print(f"Suite:  {args.suite}  ({len(test_ids)} test cases)\n")

    findings = []
    for tid in test_ids:
        tc = testcases.get(tid)
        finding = tc.run(target)
        findings.append(finding)
        glyph = _STATUS_GLYPH[finding.status]
        print(f"  [{glyph}] {finding.test_id:<22} {finding.title} "
              f"({finding.severity.value})")

    # Write artifacts.
    out_html = Path(args.report)
    out_html.parent.mkdir(parents=True, exist_ok=True)
    out_json = out_html.with_suffix(".json")
    out_junit = out_html.parent / "junit.xml"
    report_mod.write_html(findings, target.host, out_html)
    report_mod.write_json(findings, target.host, out_json)
    report_mod.write_junit(findings, out_junit)

    summary = report_mod.summarize(findings)
    print(f"\nSummary: {summary['failed']} failed / {summary['total']} run "
          f"· worst severity: {summary['worst_severity']}")
    print(f"Reports: {out_html}  |  {out_json}  |  {out_junit}")

    if args.fail_on == "fail" and summary["failed"] > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
