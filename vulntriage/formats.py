"""Report renderers: text and JSON."""

from __future__ import annotations

import json
from typing import Any

from . import __version__
from .models import SEVERITIES, Rule, TriageResult
from .rules import RULES

FORMATS = ("text", "json")


def _evidence_text(evidence: dict[str, Any]) -> str:
    parts: list[str] = []
    for key, value in evidence.items():
        if isinstance(value, str):
            parts.append(f"{key}={value}")
        else:
            parts.append(f"{key}={json.dumps(value)}")
    return "; ".join(parts)


def _trunc(text: str, width: int) -> str:
    if len(text) <= width:
        return text
    if width <= 3:
        return text[:width]
    return text[: width - 3] + "..."


def format_text(result: TriageResult, top: int = 10) -> str:
    """Human readable report: summary, ranked table and finding blocks."""
    summary = result.summary()
    dup_word = "row" if summary["duplicates_removed"] == 1 else "rows"
    lines = [
        f"vulntriage {__version__}: read {summary['rows_read']} rows, "
        f"{summary['unique_vulnerabilities']} unique vulnerabilities across "
        f"{summary['hosts']} hosts ({summary['duplicates_removed']} duplicate "
        f"{dup_word} removed), {summary['total']} findings "
        f"(critical {summary['critical']}, high {summary['high']}, "
        f"medium {summary['medium']}, low {summary['low']})"
    ]

    if result.vulns:
        shown = result.vulns if top <= 0 else result.vulns[:top]
        lines.append("")
        if top <= 0 or len(shown) == len(result.vulns):
            label = f"all {len(result.vulns)}"
        else:
            label = f"top {len(shown)} of {len(result.vulns)}"
        lines.append(f"Ranked vulnerabilities ({label}, by priority score):")
        host_w = min(24, max(len("Host"), max(len(v.host or "-") for v in shown)))
        cve_w = min(18, max(len("CVE"), max(len(v.cve or "-") for v in shown)))
        exp_w = min(12, max(len("Exposure"), max(len(v.exposure or "-") for v in shown)))
        lines.append(
            f"{'#':>3}  {'Score':>5}  {'CVSS':>4}  {'Exploit':<7}  "
            f"{'Exposure':<{exp_w}}  {'Host':<{host_w}}  {'CVE':<{cve_w}}  Title"
        )
        for index, v in enumerate(shown, 1):
            cvss = f"{v.cvss:.1f}" if v.cvss is not None else "-"
            exploit = "yes" if v.exploit_known else "no"
            host = _trunc(v.host or "-", host_w)
            cve = _trunc(v.cve or "-", cve_w)
            exposure = _trunc(v.exposure or "unknown", exp_w)
            title = v.title or "-"
            lines.append(
                f"{index:>3}  {v.priority_score:>5}  {cvss:>4}  {exploit:<7}  "
                f"{exposure:<{exp_w}}  {host:<{host_w}}  {cve:<{cve_w}}  {title}"
            )

    if not result.findings:
        lines.append("")
        lines.append("No findings.")
        return "\n".join(lines) + "\n"

    lines.append("")
    lines.append("Findings:")
    for finding in result.findings:
        subject = finding.host or "(unknown host)"
        if finding.cve:
            subject += f" {finding.cve}"
        lines.append("")
        lines.append(
            f"[{finding.severity.upper()}] {finding.rule_id} {finding.title} - "
            f"{finding.file} {subject} line {finding.line}"
        )
        lines.append(f"  {finding.detail}")
        lines.append(f"  Evidence: {_evidence_text(finding.evidence)}")
        lines.append(f"  Fix: {finding.remediation}")
    return "\n".join(lines) + "\n"


def build_report(result: TriageResult) -> dict[str, Any]:
    """Build the JSON report structure."""
    summary = result.summary()
    return {
        "tool": "vulntriage",
        "version": __version__,
        "source": result.source,
        "summary": {
            "rows_read": summary["rows_read"],
            "duplicates_removed": summary["duplicates_removed"],
            "unique_vulnerabilities": summary["unique_vulnerabilities"],
            "hosts": summary["hosts"],
            "total": summary["total"],
            **{severity: summary[severity] for severity in SEVERITIES},
        },
        "vulnerabilities": [v.to_dict() for v in result.vulns],
        "findings": [f.to_dict() for f in result.findings],
    }


def format_json(result: TriageResult) -> str:
    return json.dumps(build_report(result), indent=2) + "\n"


def render(result: TriageResult, fmt: str, top: int = 10) -> str:
    """Render a triage result in the requested format."""
    if fmt == "text":
        return format_text(result, top)
    if fmt == "json":
        return format_json(result)
    raise ValueError(f"unknown format: {fmt}")


def format_rules_text(rules: tuple[Rule, ...] = RULES) -> str:
    """Plain text listing of every rule with its fix."""
    lines: list[str] = []
    for rule in rules:
        lines.append(f"{rule.id}  {rule.severity:<8}  {rule.title}")
        lines.append(f"    {rule.description}")
        lines.append(f"    Fix: {rule.remediation}")
    return "\n".join(lines) + "\n"
