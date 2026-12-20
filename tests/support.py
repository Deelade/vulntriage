"""Shared helpers for the vulntriage test suite."""

from vulntriage.engine import triage_text

HEADER = "host,ip,cve,cvss,severity,asset,exposure,exploit_known,criticality,title"


def make_row(
    host="web-01",
    ip="203.0.113.10",
    cve="CVE-2025-0001",
    cvss="9.8",
    severity="critical",
    asset="public-web",
    exposure="internet",
    exploit="false",
    criticality="high",
    title="Test finding",
):
    """Build one CSV data row with sensible defaults."""
    return ",".join(
        [host, ip, cve, cvss, severity, asset, exposure, exploit, criticality, title]
    )


def triage(rows, header=HEADER, source="test.csv"):
    """Triage a list of CSV data rows with the given header."""
    text = header + "\n" + "\n".join(rows) + "\n"
    return triage_text(text, source)


def ids(findings):
    """Return rule IDs in the order they appear."""
    return [finding.rule_id for finding in findings]


def row_findings(result, host, cve):
    """Return findings attached to one host and CVE row."""
    return [f for f in result.findings if f.host == host and f.cve == cve]
