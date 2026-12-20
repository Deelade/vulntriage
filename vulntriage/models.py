"""Data models shared by the vulntriage modules."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low")
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
DECLARED_SEVERITIES = ("critical", "high", "medium", "low", "info")
EXPOSURES = ("internet", "internal")
CRITICALITIES = ("high", "medium", "low")


class VulnError(Exception):
    """Raised when an input file cannot be read or parsed."""


@dataclass(frozen=True)
class Rule:
    """Metadata for one detection rule."""

    id: str
    title: str
    severity: str
    description: str
    remediation: str
    tags: tuple[str, ...]


@dataclass(frozen=True)
class VulnRow:
    """One unique vulnerability row from a scanner export."""

    line: int
    host: str
    ip: str
    cve: str
    cvss_raw: str
    cvss: float | None
    cvss_status: str
    severity: str
    asset: str
    exposure: str
    exploit_known: bool
    criticality: str
    title: str
    priority_score: int = 0
    rule_ids: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "line": self.line,
            "host": self.host,
            "ip": self.ip,
            "cve": self.cve,
            "cvss": self.cvss,
            "cvss_status": self.cvss_status,
            "severity_declared": self.severity,
            "asset": self.asset,
            "exposure": self.exposure,
            "exploit_known": self.exploit_known,
            "criticality": self.criticality,
            "title": self.title,
            "priority_score": self.priority_score,
            "rule_ids": list(self.rule_ids),
        }


@dataclass(frozen=True)
class Finding:
    """One rule hit on one row, host or duplicate row."""

    rule_id: str
    severity: str
    file: str
    line: int
    host: str
    cve: str
    title: str
    detail: str
    remediation: str
    evidence: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "file": self.file,
            "line": self.line,
            "host": self.host,
            "cve": self.cve,
            "title": self.title,
            "detail": self.detail,
            "remediation": self.remediation,
            "evidence": self.evidence,
        }


@dataclass(frozen=True)
class TriageResult:
    """Result of triaging one scanner CSV export."""

    source: str
    rows_read: int
    duplicates_removed: int
    vulns: tuple[VulnRow, ...] = field(default_factory=tuple)
    findings: tuple[Finding, ...] = field(default_factory=tuple)

    def summary(self) -> dict[str, int]:
        counts: dict[str, int] = {
            "rows_read": self.rows_read,
            "duplicates_removed": self.duplicates_removed,
            "unique_vulnerabilities": len(self.vulns),
            "hosts": len({v.host for v in self.vulns if v.host}),
            "total": len(self.findings),
        }
        for severity in SEVERITIES:
            counts[severity] = sum(1 for f in self.findings if f.severity == severity)
        return counts
