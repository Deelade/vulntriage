"""Detection rules, CVSS bands and priority scoring for vulntriage."""

from __future__ import annotations

from .models import (
    DECLARED_SEVERITIES,
    Finding,
    Rule,
    VulnRow,
)

CRITICAL_HOST_THRESHOLD = 5

RULES: tuple[Rule, ...] = (
    Rule(
        id="VT-001",
        title="Critical CVSS score",
        severity="critical",
        description="CVSS base score is in the critical band (9.0 to 10.0).",
        remediation=(
            "Patch or mitigate inside the emergency SLA and confirm the service is "
            "not exposed to untrusted networks."
        ),
        tags=("security", "vulnerability", "cvss"),
    ),
    Rule(
        id="VT-002",
        title="High CVSS score",
        severity="high",
        description="CVSS base score is in the high band (7.0 to 8.9).",
        remediation=(
            "Schedule the patch for the next maintenance window and check the "
            "advisory for known exploits."
        ),
        tags=("security", "vulnerability", "cvss"),
    ),
    Rule(
        id="VT-003",
        title="Known exploited vulnerability",
        severity="critical",
        description=(
            "The row is marked exploit_known, which means public exploit code or "
            "active exploitation is known."
        ),
        remediation=(
            "Treat the finding as actively exploited: patch now or apply the vendor "
            "workaround, and add a detection rule for the exploit."
        ),
        tags=("security", "vulnerability", "exploit"),
    ),
    Rule(
        id="VT-004",
        title="Internet-facing critical vulnerability",
        severity="critical",
        description="A critical CVSS score sits on a host with internet exposure.",
        remediation=(
            "Patch first, or block the exposed path at the edge until the fix is "
            "deployed."
        ),
        tags=("security", "vulnerability", "exposure"),
    ),
    Rule(
        id="VT-005",
        title="Internet-facing high vulnerability",
        severity="high",
        description="A high CVSS score sits on a host with internet exposure.",
        remediation=(
            "Prioritize the patch and review whether the service must stay "
            "internet-facing."
        ),
        tags=("security", "vulnerability", "exposure"),
    ),
    Rule(
        id="VT-006",
        title="Host with many critical vulnerabilities",
        severity="high",
        description=(
            "One host has at least five unique critical vulnerabilities "
            "(CVSS 9.0 or higher), which suggests missed patch cycles."
        ),
        remediation=(
            "Rebuild or isolate the host and review its patch history before the "
            "next scan."
        ),
        tags=("security", "vulnerability", "asset"),
    ),
    Rule(
        id="VT-007",
        title="Missing CVSS score",
        severity="medium",
        description=(
            "The row has no CVSS score, so its priority score is lower than the "
            "real risk may deserve."
        ),
        remediation="Fill in the CVSS base score from the advisory and re-run triage.",
        tags=("quality", "cvss"),
    ),
    Rule(
        id="VT-008",
        title="Invalid CVSS score",
        severity="medium",
        description="The CVSS value is not a number between 0.0 and 10.0.",
        remediation=(
            "Correct the CVSS value from the advisory; the accepted range is 0.0 "
            "to 10.0."
        ),
        tags=("quality", "cvss"),
    ),
    Rule(
        id="VT-009",
        title="Missing CVE identifier",
        severity="low",
        description="The row has no CVE identifier.",
        remediation=(
            "Add the CVE or vendor advisory ID so the finding can be tracked and "
            "deduplicated."
        ),
        tags=("quality", "identifier"),
    ),
    Rule(
        id="VT-010",
        title="Missing host",
        severity="low",
        description="The row has no host name.",
        remediation="Add the affected host so the finding can be grouped with its asset.",
        tags=("quality", "asset"),
    ),
    Rule(
        id="VT-011",
        title="Duplicate row",
        severity="low",
        description="An exact duplicate row was found and removed from scoring.",
        remediation=(
            "Remove duplicate rows from the scanner export; keep one row per host "
            "and CVE."
        ),
        tags=("quality", "duplicate"),
    ),
    Rule(
        id="VT-012",
        title="Unknown exposure",
        severity="low",
        description=(
            "The exposure value is missing or not one of internet, internal or "
            "unknown."
        ),
        remediation=(
            "Set exposure to internet or internal for each asset so the score "
            "reflects real risk."
        ),
        tags=("quality", "exposure"),
    ),
    Rule(
        id="VT-013",
        title="Severity and CVSS mismatch",
        severity="medium",
        description=(
            "The declared severity does not match the band of the CVSS score, or "
            "the declared value is not a standard severity."
        ),
        remediation=(
            "Set severity from the CVSS band, or fix the CVSS score if the scanner "
            "made a mistake."
        ),
        tags=("quality", "cvss"),
    ),
    Rule(
        id="VT-014",
        title="High-risk finding with unknown exposure",
        severity="medium",
        description=(
            "CVSS is 7.0 or higher but exposure is unknown, so internet exposure "
            "cannot be ruled out."
        ),
        remediation=(
            "Confirm whether the host is reachable from the internet before you "
            "set the patch order."
        ),
        tags=("security", "exposure"),
    ),
)

RULES_BY_ID: dict[str, Rule] = {rule.id: rule for rule in RULES}


def cvss_band(cvss: float | None) -> str | None:
    """Return the severity band name for a CVSS base score."""
    if cvss is None:
        return None
    if cvss >= 9.0:
        return "critical"
    if cvss >= 7.0:
        return "high"
    if cvss >= 4.0:
        return "medium"
    if cvss > 0.0:
        return "low"
    return "info"


def priority_score(
    cvss: float | None,
    exploit_known: bool,
    exposure: str,
    criticality: str,
) -> int:
    """Compute the deterministic 0-100 priority score.

    CVSS contributes up to 40 points (score x 4), known exploitation adds 25,
    internet exposure adds 20 and asset criticality adds 10 (high) or 5 (medium).
    """
    score = int(round((cvss or 0.0) * 4.0))
    if exploit_known:
        score += 25
    if exposure == "internet":
        score += 20
    if criticality == "high":
        score += 10
    elif criticality == "medium":
        score += 5
    return max(0, min(100, score))


def _finding(
    rule_id: str,
    file: str,
    line: int,
    host: str,
    cve: str,
    detail: str,
    evidence: dict[str, object],
) -> Finding:
    rule = RULES_BY_ID[rule_id]
    return Finding(
        rule_id=rule.id,
        severity=rule.severity,
        file=file,
        line=line,
        host=host,
        cve=cve,
        title=rule.title,
        detail=detail,
        remediation=rule.remediation,
        evidence=evidence,
    )


def _exposure_text(exposure: str) -> str:
    return exposure if exposure else "unknown"


def evaluate_row(row: VulnRow, file: str) -> list[Finding]:
    """Evaluate one unique vulnerability row and return findings in catalog order."""
    findings: list[Finding] = []
    has_cvss = row.cvss_status == "ok" and row.cvss is not None
    cvss = row.cvss
    host = row.host or "(unknown host)"
    cve = row.cve or "(no CVE)"
    base_evidence: dict[str, object] = {
        "line": row.line,
        "host": row.host,
        "cve": row.cve,
        "exposure": row.exposure,
    }

    if has_cvss and cvss is not None:
        if cvss >= 9.0:
            findings.append(
                _finding(
                    "VT-001",
                    file,
                    row.line,
                    row.host,
                    row.cve,
                    f"CVSS {cvss:.1f} is in the critical band (9.0-10.0).",
                    {**base_evidence, "cvss": cvss},
                )
            )
        elif cvss >= 7.0:
            findings.append(
                _finding(
                    "VT-002",
                    file,
                    row.line,
                    row.host,
                    row.cve,
                    f"CVSS {cvss:.1f} is in the high band (7.0-8.9).",
                    {**base_evidence, "cvss": cvss},
                )
            )

    if row.exploit_known:
        findings.append(
            _finding(
                "VT-003",
                file,
                row.line,
                row.host,
                row.cve,
                f"Marked exploit_known: public exploit code or active exploitation "
                f"is known for {cve}.",
                {**base_evidence, "exploit_known": True},
            )
        )

    if has_cvss and cvss is not None and row.exposure == "internet":
        if cvss >= 9.0:
            findings.append(
                _finding(
                    "VT-004",
                    file,
                    row.line,
                    row.host,
                    row.cve,
                    f"CVSS {cvss:.1f} on an internet-facing host ({host}).",
                    {**base_evidence, "cvss": cvss},
                )
            )
        elif cvss >= 7.0:
            findings.append(
                _finding(
                    "VT-005",
                    file,
                    row.line,
                    row.host,
                    row.cve,
                    f"CVSS {cvss:.1f} on an internet-facing host ({host}).",
                    {**base_evidence, "cvss": cvss},
                )
            )
    elif has_cvss and cvss is not None and row.exposure not in ("internet", "internal") and cvss >= 7.0:
        findings.append(
            _finding(
                "VT-014",
                file,
                row.line,
                row.host,
                row.cve,
                f"CVSS {cvss:.1f} but exposure is {row.exposure!r}, so internet "
                "exposure cannot be ruled out.",
                {**base_evidence, "cvss": cvss},
            )
        )

    if row.cvss_status == "missing":
        findings.append(
            _finding(
                "VT-007",
                file,
                row.line,
                row.host,
                row.cve,
                "Row has no CVSS score, so its priority score is lower than the "
                "real risk may deserve.",
                {**base_evidence, "cvss_raw": row.cvss_raw},
            )
        )
    elif row.cvss_status == "invalid":
        findings.append(
            _finding(
                "VT-008",
                file,
                row.line,
                row.host,
                row.cve,
                f"CVSS value {row.cvss_raw!r} is not a number between 0.0 and 10.0.",
                {**base_evidence, "cvss_raw": row.cvss_raw},
            )
        )

    if not row.cve:
        findings.append(
            _finding(
                "VT-009",
                file,
                row.line,
                row.host,
                row.cve,
                "Row has no CVE identifier.",
                {**base_evidence},
            )
        )

    if not row.host:
        findings.append(
            _finding(
                "VT-010",
                file,
                row.line,
                row.host,
                row.cve,
                "Row has no host name.",
                {**base_evidence},
            )
        )

    if row.exposure not in ("internet", "internal"):
        if row.exposure == "unknown":
            detail = "Exposure is unknown; the host is not scored as internet-facing."
        else:
            detail = (
                f"Exposure value {row.exposure!r} is not recognized "
                "(expected internet or internal)."
            )
        findings.append(
            _finding(
                "VT-012",
                file,
                row.line,
                row.host,
                row.cve,
                detail,
                {**base_evidence, "exposure": _exposure_text(row.exposure)},
            )
        )

    if has_cvss and cvss is not None and row.severity:
        band = cvss_band(cvss)
        if row.severity not in DECLARED_SEVERITIES:
            detail = (
                f"Declared severity {row.severity!r} is not a standard value "
                "(critical, high, medium, low, info)."
            )
            findings.append(
                _finding(
                    "VT-013",
                    file,
                    row.line,
                    row.host,
                    row.cve,
                    detail,
                    {
                        **base_evidence,
                        "cvss": cvss,
                        "severity_declared": row.severity,
                        "expected_band": band,
                    },
                )
            )
        elif row.severity != band:
            detail = (
                f"Declared severity {row.severity!r} does not match the CVSS "
                f"{cvss:.1f} band {band!r}."
            )
            findings.append(
                _finding(
                    "VT-013",
                    file,
                    row.line,
                    row.host,
                    row.cve,
                    detail,
                    {
                        **base_evidence,
                        "cvss": cvss,
                        "severity_declared": row.severity,
                        "expected_band": band,
                    },
                )
            )

    return findings


def evaluate_hosts(vulns: tuple[VulnRow, ...], file: str) -> list[Finding]:
    """Return VT-006 findings for hosts with five or more unique critical CVEs."""
    by_host: dict[str, list[VulnRow]] = {}
    for row in vulns:
        if (
            row.host
            and row.cvss_status == "ok"
            and row.cvss is not None
            and row.cvss >= 9.0
        ):
            by_host.setdefault(row.host, []).append(row)

    findings: list[Finding] = []
    for host in sorted(by_host):
        rows = by_host[host]
        cves = sorted({row.cve for row in rows if row.cve})
        count = len(rows) if not cves else len({row.cve or f"line {row.line}" for row in rows})
        if count < CRITICAL_HOST_THRESHOLD:
            continue
        cve_list = sorted({row.cve or f"line {row.line}" for row in rows})
        first_line = min(row.line for row in rows)
        findings.append(
            _finding(
                "VT-006",
                file,
                first_line,
                host,
                "",
                f"Host {host} has {count} unique critical vulnerabilities "
                f"(CVSS >= 9.0): {', '.join(cve_list)}.",
                {"host": host, "critical_count": count, "cves": cve_list},
            )
        )
    return findings


def duplicate_finding(
    file: str,
    line: int,
    first_line: int,
    host: str,
    cve: str,
) -> Finding:
    """Return a VT-011 finding for one duplicate row."""
    return _finding(
        "VT-011",
        file,
        line,
        host,
        cve,
        f"Row {line} repeats row {first_line} "
        f"({host or 'unknown host'} {cve or 'no CVE'}); it was removed from scoring.",
        {"line": line, "duplicate_of": first_line, "host": host, "cve": cve},
    )
