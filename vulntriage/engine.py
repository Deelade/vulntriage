"""CSV loading, validation, deduplication and triage."""

from __future__ import annotations

import csv
import io
import math
import re
from dataclasses import replace
from pathlib import Path

from .models import SEVERITY_RANK, TriageResult, VulnError, VulnRow
from .rules import (
    duplicate_finding,
    evaluate_hosts,
    evaluate_row,
    priority_score,
)

REQUIRED_COLUMNS = ("host", "ip", "cve", "cvss")
OPTIONAL_COLUMNS = (
    "severity",
    "asset",
    "exposure",
    "exploit_known",
    "criticality",
    "title",
)
EXPLOIT_TRUE = frozenset({"true", "yes", "y", "1", "t"})
EXPLOIT_FALSE = frozenset({"", "false", "no", "n", "0", "f"})


def normalize_header(name: str) -> str:
    """Lowercase a header cell and turn spaces and dashes into underscores."""
    cleaned = (name or "").strip().lower()
    return re.sub(r"[\s-]+", "_", cleaned)


def parse_cvss(raw: str) -> tuple[float | None, str]:
    """Parse a CVSS cell into a float and a status: ok, missing or invalid."""
    text = (raw or "").strip()
    if not text:
        return None, "missing"
    try:
        value = float(text)
    except ValueError:
        return None, "invalid"
    if not math.isfinite(value) or value < 0.0 or value > 10.0:
        return None, "invalid"
    return value, "ok"


def parse_csv(text: str, source: str = "scan.csv") -> tuple[int, tuple[VulnRow, ...], list[tuple[int, int, str, str]]]:
    """Parse scanner CSV text.

    Returns ``(rows_read, unique_vulns, duplicates)`` where each duplicate is
    ``(line, first_line, host, cve)``.
    """
    if text.startswith("\ufeff"):
        text = text[1:]

    reader = csv.reader(io.StringIO(text, newline=""))
    try:
        header_raw = None
        for raw in reader:
            if any(cell.strip() for cell in raw):
                header_raw = raw
                break
        if header_raw is None:
            raise VulnError(f"{source}: empty CSV file: missing header")

        headers = [normalize_header(cell) for cell in header_raw]
        index: dict[str, int] = {}
        for position, name in enumerate(headers):
            if name and name not in index:
                index[name] = position
        missing = [column for column in REQUIRED_COLUMNS if column not in index]
        if missing:
            raise VulnError(
                f"{source}: missing required column(s): {', '.join(missing)}"
            )

        rows_read = 0
        vulns: list[VulnRow] = []
        duplicates: list[tuple[int, int, str, str]] = []
        seen: dict[tuple[object, ...], int] = {}

        for raw in reader:
            if not any(cell.strip() for cell in raw):
                continue
            rows_read += 1
            line = reader.line_num

            def cell(name: str) -> str:
                position = index.get(name)
                if position is None or position >= len(raw):
                    return ""
                return re.sub(r"\s+", " ", (raw[position] or "")).strip()

            host = cell("host")
            ip = cell("ip")
            cve = cell("cve").upper()
            cvss_raw = cell("cvss")
            severity = cell("severity").lower()
            asset = cell("asset")
            exposure = cell("exposure").lower() or "unknown"
            exploit_raw = cell("exploit_known").lower()
            exploit_known = exploit_raw in EXPLOIT_TRUE
            criticality_raw = cell("criticality").lower()
            criticality = (
                criticality_raw if criticality_raw in ("high", "medium", "low") else ""
            )
            title = cell("title")

            cvss, cvss_status = parse_cvss(cvss_raw)
            key = (
                host,
                ip,
                cve,
                cvss_raw,
                severity,
                asset,
                exposure,
                exploit_known,
                criticality,
                title,
            )
            if key in seen:
                duplicates.append((line, seen[key], host, cve))
                continue
            seen[key] = line

            score = priority_score(cvss, exploit_known, exposure, criticality)
            vulns.append(
                VulnRow(
                    line=line,
                    host=host,
                    ip=ip,
                    cve=cve,
                    cvss_raw=cvss_raw,
                    cvss=cvss,
                    cvss_status=cvss_status,
                    severity=severity,
                    asset=asset,
                    exposure=exposure,
                    exploit_known=exploit_known,
                    criticality=criticality,
                    title=title,
                    priority_score=score,
                )
            )
    except csv.Error as exc:
        raise VulnError(f"{source}: invalid CSV: {exc}") from exc

    return rows_read, tuple(vulns), duplicates


def triage_text(text: str, source: str = "scan.csv") -> TriageResult:
    """Triage CSV text and return the full result."""
    rows_read, raw_vulns, duplicates = parse_csv(text, source)

    findings = []
    scored: list[VulnRow] = []
    for row in raw_vulns:
        row_findings = evaluate_row(row, source)
        findings.extend(row_findings)
        scored.append(replace(row, rule_ids=tuple(f.rule_id for f in row_findings)))

    findings.extend(evaluate_hosts(tuple(scored), source))
    for line, first_line, host, cve in duplicates:
        findings.append(duplicate_finding(source, line, first_line, host, cve))

    findings.sort(
        key=lambda f: (-SEVERITY_RANK[f.severity], f.host, f.cve, f.rule_id, f.line)
    )
    scored.sort(
        key=lambda v: (
            -v.priority_score,
            -(v.cvss if v.cvss is not None else -1.0),
            v.host,
            v.cve,
            v.line,
        )
    )
    return TriageResult(
        source=source,
        rows_read=rows_read,
        duplicates_removed=len(duplicates),
        vulns=tuple(scored),
        findings=tuple(findings),
    )


def triage_file(path: str | Path) -> TriageResult:
    """Read and triage one scanner CSV file."""
    root = Path(path)
    if not root.exists():
        raise VulnError(f"{root}: no such file or directory")
    if root.is_dir():
        raise VulnError(f"{root}: is a directory, expected a CSV file")
    try:
        text = root.read_text(encoding="utf-8-sig")
    except UnicodeDecodeError as exc:
        raise VulnError(f"{root}: file is not valid UTF-8 text") from exc
    except OSError as exc:
        raise VulnError(f"{root}: cannot read file: {exc.strerror or exc}") from exc
    return triage_text(text, root.as_posix())
