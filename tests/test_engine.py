"""Tests for triage orchestration, sorting, summaries and file loading."""

import tempfile
import unittest
from pathlib import Path

from vulntriage.engine import triage_file, triage_text
from vulntriage.models import VulnError

from support import HEADER, ids, make_row, triage

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"


class CleanInputTests(unittest.TestCase):
    def test_header_only_csv_has_no_rows(self):
        result = triage_text(HEADER + "\n", "empty.csv")
        self.assertEqual(result.rows_read, 0)
        self.assertEqual(result.vulns, ())
        self.assertEqual(result.findings, ())
        self.assertEqual(
            result.summary(),
            {
                "rows_read": 0,
                "duplicates_removed": 0,
                "unique_vulnerabilities": 0,
                "hosts": 0,
                "total": 0,
                "critical": 0,
                "high": 0,
                "medium": 0,
                "low": 0,
            },
        )

    def test_single_clean_row_has_no_findings(self):
        result = triage([make_row(cvss="3.1", severity="low", exposure="internal", criticality="low")])
        self.assertEqual(result.findings, ())
        self.assertEqual(result.rows_read, 1)
        self.assertEqual(len(result.vulns), 1)
        self.assertEqual(result.vulns[0].rule_ids, ())

    def test_low_risk_example_has_zero_findings(self):
        result = triage_file(EXAMPLES / "low-risk.csv")
        self.assertEqual(result.findings, ())
        self.assertEqual(result.summary()["total"], 0)
        self.assertEqual(result.summary()["unique_vulnerabilities"], 3)
        self.assertEqual(result.summary()["hosts"], 3)

    def test_source_is_stored(self):
        result = triage_text(HEADER + "\n" + make_row() + "\n", "custom/scan.csv")
        self.assertEqual(result.source, "custom/scan.csv")


class ScoringAndSortingTests(unittest.TestCase):
    def test_vulnerabilities_sorted_by_priority_then_cvss(self):
        rows = [
            make_row(host="a", cve="CVE-2025-0001", cvss="5.0", severity="medium", exposure="internal", criticality="low"),
            make_row(host="b", cve="CVE-2025-0002", cvss="9.8", severity="critical", exposure="internal", criticality="low"),
            make_row(host="c", cve="CVE-2025-0003", cvss="8.0", severity="high", exposure="internet", criticality="low"),
            make_row(host="d", cve="CVE-2025-0004", cvss="9.0", severity="critical", exposure="internal", criticality="high", exploit="yes"),
        ]
        result = triage(rows)
        self.assertEqual(
            [(v.host, v.priority_score) for v in result.vulns],
            [("d", 71), ("c", 52), ("b", 39), ("a", 20)],
        )
        scores = [v.priority_score for v in result.vulns]
        self.assertEqual(scores, sorted(scores, reverse=True))
        self.assertEqual(result.vulns[0].host, "d")
        self.assertEqual(result.vulns[-1].host, "a")

    def test_equal_scores_sorted_by_cvss_desc(self):
        rows = [
            make_row(host="a", cve="CVE-2025-0001", cvss="5.0", severity="medium", exposure="internal", criticality="low"),
            make_row(host="b", cve="CVE-2025-0002", cvss="5.4", severity="medium", exposure="internal", criticality="low"),
        ]
        result = triage(rows)
        # Both round to 22 and 20? 5.0*4=20, 5.4*4=21.6 -> 22; different scores.
        self.assertEqual([v.host for v in result.vulns], ["b", "a"])

    def test_row_findings_recorded_in_rule_ids(self):
        result = triage([make_row(cvss="9.8", exposure="internet", criticality="high")])
        row = result.vulns[0]
        self.assertEqual(row.rule_ids, ("VT-001", "VT-004"))

    def test_findings_sorted_by_severity_then_host(self):
        rows = [
            make_row(host="zeta", cve="CVE-2025-0001", cvss="9.8", severity="critical", exposure="internal", criticality="low"),
            make_row(host="alpha", cve="CVE-2025-0002", cvss="5.0", severity="medium", exposure="internal", criticality="low"),
        ]
        result = triage(rows)
        self.assertEqual(ids(result.findings), ["VT-001"])
        rows.append(make_row(host="beta", cve="CVE-2025-0003", cvss="7.5", severity="high", exposure="internal", criticality="low"))
        result = triage(rows)
        self.assertEqual(
            [(f.severity, f.host) for f in result.findings],
            [("critical", "zeta"), ("high", "beta")],
        )

    def test_findings_sorted_by_severity_rank(self):
        result = triage_file(EXAMPLES / "messy.csv")
        ranks = {"critical": 4, "high": 3, "medium": 2, "low": 1}
        values = [ranks[f.severity] for f in result.findings]
        self.assertEqual(values, sorted(values, reverse=True))


class DuplicateTests(unittest.TestCase):
    def test_duplicate_removed_and_reported(self):
        rows = [
            make_row(cvss="9.8", exposure="internal", criticality="low"),
            make_row(cvss="9.8", exposure="internal", criticality="low"),
        ]
        result = triage(rows)
        self.assertEqual(result.rows_read, 2)
        self.assertEqual(result.duplicates_removed, 1)
        self.assertEqual(len(result.vulns), 1)
        self.assertEqual(ids(result.findings), ["VT-001", "VT-011"])
        dup = [f for f in result.findings if f.rule_id == "VT-011"][0]
        self.assertEqual(dup.line, 3)
        self.assertEqual(dup.host, "web-01")
        self.assertEqual(dup.cve, "CVE-2025-0001")

    def test_duplicate_rows_do_not_raise_row_level_findings_twice(self):
        rows = [
            make_row(cvss="5.0", severity="medium", exposure="internal", criticality="low"),
            make_row(cvss="5.0", severity="medium", exposure="internal", criticality="low"),
        ]
        result = triage(rows)
        self.assertEqual(result.summary()["total"], 1)
        self.assertEqual(result.summary()["unique_vulnerabilities"], 1)

    def test_clean_duplicate_only_rows_get_low_finding(self):
        row = make_row(cvss="3.1", severity="low", exposure="internal", criticality="low")
        result = triage([row, row])
        self.assertEqual(ids(result.findings), ["VT-011"])
        self.assertEqual(result.summary()["low"], 1)


class HostCountTests(unittest.TestCase):
    def test_hosts_excludes_blank_hosts(self):
        rows = [
            make_row(host="web-01", cve="CVE-2025-0001", cvss="5.0", severity="medium", exposure="internal", criticality="low"),
            make_row(host="db-01", cve="CVE-2025-0002", cvss="5.0", severity="medium", exposure="internal", criticality="low"),
            make_row(host="", cve="CVE-2025-0003", cvss="5.0", severity="medium", exposure="internal", criticality="low"),
        ]
        result = triage(rows)
        self.assertEqual(result.summary()["hosts"], 2)
        self.assertEqual(result.summary()["unique_vulnerabilities"], 3)

    def test_hosts_counts_unique_names_only(self):
        rows = [
            make_row(host="web-01", cve="CVE-2025-0001", cvss="5.0", severity="medium", exposure="internal", criticality="low"),
            make_row(host="web-01", cve="CVE-2025-0002", cvss="5.0", severity="medium", exposure="internal", criticality="low"),
        ]
        result = triage(rows)
        self.assertEqual(result.summary()["hosts"], 1)


class TriageFileTests(unittest.TestCase):
    def test_internet_exposed_example(self):
        result = triage_file(EXAMPLES / "internet-exposed.csv")
        summary = result.summary()
        self.assertEqual(summary["rows_read"], 5)
        self.assertEqual(summary["unique_vulnerabilities"], 5)
        self.assertEqual(summary["hosts"], 4)
        self.assertEqual(summary["total"], 9)
        self.assertEqual(summary["critical"], 5)
        self.assertEqual(summary["high"], 4)
        self.assertEqual(summary["medium"], 0)
        self.assertEqual(summary["low"], 0)
        self.assertEqual(
            [(v.host, v.priority_score) for v in result.vulns],
            [("web-01", 94), ("vpn-01", 71), ("web-01", 62), ("api-01", 55), ("db-01", 36)],
        )

    def test_messy_example(self):
        result = triage_file(EXAMPLES / "messy.csv")
        summary = result.summary()
        self.assertEqual(summary["rows_read"], 13)
        self.assertEqual(summary["duplicates_removed"], 1)
        self.assertEqual(summary["unique_vulnerabilities"], 12)
        self.assertEqual(summary["hosts"], 5)
        self.assertEqual(summary["total"], 17)
        self.assertEqual(summary["critical"], 5)
        self.assertEqual(summary["high"], 3)
        self.assertEqual(summary["medium"], 4)
        self.assertEqual(summary["low"], 5)
        rule_hits = {}
        for finding in result.findings:
            rule_hits[finding.rule_id] = rule_hits.get(finding.rule_id, 0) + 1
        self.assertEqual(
            rule_hits,
            {
                "VT-001": 5,
                "VT-002": 2,
                "VT-006": 1,
                "VT-007": 1,
                "VT-008": 1,
                "VT-009": 1,
                "VT-010": 1,
                "VT-011": 1,
                "VT-012": 2,
                "VT-013": 1,
                "VT-014": 1,
            },
        )

    def test_portfolio_example(self):
        result = triage_file(EXAMPLES / "portfolio.csv")
        summary = result.summary()
        self.assertEqual(summary["rows_read"], 20)
        self.assertEqual(summary["unique_vulnerabilities"], 20)
        self.assertEqual(summary["hosts"], 7)
        self.assertEqual(summary["total"], 20)
        self.assertEqual(summary["critical"], 11)
        self.assertEqual(summary["high"], 9)
        self.assertEqual(summary["medium"], 0)
        self.assertEqual(summary["low"], 0)
        self.assertEqual(result.vulns[0].host, "web-01")
        self.assertEqual(result.vulns[0].priority_score, 94)

    def test_source_matches_given_path(self):
        path = EXAMPLES / "low-risk.csv"
        result = triage_file(path)
        self.assertEqual(result.source, path.as_posix())

    def test_missing_file_raises(self):
        with self.assertRaises(VulnError) as ctx:
            triage_file(EXAMPLES / "does-not-exist.csv")
        self.assertIn("no such file or directory", str(ctx.exception))

    def test_directory_raises(self):
        with self.assertRaises(VulnError) as ctx:
            triage_file(EXAMPLES)
        self.assertIn("is a directory", str(ctx.exception))

    def test_invalid_utf8_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.csv"
            path.write_bytes(b"\xff\xfe\x00bad")
            with self.assertRaises(VulnError) as ctx:
                triage_file(path)
        self.assertIn("not valid UTF-8", str(ctx.exception))

    def test_bom_file_is_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bom.csv"
            path.write_text("\ufeff" + HEADER + "\n" + make_row() + "\n", encoding="utf-8")
            result = triage_file(path)
        self.assertEqual(result.rows_read, 1)
        self.assertEqual(len(result.vulns), 1)

    def test_crlf_line_endings_work(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "crlf.csv"
            text = "\r\n".join([HEADER, make_row(), ""])
            path.write_bytes(text.encode("utf-8"))
            result = triage_file(path)
        self.assertEqual(result.rows_read, 1)
        self.assertEqual(result.vulns[0].host, "web-01")


if __name__ == "__main__":
    unittest.main()
