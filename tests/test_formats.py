"""Tests for the text and JSON renderers and the rules listing."""

import json
import unittest
from pathlib import Path

from vulntriage import __version__
from vulntriage.engine import triage_text
from vulntriage.formats import (
    _evidence_text,
    _trunc,
    build_report,
    format_json,
    format_rules_text,
    format_text,
    render,
)
from vulntriage.rules import RULES

from support import HEADER, make_row, triage

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"


def example_result(name):
    return triage_text((EXAMPLES / name).read_text(encoding="utf-8"), f"examples/{name}")


class TextFormatTests(unittest.TestCase):
    def test_clean_report_starts_with_summary(self):
        out = format_text(triage([make_row(cvss="3.1", severity="low", exposure="internal", criticality="low")]))
        self.assertTrue(out.startswith(f"vulntriage {__version__}: read 1 rows, 1 unique vulnerabilities across 1 hosts (0 duplicate rows removed), 0 findings (critical 0, high 0, medium 0, low 0)"))

    def test_clean_report_lists_ranked_and_no_findings(self):
        out = format_text(triage([make_row(cvss="3.1", severity="low", exposure="internal", criticality="low")]))
        self.assertIn("Ranked vulnerabilities (all 1, by priority score):", out)
        self.assertIn("Score", out)
        self.assertIn("No findings.", out)
        self.assertTrue(out.endswith("\n"))

    def test_empty_result_text(self):
        out = format_text(triage_text(HEADER + "\n", "empty.csv"))
        self.assertIn("read 0 rows, 0 unique vulnerabilities across 0 hosts", out)
        self.assertIn("No findings.", out)
        self.assertNotIn("Ranked vulnerabilities", out)

    def test_internet_exposed_counts_in_summary(self):
        out = format_text(example_result("internet-exposed.csv"))
        self.assertIn("read 5 rows, 5 unique vulnerabilities across 4 hosts", out)
        self.assertIn("9 findings (critical 5, high 4, medium 0, low 0)", out)

    def test_ranked_table_is_ordered_by_score(self):
        out = format_text(example_result("internet-exposed.csv"))
        self.assertLess(out.index("CVE-2025-2001"), out.index("CVE-2025-2004"))
        self.assertLess(out.index("CVE-2025-2004"), out.index("CVE-2025-2002"))
        self.assertLess(out.index("CVE-2025-2002"), out.index("CVE-2025-2003"))
        self.assertLess(out.index("CVE-2025-2003"), out.index("CVE-2025-2005"))

    def test_top_limit_truncates_table(self):
        out = format_text(example_result("internet-exposed.csv"), top=2)
        self.assertIn("Ranked vulnerabilities (top 2 of 5, by priority score):", out)
        self.assertIn("CVE-2025-2001", out)
        self.assertIn("CVE-2025-2004", out)
        table = out.split("Findings:")[0]
        self.assertNotIn("CVE-2025-2002", table)

    def test_top_zero_shows_all(self):
        out = format_text(example_result("internet-exposed.csv"), top=0)
        self.assertIn("Ranked vulnerabilities (all 5, by priority score):", out)
        table = out.split("Findings:")[0]
        self.assertIn("CVE-2025-2005", table)

    def test_top_larger_than_total_is_all(self):
        out = format_text(example_result("low-risk.csv"), top=99)
        self.assertIn("Ranked vulnerabilities (all 3, by priority score):", out)

    def test_singular_duplicate_word(self):
        out = format_text(example_result("messy.csv"))
        self.assertIn("(1 duplicate row removed)", out)

    def test_plural_duplicate_word(self):
        rows = [
            make_row(cvss="3.1", severity="low", exposure="internal", criticality="low"),
            make_row(cvss="3.1", severity="low", exposure="internal", criticality="low"),
            make_row(cvss="3.1", severity="low", exposure="internal", criticality="low"),
        ]
        out = format_text(triage(rows))
        self.assertIn("(2 duplicate rows removed)", out)

    def test_finding_blocks_have_all_sections(self):
        out = format_text(example_result("internet-exposed.csv"))
        self.assertIn("[CRITICAL] VT-001 Critical CVSS score - examples/internet-exposed.csv web-01 CVE-2025-2001 line 2", out)
        self.assertIn("CVSS 9.8 is in the critical band (9.0-10.0).", out)
        self.assertIn("Evidence: line=2; host=web-01; cve=CVE-2025-2001; exposure=internet; cvss=9.8", out)
        self.assertIn("Fix: Patch or mitigate inside the emergency SLA", out)

    def test_finding_blocks_include_low_rules(self):
        out = format_text(example_result("messy.csv"))
        self.assertIn("[CRITICAL] VT-001", out)
        self.assertIn("[HIGH] VT-006", out)
        self.assertIn("[MEDIUM] VT-007", out)
        self.assertIn("[LOW] VT-011", out)

    def test_missing_cvss_renders_dash(self):
        out = format_text(example_result("messy.csv"), top=0)
        row_line = [line for line in out.splitlines() if "Row without a CVSS score" in line][0]
        self.assertIn("  -  ", row_line)

    def test_exploit_yes_and_no_in_table(self):
        out = format_text(example_result("internet-exposed.csv"))
        row_line = [line for line in out.splitlines() if "CVE-2025-2001" in line][0]
        self.assertIn("yes", row_line)
        row_line = [line for line in out.splitlines() if "CVE-2025-2003" in line][0]
        self.assertIn("no", row_line)

    def test_long_title_not_truncated_in_table(self):
        title = "A" * 90
        out = format_text(triage([make_row(cvss="5.0", severity="medium", exposure="internal", criticality="low", title=title)]))
        self.assertIn(title, out)

    def test_long_host_is_truncated_in_table(self):
        host = "h" * 40
        out = format_text(triage([make_row(host=host, cvss="5.0", severity="medium", exposure="internal", criticality="low")]))
        table = out.split("Findings:")[0]
        self.assertNotIn(host, table)
        self.assertIn("hhh...", table)

    def test_long_exposure_is_truncated(self):
        exposure = "verylongexposurevalue"
        out = format_text(triage([make_row(cvss="5.0", severity="medium", exposure=exposure, criticality="low")]))
        table = out.split("Findings:")[0]
        self.assertNotIn(exposure, table)

    def test_finding_without_cve_or_host_uses_placeholders(self):
        out = format_text(triage([make_row(host="", cve="", cvss="5.0", severity="medium", exposure="internal", criticality="low")]))
        self.assertIn("(unknown host)", out)
        self.assertIn("VT-009", out)
        self.assertIn("VT-010", out)

    def test_deterministic_output(self):
        result = example_result("portfolio.csv")
        self.assertEqual(format_text(result), format_text(result))


class JsonFormatTests(unittest.TestCase):
    def test_report_top_level_keys(self):
        report = build_report(example_result("internet-exposed.csv"))
        self.assertEqual(report["tool"], "vulntriage")
        self.assertEqual(report["version"], __version__)
        self.assertEqual(report["source"], "examples/internet-exposed.csv")
        self.assertEqual(report["summary"], {
            "rows_read": 5,
            "duplicates_removed": 0,
            "unique_vulnerabilities": 5,
            "hosts": 4,
            "total": 9,
            "critical": 5,
            "high": 4,
            "medium": 0,
            "low": 0,
        })

    def test_json_parses_and_matches_findings(self):
        text = format_json(example_result("messy.csv"))
        self.assertTrue(text.endswith("\n"))
        report = json.loads(text)
        self.assertEqual(len(report["findings"]), 17)
        self.assertEqual(len(report["vulnerabilities"]), 12)
        self.assertEqual(report["summary"]["duplicates_removed"], 1)

    def test_vulnerability_fields(self):
        report = build_report(example_result("internet-exposed.csv"))
        first = report["vulnerabilities"][0]
        self.assertEqual(first["host"], "web-01")
        self.assertEqual(first["cve"], "CVE-2025-2001")
        self.assertAlmostEqual(first["cvss"], 9.8)
        self.assertEqual(first["cvss_status"], "ok")
        self.assertEqual(first["severity_declared"], "critical")
        self.assertEqual(first["exposure"], "internet")
        self.assertTrue(first["exploit_known"])
        self.assertEqual(first["criticality"], "high")
        self.assertEqual(first["priority_score"], 94)
        self.assertEqual(first["rule_ids"], ["VT-001", "VT-003", "VT-004"])
        self.assertEqual(first["line"], 2)

    def test_missing_cvss_is_null_in_json(self):
        report = build_report(example_result("messy.csv"))
        row = [v for v in report["vulnerabilities"] if v["cvss_status"] == "missing"][0]
        self.assertIsNone(row["cvss"])
        self.assertEqual(row["cve"], "CVE-2024-3009")
        self.assertIn("VT-007", row["rule_ids"])

    def test_finding_fields(self):
        report = build_report(example_result("low-risk.csv"))
        self.assertEqual(report["findings"], [])
        report = build_report(example_result("internet-exposed.csv"))
        finding = report["findings"][0]
        self.assertEqual(finding["rule_id"], "VT-001")
        self.assertEqual(finding["severity"], "critical")
        self.assertEqual(finding["file"], "examples/internet-exposed.csv")
        self.assertEqual(finding["line"], 5)
        self.assertEqual(finding["host"], "vpn-01")
        self.assertEqual(finding["cve"], "CVE-2025-2004")
        self.assertEqual(finding["title"], "Critical CVSS score")
        self.assertTrue(finding["detail"])
        self.assertTrue(finding["remediation"])
        self.assertIsInstance(finding["evidence"], dict)
        self.assertEqual(finding["evidence"]["cvss"], 9.1)

    def test_clean_json_summary(self):
        report = build_report(example_result("low-risk.csv"))
        self.assertEqual(report["summary"]["total"], 0)
        self.assertEqual(report["summary"]["critical"], 0)
        self.assertEqual(report["summary"]["hosts"], 3)
        self.assertEqual(report["vulnerabilities"][0]["priority_score"], 21)

    def test_findings_are_sorted_in_json(self):
        report = build_report(example_result("messy.csv"))
        ranks = {"critical": 4, "high": 3, "medium": 2, "low": 1}
        values = [ranks[f["severity"]] for f in report["findings"]]
        self.assertEqual(values, sorted(values, reverse=True))


class RenderTests(unittest.TestCase):
    def test_render_text(self):
        result = example_result("low-risk.csv")
        self.assertEqual(render(result, "text"), format_text(result))

    def test_render_text_passes_top(self):
        result = example_result("internet-exposed.csv")
        self.assertIn("top 1 of 5", render(result, "text", top=1))

    def test_render_json(self):
        result = example_result("low-risk.csv")
        self.assertEqual(render(result, "json"), format_json(result))

    def test_render_unknown_format_raises(self):
        with self.assertRaises(ValueError):
            render(example_result("low-risk.csv"), "xml")


class RulesTextTests(unittest.TestCase):
    def test_all_rules_listed_once(self):
        out = format_rules_text()
        for rule in RULES:
            self.assertEqual(out.count(rule.id), 1, rule.id)
        self.assertEqual(sum(1 for line in out.splitlines() if line.startswith("VT-")), 14)

    def test_rule_text_has_severity_description_and_fix(self):
        out = format_rules_text()
        self.assertIn("VT-001  critical  Critical CVSS score", out)
        self.assertIn("VT-006  high      Host with many critical vulnerabilities", out)
        self.assertEqual(out.count("Fix:"), 14)
        self.assertIn("CVSS base score is in the critical band", out)

    def test_rules_text_custom_tuple(self):
        out = format_rules_text((RULES[0],))
        self.assertIn("VT-001", out)
        self.assertNotIn("VT-002", out)


class HelperTests(unittest.TestCase):
    def test_trunc_short_text_unchanged(self):
        self.assertEqual(_trunc("abc", 10), "abc")
        self.assertEqual(_trunc("abc", 3), "abc")

    def test_trunc_long_text(self):
        self.assertEqual(_trunc("abcdefgh", 6), "abc...")
        self.assertEqual(len(_trunc("abcdefgh", 6)), 6)

    def test_trunc_tiny_width(self):
        self.assertEqual(_trunc("abcdef", 2), "ab")

    def test_evidence_text_formats_strings_and_json(self):
        self.assertEqual(
            _evidence_text({"host": "web-01", "count": 3, "ok": True, "items": ["a"]}),
            'host=web-01; count=3; ok=true; items=["a"]',
        )

    def test_evidence_text_empty(self):
        self.assertEqual(_evidence_text({}), "")


if __name__ == "__main__":
    unittest.main()
