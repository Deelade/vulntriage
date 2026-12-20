"""Tests for the CVSS bands, priority score, rule catalog and each rule."""

import unittest

from vulntriage.models import SEVERITIES, SEVERITY_RANK
from vulntriage.rules import (
    CRITICAL_HOST_THRESHOLD,
    RULES,
    RULES_BY_ID,
    cvss_band,
    duplicate_finding,
    evaluate_hosts,
    priority_score,
)

from support import ids, make_row, row_findings, triage


class RuleCatalogTests(unittest.TestCase):
    def test_rule_count_and_order(self):
        self.assertEqual(len(RULES), 14)
        self.assertEqual([rule.id for rule in RULES], [f"VT-{i:03d}" for i in range(1, 15)])

    def test_rule_ids_are_unique(self):
        self.assertEqual(len(RULES_BY_ID), 14)

    def test_every_rule_has_valid_severity(self):
        for rule in RULES:
            self.assertIn(rule.severity, SEVERITIES, rule.id)
            self.assertIn(rule.severity, SEVERITY_RANK)

    def test_every_rule_has_text(self):
        for rule in RULES:
            self.assertTrue(rule.title.strip(), rule.id)
            self.assertTrue(rule.description.strip(), rule.id)
            self.assertTrue(rule.remediation.strip(), rule.id)
            self.assertTrue(rule.tags, rule.id)
            self.assertIsInstance(rule.tags, tuple)

    def test_threshold_constant(self):
        self.assertEqual(CRITICAL_HOST_THRESHOLD, 5)


class CvssBandTests(unittest.TestCase):
    def test_band_boundaries(self):
        cases = (
            (None, None),
            (0.0, "info"),
            (0.1, "low"),
            (3.9, "low"),
            (4.0, "medium"),
            (6.9, "medium"),
            (7.0, "high"),
            (8.9, "high"),
            (9.0, "critical"),
            (10.0, "critical"),
        )
        for cvss, band in cases:
            self.assertEqual(cvss_band(cvss), band, cvss)


class PriorityScoreTests(unittest.TestCase):
    def test_bundled_combination(self):
        self.assertEqual(priority_score(9.8, True, "internet", "high"), 94)

    def test_rounding_of_cvss_weight(self):
        self.assertEqual(priority_score(8.8, False, "internal", ""), 35)
        self.assertEqual(priority_score(9.8, False, "internal", ""), 39)
        self.assertEqual(priority_score(7.5, False, "internal", ""), 30)
        self.assertEqual(priority_score(4.9, False, "internal", ""), 20)
        self.assertEqual(priority_score(0.1, False, "internal", ""), 0)

    def test_each_component_adds_points(self):
        self.assertEqual(priority_score(5.0, False, "internal", ""), 20)
        self.assertEqual(priority_score(5.0, True, "internal", ""), 45)
        self.assertEqual(priority_score(5.0, False, "internet", ""), 40)
        self.assertEqual(priority_score(5.0, False, "unknown", ""), 20)
        self.assertEqual(priority_score(5.0, False, "partner", ""), 20)

    def test_criticality_bonus(self):
        self.assertEqual(priority_score(5.0, False, "internal", "high"), 30)
        self.assertEqual(priority_score(5.0, False, "internal", "medium"), 25)
        self.assertEqual(priority_score(5.0, False, "internal", "low"), 20)
        self.assertEqual(priority_score(5.0, False, "internal", "urgent"), 20)

    def test_missing_cvss_counts_as_zero(self):
        self.assertEqual(priority_score(None, False, "internal", ""), 0)
        self.assertEqual(priority_score(None, True, "internet", "high"), 55)

    def test_score_is_capped_and_bounded(self):
        self.assertEqual(priority_score(10.0, True, "internet", "high"), 95)
        self.assertEqual(priority_score(10.0, True, "internet", "low"), 85)
        self.assertGreaterEqual(priority_score(0.0, False, "internal", ""), 0)
        self.assertLessEqual(priority_score(10.0, True, "internet", "high"), 100)


class RuleVT001Tests(unittest.TestCase):
    def test_positive_at_boundary(self):
        result = triage([make_row(cvss="9.0", severity="critical", exposure="internal", criticality="low")])
        self.assertIn("VT-001", ids(result.findings))

    def test_positive_above_boundary(self):
        result = triage([make_row(cvss="9.8", exposure="internal", criticality="low")])
        self.assertIn("VT-001", ids(result.findings))

    def test_negative_below_boundary(self):
        result = triage([make_row(cvss="8.9", severity="high", exposure="internal", criticality="low")])
        self.assertNotIn("VT-001", ids(result.findings))

    def test_negative_missing_cvss(self):
        result = triage([make_row(cvss="", exposure="internal", criticality="low")])
        self.assertNotIn("VT-001", ids(result.findings))
        self.assertNotIn("VT-002", ids(result.findings))

    def test_negative_invalid_cvss(self):
        result = triage([make_row(cvss="9.8x", exposure="internal", criticality="low")])
        self.assertNotIn("VT-001", ids(result.findings))

    def test_evidence(self):
        result = triage([make_row(cvss="9.8", exposure="internal", criticality="low")])
        finding = [f for f in result.findings if f.rule_id == "VT-001"][0]
        self.assertEqual(finding.severity, "critical")
        self.assertEqual(finding.evidence["cvss"], 9.8)
        self.assertEqual(finding.evidence["host"], "web-01")


class RuleVT002Tests(unittest.TestCase):
    def test_positive_at_lower_boundary(self):
        result = triage([make_row(cvss="7.0", severity="high", exposure="internal", criticality="low")])
        self.assertIn("VT-002", ids(result.findings))

    def test_positive_at_upper_boundary(self):
        result = triage([make_row(cvss="8.9", severity="high", exposure="internal", criticality="low")])
        self.assertIn("VT-002", ids(result.findings))

    def test_negative_below_boundary(self):
        result = triage([make_row(cvss="6.9", severity="medium", exposure="internal", criticality="low")])
        self.assertNotIn("VT-002", ids(result.findings))

    def test_negative_at_critical_boundary(self):
        result = triage([make_row(cvss="9.0", severity="critical", exposure="internal", criticality="low")])
        self.assertNotIn("VT-002", ids(result.findings))

    def test_severity_is_high(self):
        result = triage([make_row(cvss="7.5", severity="high", exposure="internal", criticality="low")])
        finding = [f for f in result.findings if f.rule_id == "VT-002"][0]
        self.assertEqual(finding.severity, "high")


class RuleVT003Tests(unittest.TestCase):
    def test_positive_true(self):
        result = triage([make_row(cvss="5.0", severity="medium", exposure="internal", criticality="low", exploit="true")])
        self.assertIn("VT-003", ids(result.findings))

    def test_positive_yes(self):
        result = triage([make_row(cvss="5.0", severity="medium", exposure="internal", criticality="low", exploit="yes")])
        self.assertIn("VT-003", ids(result.findings))

    def test_positive_one(self):
        result = triage([make_row(cvss="5.0", severity="medium", exposure="internal", criticality="low", exploit="1")])
        self.assertIn("VT-003", ids(result.findings))

    def test_negative_false_and_blank(self):
        for value in ("false", "no", "0", ""):
            result = triage([make_row(cvss="5.0", severity="medium", exposure="internal", criticality="low", exploit=value)])
            self.assertNotIn("VT-003", ids(result.findings), value)

    def test_severity_is_critical(self):
        result = triage([make_row(cvss="5.0", severity="medium", exposure="internal", criticality="low", exploit="yes")])
        finding = [f for f in result.findings if f.rule_id == "VT-003"][0]
        self.assertEqual(finding.severity, "critical")
        self.assertIn("CVE-2025-0001", finding.detail)


class RuleVT004Tests(unittest.TestCase):
    def test_positive_internet_critical(self):
        result = triage([make_row(cvss="9.0", severity="critical", exposure="internet", criticality="low")])
        self.assertIn("VT-004", ids(result.findings))

    def test_negative_internet_high(self):
        result = triage([make_row(cvss="8.9", severity="high", exposure="internet", criticality="low")])
        self.assertNotIn("VT-004", ids(result.findings))
        self.assertIn("VT-005", ids(result.findings))

    def test_negative_internal_critical(self):
        result = triage([make_row(cvss="9.5", severity="critical", exposure="internal", criticality="low")])
        self.assertNotIn("VT-004", ids(result.findings))

    def test_negative_unknown_exposure_critical(self):
        result = triage([make_row(cvss="9.5", severity="critical", exposure="unknown", criticality="low")])
        self.assertNotIn("VT-004", ids(result.findings))
        self.assertIn("VT-014", ids(result.findings))


class RuleVT005Tests(unittest.TestCase):
    def test_positive_internet_high(self):
        for cvss in ("7.0", "8.5", "8.9"):
            result = triage([make_row(cvss=cvss, severity="high", exposure="internet", criticality="low")])
            self.assertIn("VT-005", ids(result.findings), cvss)

    def test_negative_internet_medium(self):
        result = triage([make_row(cvss="6.9", severity="medium", exposure="internet", criticality="low")])
        self.assertNotIn("VT-005", ids(result.findings))

    def test_negative_internet_critical(self):
        result = triage([make_row(cvss="9.1", severity="critical", exposure="internet", criticality="low")])
        self.assertNotIn("VT-005", ids(result.findings))

    def test_negative_internal_high(self):
        result = triage([make_row(cvss="8.0", severity="high", exposure="internal", criticality="low")])
        self.assertNotIn("VT-005", ids(result.findings))


class RuleVT006Tests(unittest.TestCase):
    def critical_rows(self, count, prefix="CVE-2025-20"):
        return [
            make_row(cvss="9.5", severity="critical", exposure="internal", criticality="low", cve=f"{prefix}{i:02d}", title=f"Critical flaw {i}")
            for i in range(count)
        ]

    def test_five_criticals_trigger_finding(self):
        result = triage(self.critical_rows(5))
        host_findings = [f for f in result.findings if f.rule_id == "VT-006"]
        self.assertEqual(len(host_findings), 1)
        finding = host_findings[0]
        self.assertEqual(finding.severity, "high")
        self.assertEqual(finding.host, "web-01")
        self.assertEqual(finding.evidence["critical_count"], 5)
        self.assertEqual(len(finding.evidence["cves"]), 5)

    def test_four_criticals_do_not_trigger(self):
        result = triage(self.critical_rows(4))
        self.assertNotIn("VT-006", ids(result.findings))

    def test_high_cvss_rows_do_not_count(self):
        rows = self.critical_rows(4) + [
            make_row(cvss="8.9", severity="high", exposure="internal", criticality="low", cve="CVE-2025-2099", title="High flaw")
        ]
        result = triage(rows)
        self.assertNotIn("VT-006", ids(result.findings))

    def test_duplicate_cves_count_once(self):
        rows = self.critical_rows(4) + [
            make_row(cvss="9.5", severity="critical", exposure="internal", criticality="low", cve="CVE-2025-2000", title="Same CVE, different title")
        ]
        result = triage(rows)
        self.assertNotIn("VT-006", ids(result.findings))

    def test_duplicate_cves_with_five_unique_still_trigger(self):
        rows = self.critical_rows(5) + [
            make_row(cvss="9.5", severity="critical", exposure="internal", criticality="low", cve="CVE-2025-2000", title="Same CVE, different title")
        ]
        result = triage(rows)
        host_findings = [f for f in result.findings if f.rule_id == "VT-006"]
        self.assertEqual(len(host_findings), 1)
        self.assertEqual(host_findings[0].evidence["critical_count"], 5)

    def test_separate_hosts_do_not_mix(self):
        rows = self.critical_rows(4) + [
            make_row(host="db-01", cvss="9.5", severity="critical", exposure="internal", criticality="low", cve="CVE-2025-2009", title="Other host")
        ]
        result = triage(rows)
        self.assertNotIn("VT-006", ids(result.findings))

    def test_blank_host_rows_are_not_grouped(self):
        rows = [
            make_row(host="", cvss="9.5", severity="critical", exposure="internal", criticality="low", cve=f"CVE-2025-30{i:02d}", title=f"No host {i}")
            for i in range(5)
        ]
        result = triage(rows)
        self.assertNotIn("VT-006", ids(result.findings))

    def test_finding_sorted_cve_list(self):
        result = triage(self.critical_rows(5))
        finding = [f for f in result.findings if f.rule_id == "VT-006"][0]
        self.assertEqual(finding.evidence["cves"], sorted(finding.evidence["cves"]))


class RuleVT007Tests(unittest.TestCase):
    def test_positive_missing_cvss(self):
        result = triage([make_row(cvss="", severity="medium", exposure="internal", criticality="low")])
        self.assertIn("VT-007", ids(result.findings))

    def test_negative_valid_cvss(self):
        result = triage([make_row(cvss="5.0", severity="medium", exposure="internal", criticality="low")])
        self.assertNotIn("VT-007", ids(result.findings))

    def test_negative_invalid_cvss(self):
        result = triage([make_row(cvss="high", severity="high", exposure="internal", criticality="low")])
        self.assertNotIn("VT-007", ids(result.findings))
        self.assertIn("VT-008", ids(result.findings))

    def test_severity_is_medium(self):
        result = triage([make_row(cvss="", severity="medium", exposure="internal", criticality="low")])
        finding = [f for f in result.findings if f.rule_id == "VT-007"][0]
        self.assertEqual(finding.severity, "medium")


class RuleVT008Tests(unittest.TestCase):
    def test_positive_non_numeric(self):
        result = triage([make_row(cvss="high", severity="high", exposure="internal", criticality="low")])
        self.assertIn("VT-008", ids(result.findings))

    def test_positive_out_of_range(self):
        for raw in ("-1", "10.5", "99"):
            result = triage([make_row(cvss=raw, severity="high", exposure="internal", criticality="low")])
            self.assertIn("VT-008", ids(result.findings), raw)

    def test_positive_nan(self):
        result = triage([make_row(cvss="nan", severity="high", exposure="internal", criticality="low")])
        self.assertIn("VT-008", ids(result.findings))

    def test_negative_boundary_values(self):
        for raw in ("0", "10"):
            result = triage([make_row(cvss=raw, severity="info" if raw == "0" else "critical", exposure="internal", criticality="low")])
            self.assertNotIn("VT-008", ids(result.findings), raw)

    def test_negative_missing(self):
        result = triage([make_row(cvss="", exposure="internal", criticality="low")])
        self.assertNotIn("VT-008", ids(result.findings))

    def test_detail_contains_raw_value(self):
        result = triage([make_row(cvss="banana", exposure="internal", criticality="low")])
        finding = [f for f in result.findings if f.rule_id == "VT-008"][0]
        self.assertIn("banana", finding.detail)
        self.assertEqual(finding.evidence["cvss_raw"], "banana")


class RuleVT009Tests(unittest.TestCase):
    def test_positive_missing_cve(self):
        result = triage([make_row(cve="", cvss="5.0", severity="medium", exposure="internal", criticality="low")])
        self.assertIn("VT-009", ids(result.findings))

    def test_negative_present(self):
        result = triage([make_row(cvss="5.0", severity="medium", exposure="internal", criticality="low")])
        self.assertNotIn("VT-009", ids(result.findings))

    def test_severity_is_low(self):
        result = triage([make_row(cve="", cvss="5.0", severity="medium", exposure="internal", criticality="low")])
        finding = [f for f in result.findings if f.rule_id == "VT-009"][0]
        self.assertEqual(finding.severity, "low")


class RuleVT010Tests(unittest.TestCase):
    def test_positive_missing_host(self):
        result = triage([make_row(host="", cvss="5.0", severity="medium", exposure="internal", criticality="low")])
        self.assertIn("VT-010", ids(result.findings))

    def test_negative_present(self):
        result = triage([make_row(cvss="5.0", severity="medium", exposure="internal", criticality="low")])
        self.assertNotIn("VT-010", ids(result.findings))

    def test_severity_is_low(self):
        result = triage([make_row(host="", cvss="5.0", severity="medium", exposure="internal", criticality="low")])
        finding = [f for f in result.findings if f.rule_id == "VT-010"][0]
        self.assertEqual(finding.severity, "low")


class RuleVT011Tests(unittest.TestCase):
    def test_duplicate_finding_from_triage(self):
        rows = [
            make_row(cvss="5.0", severity="medium", exposure="internal", criticality="low"),
            make_row(cvss="5.0", severity="medium", exposure="internal", criticality="low"),
        ]
        result = triage(rows)
        dup = [f for f in result.findings if f.rule_id == "VT-011"]
        self.assertEqual(len(dup), 1)
        self.assertEqual(dup[0].line, 3)
        self.assertEqual(dup[0].evidence["duplicate_of"], 2)
        self.assertEqual(dup[0].severity, "low")

    def test_duplicate_row_not_scored_twice(self):
        rows = [
            make_row(cvss="9.8", exposure="internal", criticality="low"),
            make_row(cvss="9.8", exposure="internal", criticality="low"),
        ]
        result = triage(rows)
        self.assertEqual(len(result.vulns), 1)
        self.assertEqual(result.rows_read, 2)
        self.assertEqual(result.duplicates_removed, 1)

    def test_duplicate_finding_helper_fields(self):
        finding = duplicate_finding("scan.csv", 8, 2, "legacy-01", "CVE-2024-3001")
        self.assertEqual(finding.rule_id, "VT-011")
        self.assertEqual(finding.severity, "low")
        self.assertEqual(finding.line, 8)
        self.assertIn("Row 8 repeats row 2", finding.detail)
        self.assertEqual(finding.evidence["duplicate_of"], 2)

    def test_duplicate_finding_helper_blank_values(self):
        finding = duplicate_finding("scan.csv", 4, 3, "", "")
        self.assertIn("unknown host", finding.detail)
        self.assertIn("no CVE", finding.detail)


class RuleVT012Tests(unittest.TestCase):
    def test_positive_explicit_unknown(self):
        result = triage([make_row(cvss="5.0", severity="medium", exposure="unknown", criticality="low")])
        self.assertIn("VT-012", ids(result.findings))

    def test_positive_blank_exposure(self):
        result = triage([make_row(cvss="5.0", severity="medium", exposure="", criticality="low")])
        self.assertIn("VT-012", ids(result.findings))

    def test_positive_unrecognized_exposure(self):
        result = triage([make_row(cvss="5.0", severity="medium", exposure="partner", criticality="low")])
        findings = [f for f in result.findings if f.rule_id == "VT-012"]
        self.assertEqual(len(findings), 1)
        self.assertIn("partner", findings[0].detail)

    def test_negative_internet_and_internal(self):
        for exposure in ("internet", "internal"):
            result = triage([make_row(cvss="5.0", severity="medium", exposure=exposure, criticality="low")])
            self.assertNotIn("VT-012", ids(result.findings), exposure)

    def test_negative_high_risk_unknown_uses_detail(self):
        result = triage([make_row(cvss="7.5", severity="high", exposure="unknown", criticality="low")])
        finding = [f for f in result.findings if f.rule_id == "VT-012"][0]
        self.assertIn("unknown", finding.detail)

    def test_severity_is_low(self):
        result = triage([make_row(cvss="5.0", severity="medium", exposure="unknown", criticality="low")])
        finding = [f for f in result.findings if f.rule_id == "VT-012"][0]
        self.assertEqual(finding.severity, "low")


class RuleVT013Tests(unittest.TestCase):
    def test_positive_critical_declared_on_medium_cvss(self):
        result = triage([make_row(cvss="5.0", severity="critical", exposure="internal", criticality="low")])
        findings = [f for f in result.findings if f.rule_id == "VT-013"]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].evidence["severity_declared"], "critical")
        self.assertEqual(findings[0].evidence["expected_band"], "medium")

    def test_positive_high_declared_on_critical_cvss(self):
        result = triage([make_row(cvss="9.5", severity="high", exposure="internal", criticality="low")])
        self.assertIn("VT-013", ids(result.findings))

    def test_positive_low_declared_on_high_cvss(self):
        result = triage([make_row(cvss="8.0", severity="low", exposure="internal", criticality="low")])
        self.assertIn("VT-013", ids(result.findings))

    def test_positive_unknown_declared_severity(self):
        result = triage([make_row(cvss="5.0", severity="urgent", exposure="internal", criticality="low")])
        findings = [f for f in result.findings if f.rule_id == "VT-013"]
        self.assertEqual(len(findings), 1)
        self.assertIn("not a standard value", findings[0].detail)

    def test_negative_matching_bands(self):
        cases = (
            ("9.5", "critical"),
            ("7.5", "high"),
            ("5.0", "medium"),
            ("2.0", "low"),
            ("0", "info"),
        )
        for cvss, severity in cases:
            result = triage([make_row(cvss=cvss, severity=severity, exposure="internal", criticality="low")])
            self.assertNotIn("VT-013", ids(result.findings), (cvss, severity))

    def test_negative_blank_severity_not_flagged(self):
        result = triage([make_row(cvss="5.0", severity="", exposure="internal", criticality="low")])
        self.assertNotIn("VT-013", ids(result.findings))

    def test_negative_missing_or_invalid_cvss_not_flagged(self):
        for cvss in ("", "abc"):
            result = triage([make_row(cvss=cvss, severity="critical", exposure="internal", criticality="low")])
            self.assertNotIn("VT-013", ids(result.findings), cvss)

    def test_severity_is_medium(self):
        result = triage([make_row(cvss="5.0", severity="critical", exposure="internal", criticality="low")])
        finding = [f for f in result.findings if f.rule_id == "VT-013"][0]
        self.assertEqual(finding.severity, "medium")


class RuleVT014Tests(unittest.TestCase):
    def test_positive_high_unknown_exposure(self):
        for exposure in ("unknown", "partner", ""):
            result = triage([make_row(cvss="7.5", severity="high", exposure=exposure, criticality="low")])
            self.assertIn("VT-014", ids(result.findings), exposure)

    def test_positive_critical_unknown_exposure(self):
        result = triage([make_row(cvss="9.5", severity="critical", exposure="unknown", criticality="low")])
        self.assertIn("VT-014", ids(result.findings))

    def test_negative_below_high_band(self):
        result = triage([make_row(cvss="6.9", severity="medium", exposure="unknown", criticality="low")])
        self.assertNotIn("VT-014", ids(result.findings))

    def test_negative_internet_exposure(self):
        result = triage([make_row(cvss="8.0", severity="high", exposure="internet", criticality="low")])
        self.assertNotIn("VT-014", ids(result.findings))

    def test_negative_internal_exposure(self):
        result = triage([make_row(cvss="8.0", severity="high", exposure="internal", criticality="low")])
        self.assertNotIn("VT-014", ids(result.findings))

    def test_severity_is_medium(self):
        result = triage([make_row(cvss="8.0", severity="high", exposure="unknown", criticality="low")])
        finding = [f for f in result.findings if f.rule_id == "VT-014"][0]
        self.assertEqual(finding.severity, "medium")


class HostEvaluationTests(unittest.TestCase):
    def test_evaluate_hosts_directly(self):
        result = triage(
            [
                make_row(cvss="9.5", severity="critical", exposure="internal", criticality="low", cve=f"CVE-2025-40{i:02d}", title=f"Flaw {i}")
                for i in range(5)
            ]
        )
        direct = evaluate_hosts(result.vulns, "test.csv")
        self.assertEqual(len(direct), 1)
        self.assertEqual(direct[0].rule_id, "VT-006")

    def test_mixed_rule_row_only_returns_matching_rules(self):
        # A clean internal critical row should only raise VT-001.
        result = triage([make_row(cvss="9.5", severity="critical", exposure="internal", criticality="low")])
        self.assertEqual(ids(row_findings(result, "web-01", "CVE-2025-0001")), ["VT-001"])


if __name__ == "__main__":
    unittest.main()
