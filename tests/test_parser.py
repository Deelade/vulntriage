"""Tests for CSV parsing, field normalization and duplicate detection."""

import unittest

from vulntriage.engine import normalize_header, parse_csv, parse_cvss, triage_text
from vulntriage.models import VulnError

from support import HEADER, make_row


class HeaderTests(unittest.TestCase):
    def test_normalize_header_lowercases_and_strips(self):
        self.assertEqual(normalize_header(" Host "), "host")
        self.assertEqual(normalize_header("CVSS"), "cvss")

    def test_normalize_header_turns_spaces_and_dashes_into_underscores(self):
        self.assertEqual(normalize_header("Exploit Known"), "exploit_known")
        self.assertEqual(normalize_header("exploit-known"), "exploit_known")
        self.assertEqual(normalize_header("  CVE  "), "cve")

    def test_normalize_header_handles_empty(self):
        self.assertEqual(normalize_header(""), "")
        self.assertEqual(normalize_header("   "), "")


class ParseCvssTests(unittest.TestCase):
    def test_ok_values(self):
        for raw, expected in (("9.8", 9.8), ("0", 0.0), ("10", 10.0), ("7.0", 7.0), (" 5.5 ", 5.5), ("0.1", 0.1)):
            value, status = parse_cvss(raw)
            self.assertEqual(status, "ok", raw)
            self.assertAlmostEqual(value, expected, msg=raw)

    def test_missing_values(self):
        for raw in ("", "   ", "\t"):
            value, status = parse_cvss(raw)
            self.assertIsNone(value)
            self.assertEqual(status, "missing")

    def test_invalid_values(self):
        for raw in ("abc", "high", "-1", "-0.1", "10.1", "99", "nan", "NaN", "inf", "1e99"):
            value, status = parse_cvss(raw)
            self.assertIsNone(value, raw)
            self.assertEqual(status, "invalid", raw)


class ParseCsvTests(unittest.TestCase):
    def test_clean_file(self):
        text = HEADER + "\n" + make_row() + "\n"
        rows_read, vulns, duplicates = parse_csv(text, "scan.csv")
        self.assertEqual(rows_read, 1)
        self.assertEqual(duplicates, [])
        self.assertEqual(len(vulns), 1)
        row = vulns[0]
        self.assertEqual(row.host, "web-01")
        self.assertEqual(row.ip, "203.0.113.10")
        self.assertEqual(row.cve, "CVE-2025-0001")
        self.assertEqual(row.cvss, 9.8)
        self.assertEqual(row.cvss_status, "ok")
        self.assertEqual(row.severity, "critical")
        self.assertEqual(row.asset, "public-web")
        self.assertEqual(row.exposure, "internet")
        self.assertFalse(row.exploit_known)
        self.assertEqual(row.criticality, "high")
        self.assertEqual(row.title, "Test finding")
        self.assertEqual(row.priority_score, 69)

    def test_values_are_stripped_and_lowercased_where_needed(self):
        row = " web-01 , 203.0.113.10 , cve-2025-0001 , 9.8 , Critical , Public-Web , Internet , YES , HIGH ,  Test title "
        _, vulns, _ = parse_csv(HEADER + "\n" + row + "\n")
        v = vulns[0]
        self.assertEqual(v.host, "web-01")
        self.assertEqual(v.cve, "CVE-2025-0001")
        self.assertEqual(v.severity, "critical")
        self.assertEqual(v.exposure, "internet")
        self.assertTrue(v.exploit_known)
        self.assertEqual(v.criticality, "high")
        self.assertEqual(v.title, "Test title")

    def test_bom_is_stripped(self):
        text = "\ufeff" + HEADER + "\n" + make_row() + "\n"
        rows_read, vulns, _ = parse_csv(text)
        self.assertEqual(rows_read, 1)
        self.assertEqual(len(vulns), 1)

    def test_empty_file_raises(self):
        with self.assertRaises(VulnError) as ctx:
            parse_csv("", "empty.csv")
        self.assertIn("empty.csv", str(ctx.exception))
        self.assertIn("missing header", str(ctx.exception))

    def test_whitespace_only_file_raises(self):
        with self.assertRaises(VulnError):
            parse_csv("\n\n   \n,,\n")

    def test_leading_blank_lines_skipped(self):
        text = "\n\n" + HEADER + "\n" + make_row() + "\n"
        rows_read, vulns, _ = parse_csv(text)
        self.assertEqual(rows_read, 1)
        self.assertEqual(len(vulns), 1)

    def test_missing_each_required_column(self):
        for column in ("host", "ip", "cve", "cvss"):
            cols = [c for c in HEADER.split(",") if c != column]
            text = ",".join(cols) + "\n" + ",".join(["x"] * len(cols)) + "\n"
            with self.assertRaises(VulnError) as ctx:
                parse_csv(text, "bad.csv")
            self.assertIn("missing required column(s): " + column, str(ctx.exception))

    def test_missing_multiple_required_columns_listed(self):
        text = "severity,asset\nhigh,s3\n"
        with self.assertRaises(VulnError) as ctx:
            parse_csv(text)
        message = str(ctx.exception)
        self.assertIn("host", message)
        self.assertIn("ip", message)
        self.assertIn("cve", message)
        self.assertIn("cvss", message)

    def test_optional_columns_can_be_absent(self):
        text = "host,ip,cve,cvss\nweb-01,203.0.113.10,CVE-2025-0001,9.8\n"
        rows_read, vulns, _ = parse_csv(text)
        self.assertEqual(rows_read, 1)
        v = vulns[0]
        self.assertEqual(v.severity, "")
        self.assertEqual(v.asset, "")
        self.assertEqual(v.exposure, "unknown")
        self.assertFalse(v.exploit_known)
        self.assertEqual(v.criticality, "")
        self.assertEqual(v.title, "")
        self.assertEqual(v.priority_score, 39)

    def test_header_order_does_not_matter(self):
        text = "cvss,cve,host,ip,severity,exposure\n9.8,CVE-2025-0001,web-01,203.0.113.10,critical,internet\n"
        _, vulns, _ = parse_csv(text)
        v = vulns[0]
        self.assertEqual(v.host, "web-01")
        self.assertEqual(v.cve, "CVE-2025-0001")
        self.assertEqual(v.severity, "critical")
        self.assertEqual(v.exposure, "internet")

    def test_missing_trailing_cells_are_blank(self):
        text = "host,ip,cve,cvss,severity,exposure\nweb-01,203.0.113.10,CVE-2025-0001,9.8\n"
        _, vulns, _ = parse_csv(text)
        v = vulns[0]
        self.assertEqual(v.severity, "")
        self.assertEqual(v.exposure, "unknown")

    def test_extra_cells_are_ignored(self):
        text = HEADER + "\n" + make_row() + ",extra,stuff\n"
        rows_read, vulns, _ = parse_csv(text)
        self.assertEqual(rows_read, 1)
        self.assertEqual(len(vulns), 1)

    def test_unknown_columns_are_ignored(self):
        text = HEADER + ",notes\n" + make_row() + ",some note\n"
        rows_read, vulns, _ = parse_csv(text)
        self.assertEqual(rows_read, 1)
        self.assertEqual(vulns[0].host, "web-01")

    def test_blank_rows_are_skipped(self):
        text = HEADER + "\n" + make_row() + "\n\n,,\n" + make_row(cve="CVE-2025-0002") + "\n"
        rows_read, vulns, _ = parse_csv(text)
        self.assertEqual(rows_read, 2)
        self.assertEqual(len(vulns), 2)

    def test_quoted_field_with_comma(self):
        row = make_row(title='"Improper access check, invoice notes"')
        _, vulns, _ = parse_csv(HEADER + "\n" + row + "\n")
        self.assertEqual(vulns[0].title, "Improper access check, invoice notes")

    def test_quoted_field_with_escaped_quotes(self):
        row = make_row(title='"Flaw in the ""login"" handler"')
        _, vulns, _ = parse_csv(HEADER + "\n" + row + "\n")
        self.assertEqual(vulns[0].title, 'Flaw in the "login" handler')

    def test_quoted_multiline_field_tracks_end_line(self):
        row = make_row(title='"Line one\nLine two"')
        _, vulns, _ = parse_csv(HEADER + "\n" + row + "\n" + make_row(cve="CVE-2025-0002") + "\n")
        self.assertEqual(vulns[0].title, "Line one Line two")
        self.assertEqual(vulns[0].line, 3)
        self.assertEqual(vulns[1].line, 4)

    def test_duplicate_rows_detected(self):
        text = HEADER + "\n" + make_row() + "\n" + make_row() + "\n"
        rows_read, vulns, duplicates = parse_csv(text, "dup.csv")
        self.assertEqual(rows_read, 2)
        self.assertEqual(len(vulns), 1)
        self.assertEqual(len(duplicates), 1)
        line, first_line, host, cve = duplicates[0]
        self.assertEqual(line, 3)
        self.assertEqual(first_line, 2)
        self.assertEqual(host, "web-01")
        self.assertEqual(cve, "CVE-2025-0001")

    def test_three_copies_make_two_duplicates(self):
        text = HEADER + "\n" + make_row() + "\n" + make_row() + "\n" + make_row() + "\n"
        rows_read, vulns, duplicates = parse_csv(text)
        self.assertEqual(rows_read, 3)
        self.assertEqual(len(vulns), 1)
        self.assertEqual(len(duplicates), 2)
        self.assertEqual([d[0] for d in duplicates], [3, 4])
        self.assertEqual([d[1] for d in duplicates], [2, 2])

    def test_duplicate_ignores_case_and_known_flag_synonyms(self):
        first = make_row(cvss="9.8", severity="critical", exposure="internet", exploit="yes")
        second = make_row(cvss="9.8", severity="CRITICAL", exposure="Internet", exploit="true")
        _, vulns, duplicates = parse_csv(HEADER + "\n" + first + "\n" + second + "\n")
        self.assertEqual(len(vulns), 1)
        self.assertEqual(len(duplicates), 1)

    def test_different_title_is_not_a_duplicate(self):
        text = HEADER + "\n" + make_row(title="One") + "\n" + make_row(title="Two") + "\n"
        _, vulns, duplicates = parse_csv(text)
        self.assertEqual(len(vulns), 2)
        self.assertEqual(duplicates, [])

    def test_different_cvss_raw_is_not_a_duplicate(self):
        text = HEADER + "\n" + make_row(cvss="9.8") + "\n" + make_row(cvss="9.80") + "\n"
        _, vulns, duplicates = parse_csv(text)
        self.assertEqual(len(vulns), 2)
        self.assertEqual(duplicates, [])

    def test_exploit_known_true_variants(self):
        for index, value in enumerate(("true", "TRUE", "yes", "Yes", "y", "Y", "1", "t", "T")):
            row = make_row(cve=f"CVE-2025-10{index:02d}", exploit=value)
            _, vulns, _ = parse_csv(HEADER + "\n" + row + "\n")
            self.assertTrue(vulns[0].exploit_known, value)

    def test_exploit_known_false_variants(self):
        for index, value in enumerate(("false", "no", "n", "0", "f", "", "maybe")):
            row = make_row(cve=f"CVE-2025-11{index:02d}", exploit=value)
            _, vulns, _ = parse_csv(HEADER + "\n" + row + "\n")
            self.assertFalse(vulns[0].exploit_known, value)

    def test_exposure_blank_becomes_unknown(self):
        row = make_row(exposure="")
        _, vulns, _ = parse_csv(HEADER + "\n" + row + "\n")
        self.assertEqual(vulns[0].exposure, "unknown")

    def test_unrecognized_exposure_is_kept(self):
        row = make_row(exposure="Partner-Cloud")
        _, vulns, _ = parse_csv(HEADER + "\n" + row + "\n")
        self.assertEqual(vulns[0].exposure, "partner-cloud")

    def test_unknown_criticality_becomes_blank(self):
        for value in ("urgent", "", "unknown", "1"):
            row = make_row(criticality=value)
            _, vulns, _ = parse_csv(HEADER + "\n" + row + "\n")
            self.assertEqual(vulns[0].criticality, "", value)

    def test_criticality_high_medium_low_kept(self):
        for value in ("high", "medium", "low"):
            row = make_row(criticality=value, cve=f"CVE-2025-12{value[0]}")
            _, vulns, _ = parse_csv(HEADER + "\n" + row + "\n")
            self.assertEqual(vulns[0].criticality, value)

    def test_missing_cvss_status(self):
        row = make_row(cvss="", severity="medium")
        _, vulns, _ = parse_csv(HEADER + "\n" + row + "\n")
        self.assertIsNone(vulns[0].cvss)
        self.assertEqual(vulns[0].cvss_status, "missing")
        self.assertEqual(vulns[0].priority_score, 30)

    def test_invalid_cvss_status(self):
        row = make_row(cvss="high", severity="high")
        _, vulns, _ = parse_csv(HEADER + "\n" + row + "\n")
        self.assertIsNone(vulns[0].cvss)
        self.assertEqual(vulns[0].cvss_status, "invalid")
        self.assertEqual(vulns[0].cvss_raw, "high")

    def test_priority_score_assigned_during_parse(self):
        row = make_row(cvss="9.8", exploit="yes", exposure="internet", criticality="high")
        _, vulns, _ = parse_csv(HEADER + "\n" + row + "\n")
        self.assertEqual(vulns[0].priority_score, 94)

    def test_empty_host_and_cve_are_kept_as_blank(self):
        row = make_row(host="", cve="")
        _, vulns, _ = parse_csv(HEADER + "\n" + row + "\n")
        self.assertEqual(vulns[0].host, "")
        self.assertEqual(vulns[0].cve, "")


if __name__ == "__main__":
    unittest.main()
