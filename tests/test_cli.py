"""End-to-end tests for the command line interface."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"
ALL_RULE_IDS = [f"VT-{i:03d}" for i in range(1, 15)]
HEADER = "host,ip,cve,cvss,severity,asset,exposure,exploit_known,criticality,title"


def run_cli(*args):
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run(
        [sys.executable, "-m", "vulntriage", *args],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
    )


def write_csv(directory, name, rows, header=HEADER):
    path = Path(directory) / name
    path.write_text(header + "\n" + "\n".join(rows) + "\n", encoding="utf-8")
    return path


class VersionAndHelpTests(unittest.TestCase):
    def test_version_flag(self):
        proc = run_cli("--version")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.strip(), "vulntriage 1.0.0")

    def test_no_arguments_is_usage_error(self):
        proc = run_cli()
        self.assertEqual(proc.returncode, 2)
        self.assertIn("usage:", proc.stderr)

    def test_unknown_subcommand(self):
        proc = run_cli("frobnicate")
        self.assertEqual(proc.returncode, 2)


class ExampleExitCodeTests(unittest.TestCase):
    def test_low_risk_example_exits_zero(self):
        proc = run_cli("triage", "examples/low-risk.csv")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("3 unique vulnerabilities across 3 hosts", proc.stdout)
        self.assertIn("0 findings", proc.stdout)
        self.assertIn("No findings.", proc.stdout)

    def test_internet_exposed_example_exits_one(self):
        proc = run_cli("triage", "examples/internet-exposed.csv")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("9 findings (critical 5, high 4, medium 0, low 0)", proc.stdout)
        self.assertIn("[CRITICAL] VT-001 Critical CVSS score", proc.stdout)
        self.assertIn("Ranked vulnerabilities (all 5, by priority score):", proc.stdout)

    def test_messy_example_exits_one(self):
        proc = run_cli("triage", "examples/messy.csv")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("read 13 rows, 12 unique vulnerabilities across 5 hosts (1 duplicate row removed), 17 findings (critical 5, high 3, medium 4, low 5)", proc.stdout)
        self.assertIn("[LOW] VT-011 Duplicate row", proc.stdout)
        self.assertIn("[HIGH] VT-006 Host with many critical vulnerabilities", proc.stdout)

    def test_portfolio_example_exits_one(self):
        proc = run_cli("triage", "examples/portfolio.csv")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("read 20 rows, 20 unique vulnerabilities across 7 hosts", proc.stdout)
        self.assertIn("20 findings (critical 11, high 9, medium 0, low 0)", proc.stdout)


class ThresholdTests(unittest.TestCase):
    def test_default_threshold_ignores_medium_only_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_csv(tmp, "medium.csv", ["web-01,203.0.113.10,CVE-2025-0001,high,high,web,internal,false,low,Bad CVSS value"])
            proc = run_cli("triage", str(path))
        self.assertEqual(proc.returncode, 0)
        self.assertIn("VT-008", proc.stdout)

    def test_min_severity_medium_fails_on_medium_finding(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_csv(tmp, "medium.csv", ["web-01,203.0.113.10,CVE-2025-0001,high,high,web,internal,false,low,Bad CVSS value"])
            proc = run_cli("triage", str(path), "--min-severity", "medium")
        self.assertEqual(proc.returncode, 1)

    def test_default_threshold_ignores_low_only_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_csv(tmp, "low.csv", ["web-01,203.0.113.10,,5.0,medium,web,internal,false,low,Advisory without a CVE identifier"])
            proc = run_cli("triage", str(path))
        self.assertEqual(proc.returncode, 0)
        self.assertIn("VT-009", proc.stdout)

    def test_min_severity_low_fails_on_low_finding(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_csv(tmp, "low.csv", ["web-01,203.0.113.10,,5.0,medium,web,internal,false,low,Advisory without a CVE identifier"])
            proc = run_cli("triage", str(path), "--min-severity", "low")
        self.assertEqual(proc.returncode, 1)

    def test_min_severity_medium_passes_on_low_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_csv(tmp, "low.csv", ["web-01,203.0.113.10,,5.0,medium,web,internal,false,low,Advisory without a CVE identifier"])
            proc = run_cli("triage", str(path), "--min-severity", "medium")
        self.assertEqual(proc.returncode, 0)

    def test_min_severity_low_fails_on_internet_exposed(self):
        proc = run_cli("triage", "examples/low-risk.csv", "--min-severity", "low")
        self.assertEqual(proc.returncode, 0)

    def test_min_severity_critical_still_fails_on_critical(self):
        proc = run_cli("triage", "examples/internet-exposed.csv", "--min-severity", "critical")
        self.assertEqual(proc.returncode, 1)

    def test_min_severity_critical_passes_on_high_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_csv(tmp, "high.csv", ["web-01,203.0.113.10,CVE-2025-0001,8.0,high,web,internal,false,low,High CVSS flaw"])
            proc = run_cli("triage", str(path), "--min-severity", "critical")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("VT-002", proc.stdout)


class TopTests(unittest.TestCase):
    def test_top_one_limits_table(self):
        proc = run_cli("triage", "examples/internet-exposed.csv", "--top", "1")
        self.assertEqual(proc.returncode, 1)
        table = proc.stdout.split("Findings:")[0]
        self.assertIn("Ranked vulnerabilities (top 1 of 5, by priority score):", table)
        self.assertIn("CVE-2025-2001", table)
        self.assertNotIn("CVE-2025-2005", table)

    def test_top_zero_shows_all_rows(self):
        proc = run_cli("triage", "examples/internet-exposed.csv", "--top", "0")
        self.assertEqual(proc.returncode, 1)
        table = proc.stdout.split("Findings:")[0]
        self.assertIn("Ranked vulnerabilities (all 5, by priority score):", table)
        self.assertIn("CVE-2025-2005", table)

    def test_top_larger_than_rows_shows_all(self):
        proc = run_cli("triage", "examples/internet-exposed.csv", "--top", "50")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("Ranked vulnerabilities (all 5, by priority score):", proc.stdout)

    def test_negative_top_is_usage_error(self):
        proc = run_cli("triage", "examples/low-risk.csv", "--top", "-1")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("must be 0 or greater", proc.stderr)

    def test_non_integer_top_is_usage_error(self):
        proc = run_cli("triage", "examples/low-risk.csv", "--top", "abc")
        self.assertEqual(proc.returncode, 2)

    def test_json_ignores_top_and_keeps_all_rows(self):
        proc = run_cli("triage", "examples/internet-exposed.csv", "--format", "json", "--top", "1")
        self.assertEqual(proc.returncode, 1)
        report = json.loads(proc.stdout)
        self.assertEqual(len(report["vulnerabilities"]), 5)


class ReportOutputTests(unittest.TestCase):
    def test_json_format_stdout(self):
        proc = run_cli("triage", "examples/internet-exposed.csv", "--format", "json")
        self.assertEqual(proc.returncode, 1)
        report = json.loads(proc.stdout)
        self.assertEqual(report["tool"], "vulntriage")
        self.assertEqual(report["version"], "1.0.0")
        self.assertEqual(report["summary"]["total"], 9)
        self.assertEqual(report["summary"]["critical"], 5)
        self.assertEqual(len(report["vulnerabilities"]), 5)
        self.assertEqual(len(report["findings"]), 9)

    def test_json_format_messy(self):
        proc = run_cli("triage", "examples/messy.csv", "--format", "json")
        self.assertEqual(proc.returncode, 1)
        report = json.loads(proc.stdout)
        self.assertEqual(report["summary"]["rows_read"], 13)
        self.assertEqual(report["summary"]["duplicates_removed"], 1)
        self.assertEqual(report["summary"]["unique_vulnerabilities"], 12)
        self.assertEqual(len(report["findings"]), 17)
        dup = [f for f in report["findings"] if f["rule_id"] == "VT-011"][0]
        self.assertEqual(dup["evidence"]["duplicate_of"], 2)

    def test_json_format_clean(self):
        proc = run_cli("triage", "examples/low-risk.csv", "--format", "json")
        self.assertEqual(proc.returncode, 0)
        report = json.loads(proc.stdout)
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["summary"]["total"], 0)
        self.assertEqual(len(report["vulnerabilities"]), 3)

    def test_json_to_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "report.json"
            proc = run_cli("triage", "examples/messy.csv", "--format", "json", "-o", str(out))
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(proc.stdout, "")
            report = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(report["summary"]["total"], 17)

    def test_text_to_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "report.txt"
            proc = run_cli("triage", "examples/low-risk.csv", "-o", str(out))
            self.assertEqual(proc.returncode, 0)
            self.assertEqual(proc.stdout, "")
            text = out.read_text(encoding="utf-8")
        self.assertIn("No findings.", text)

    def test_output_to_missing_directory_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "nope" / "report.txt"
            proc = run_cli("triage", "examples/low-risk.csv", "-o", str(out))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("cannot write", proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_unknown_format_is_usage_error(self):
        proc = run_cli("triage", "examples/low-risk.csv", "--format", "xml")
        self.assertEqual(proc.returncode, 2)

    def test_unknown_min_severity_is_usage_error(self):
        proc = run_cli("triage", "examples/low-risk.csv", "--min-severity", "urgent")
        self.assertEqual(proc.returncode, 2)


class ErrorHandlingTests(unittest.TestCase):
    def test_missing_path_exits_two(self):
        proc = run_cli("triage", "examples/does-not-exist.csv")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("vulntriage: error:", proc.stderr)
        self.assertIn("no such file or directory", proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_directory_path_exits_two(self):
        proc = run_cli("triage", "examples")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("is a directory", proc.stderr)

    def test_missing_column_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_csv(tmp, "bad.csv", ["web-01,CVE-2025-0001"], header="host,cve")
            proc = run_cli("triage", str(path))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("missing required column(s): ip, cvss", proc.stderr)

    def test_empty_file_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "empty.csv"
            path.write_text("", encoding="utf-8")
            proc = run_cli("triage", str(path))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("missing header", proc.stderr)

    def test_invalid_utf8_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "binary.csv"
            path.write_bytes(b"\xff\xfe\x00\x01")
            proc = run_cli("triage", str(path))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("not valid UTF-8", proc.stderr)

    def test_shuffled_columns_work(self):
        with tempfile.TemporaryDirectory() as tmp:
            header = "cvss,cve,host,ip,severity,exposure,exploit_known,criticality,title"
            row = "9.8,CVE-2025-0001,web-01,203.0.113.10,critical,internet,no,high,RCE in the upload handler"
            path = Path(tmp) / "shuffled.csv"
            path.write_text(header + "\n" + row + "\n", encoding="utf-8")
            proc = run_cli("triage", str(path), "--format", "json")
        self.assertEqual(proc.returncode, 1)
        report = json.loads(proc.stdout)
        self.assertEqual(report["vulnerabilities"][0]["host"], "web-01")
        self.assertEqual(report["summary"]["critical"], 2)


class RulesCommandTests(unittest.TestCase):
    def test_rules_command_lists_all_rules(self):
        proc = run_cli("rules")
        self.assertEqual(proc.returncode, 0)
        for rule_id in ALL_RULE_IDS:
            self.assertEqual(proc.stdout.count(rule_id), 1, rule_id)
        self.assertIn("Critical CVSS score", proc.stdout)
        self.assertIn("Duplicate row", proc.stdout)
        self.assertEqual(proc.stdout.count("Fix:"), 14)


if __name__ == "__main__":
    unittest.main()
