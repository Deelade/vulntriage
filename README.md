# VulnTriage

[![CI](https://github.com/Deelade/vulntriage/actions/workflows/ci.yml/badge.svg)](https://github.com/Deelade/vulntriage/actions/workflows/ci.yml)

Vulnerability scan triage and prioritization for security analysts. VulnTriage reads a scanner CSV export, validates and deduplicates the rows, computes a deterministic 0-100 priority score for each unique vulnerability, checks 14 rules with stable IDs and severities, and reports what to fix first as text or JSON. Written in Python 3.10+ with zero external dependencies.

## Why

Scanner exports are noisy: the same finding appears twice, CVSS values are missing or wrong, and a medium bug on an internet-facing host sits next to a critical bug on an isolated lab box. VulnTriage turns that export into a ranked patch queue and a short list of data-quality problems, so an analyst can pick the next ticket with evidence instead of gut feeling. It runs offline in a terminal or in a CI job.

## How it works

1. **Parse** the CSV with the header row `host,ip,cve,cvss,severity,asset,exposure,exploit_known,criticality,title` (order does not matter; `host`, `ip`, `cve` and `cvss` are required columns, the rest are optional). Quoted fields, embedded commas and newlines, BOM and CRLF are handled.
2. **Validate and normalize** each row: strip whitespace, lowercase `cve`, `severity`, `exposure`, `exploit_known` and `criticality`, parse `cvss` as a number from 0.0 to 10.0, and keep a status of `ok`, `missing` or `invalid`.
3. **Deduplicate** exact duplicate rows (after normalization) and report each extra copy as a `VT-011` finding while scoring the row once.
4. **Score** every unique row from 0 to 100:

   ```
   priority_score = round(cvss * 4)            # CVSS weight: up to 40 points
                  + 25 if exploit_known        # public exploit or active exploitation
                  + 20 if exposure == internet
                  + 10 if criticality == high  # 5 if criticality == medium, else 0
   ```

   The result is clamped to 0-100. A missing or invalid CVSS contributes 0 from the CVSS term. The formula is fixed and fully deterministic.
5. **Evaluate** 14 rules (`VT-001` to `VT-014`): per-row risk and quality checks, one per-host check (`VT-006`), and one per duplicate row (`VT-011`).
6. **Report** the summary, the ranked vulnerability table (sorted by priority score, then CVSS, host, CVE and line) and every finding sorted by severity, host, CVE, rule ID and line.

## Requirements

Python 3.10 or newer. No third-party packages.

## Usage

Run from the repository root:

```
python -m vulntriage triage PATH [--format text|json] [--min-severity critical|high|medium|low] [--top N] [-o FILE]
python -m vulntriage rules
python -m vulntriage --version
```

`--min-severity` sets the lowest finding severity that makes the exit code `1` (default: `high`). `--top N` limits the text ranked table; `0` shows all rows (default: `10`). The JSON report always contains every unique vulnerability and every finding.

### Example: a low-risk export passes

```
$ python -m vulntriage triage examples/low-risk.csv
vulntriage 1.0.0: read 3 rows, 3 unique vulnerabilities across 3 hosts (0 duplicate rows removed), 0 findings (critical 0, high 0, medium 0, low 0)

Ranked vulnerabilities (all 3, by priority score):
  #  Score  CVSS  Exploit  Exposure  Host    CVE            Title
  1     21   5.3  no       internal  app-02  CVE-2025-1002  Information disclosure in the status endpoint
  2     12   3.1  no       internal  app-01  CVE-2025-1001  Reflected cross-site scripting in the search page
  3      9   2.2  no       internal  db-01   CVE-2025-1003  Minor denial of service in the query parser

No findings.
```

The exit code is `0`.

### Example: internet-facing criticals rise to the top

```
$ python -m vulntriage triage examples/internet-exposed.csv
vulntriage 1.0.0: read 5 rows, 5 unique vulnerabilities across 4 hosts (0 duplicate rows removed), 9 findings (critical 5, high 4, medium 0, low 0)

Ranked vulnerabilities (all 5, by priority score):
  #  Score  CVSS  Exploit  Exposure  Host    CVE            Title
  1     94   9.8  yes      internet  web-01  CVE-2025-2001  Remote code execution in the request parser
  2     71   9.1  yes      internal  vpn-01  CVE-2025-2004  Pre-authentication buffer overflow in the VPN gateway
  3     62   8.1  no       internet  web-01  CVE-2025-2002  Authentication bypass in the admin panel
  4     55   7.5  no       internet  api-01  CVE-2025-2003  Server-side request forgery in the webhook client
  5     36   6.5  no       internal  db-01   CVE-2025-2005  SQL injection in the reporting module

Findings:

[CRITICAL] VT-001 Critical CVSS score - examples/internet-exposed.csv vpn-01 CVE-2025-2004 line 5
  CVSS 9.1 is in the critical band (9.0-10.0).
  Evidence: line=5; host=vpn-01; cve=CVE-2025-2004; exposure=internal; cvss=9.1
  Fix: Patch or mitigate inside the emergency SLA and confirm the service is not exposed to untrusted networks.

[CRITICAL] VT-003 Known exploited vulnerability - examples/internet-exposed.csv vpn-01 CVE-2025-2004 line 5
  Marked exploit_known: public exploit code or active exploitation is known for CVE-2025-2004.
  Evidence: line=5; host=vpn-01; cve=CVE-2025-2004; exposure=internal; exploit_known=true
  Fix: Treat the finding as actively exploited: patch now or apply the vendor workaround, and add a detection rule for the exploit.
...
[HIGH] VT-005 Internet-facing high vulnerability - examples/internet-exposed.csv web-01 CVE-2025-2002 line 3
  CVSS 8.1 on an internet-facing host (web-01).
  Evidence: line=3; host=web-01; cve=CVE-2025-2002; exposure=internet; cvss=8.1
  Fix: Prioritize the patch and review whether the service must stay internet-facing.
```

The exit code is `1` because critical and high findings exist. The web-01 row scores 94 (CVSS 9.8 gives 39, known exploitation adds 25, internet exposure adds 20 and high asset criticality adds 10).

### Example: messy export with data-quality findings

```
$ python -m vulntriage triage examples/messy.csv --top 5
vulntriage 1.0.0: read 13 rows, 12 unique vulnerabilities across 5 hosts (1 duplicate row removed), 17 findings (critical 5, high 3, medium 4, low 5)

Ranked vulnerabilities (top 5 of 12, by priority score):
  #  Score  CVSS  Exploit  Exposure  Host       CVE            Title
  1     45   5.0  no       internet  web-02     -              Advisory without a CVE identifier
  2     44   9.8  no       internal  legacy-01  CVE-2024-3001  Deserialization flaw in the job runner
  3     43   9.4  no       internal  legacy-01  CVE-2024-3002  Heap overflow in the report parser
  4     42   9.2  no       internal  legacy-01  CVE-2024-3005  Use-after-free in the template engine
  5     41   9.1  no       internal  legacy-01  CVE-2024-3003  Path traversal in the file import

Findings:

[CRITICAL] VT-001 Critical CVSS score - examples/messy.csv legacy-01 CVE-2024-3001 line 2
  CVSS 9.8 is in the critical band (9.0-10.0).
  Evidence: line=2; host=legacy-01; cve=CVE-2024-3001; exposure=internal; cvss=9.8
  Fix: Patch or mitigate inside the emergency SLA and confirm the service is not exposed to untrusted networks.
```

This export triggers 11 different rules: `VT-001` (x5), `VT-002` (x2), `VT-006`, `VT-007`, `VT-008`, `VT-009`, `VT-010`, `VT-011`, `VT-012` (x2), `VT-013` and `VT-014`. The duplicate row (line 8 repeats line 2) is removed from scoring and reported once.

### Example: 20-row portfolio export

```
$ python -m vulntriage triage examples/portfolio.csv --top 5
vulntriage 1.0.0: read 20 rows, 20 unique vulnerabilities across 7 hosts (0 duplicate rows removed), 20 findings (critical 11, high 9, medium 0, low 0)

Ranked vulnerabilities (top 5 of 20, by priority score):
  #  Score  CVSS  Exploit  Exposure  Host    CVE            Title
  1     94   9.8  yes      internet  web-01  CVE-2025-4101  Remote code execution in the upload handler
  2     93   9.6  yes      internet  vpn-01  CVE-2025-4113  Buffer overflow in the VPN handshake
  3     85   7.5  yes      internet  web-02  CVE-2025-4105  Path traversal in the invoice download
  4     71   9.0  yes      internal  db-01   CVE-2025-4110  Privilege escalation in the database extension
  5     66   9.1  no       internet  web-02  CVE-2025-4104  SQL injection in the order lookup
```

### Bundled examples

| File | Rows | Unique | Duplicates | Findings |
| --- | --- | --- | --- | --- |
| `examples/low-risk.csv` | 3 | 3 | 0 | 0 |
| `examples/internet-exposed.csv` | 5 | 5 | 0 | 9 (5 critical, 4 high) |
| `examples/messy.csv` | 13 | 12 | 1 | 17 (5 critical, 3 high, 4 medium, 5 low) |
| `examples/portfolio.csv` | 20 | 20 | 0 | 20 (11 critical, 9 high) |

### JSON output

```
$ python -m vulntriage triage examples/internet-exposed.csv --format json
{
  "tool": "vulntriage",
  "version": "1.0.0",
  "source": "examples/internet-exposed.csv",
  "summary": {
    "rows_read": 5,
    "duplicates_removed": 0,
    "unique_vulnerabilities": 5,
    "hosts": 4,
    "total": 9,
    "critical": 5,
    "high": 4,
    "medium": 0,
    "low": 0
  },
  "vulnerabilities": [
    {
      "line": 2,
      "host": "web-01",
      "ip": "203.0.113.10",
      "cve": "CVE-2025-2001",
      "cvss": 9.8,
      "cvss_status": "ok",
      "severity_declared": "critical",
      "asset": "public-web",
      "exposure": "internet",
      "exploit_known": true,
      "criticality": "high",
      "title": "Remote code execution in the request parser",
      "priority_score": 94,
      "rule_ids": ["VT-001", "VT-003", "VT-004"]
    }
  ],
  "findings": [
    {
      "rule_id": "VT-001",
      "severity": "critical",
      "file": "examples/internet-exposed.csv",
      "line": 5,
      "host": "vpn-01",
      "cve": "CVE-2025-2004",
      "title": "Critical CVSS score",
      "detail": "CVSS 9.1 is in the critical band (9.0-10.0).",
      "remediation": "Patch or mitigate inside the emergency SLA and confirm the service is not exposed to untrusted networks.",
      "evidence": {"line": 5, "host": "vpn-01", "cve": "CVE-2025-2004", "exposure": "internal", "cvss": 9.1}
    }
  ]
}
```

The snippet above is shortened for the README; the real report has all 5 vulnerabilities and all 9 findings. Use `-o report.json` to write to a file instead of stdout.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Triage completed, no finding at or above `--min-severity` (default `high`) |
| `1` | Triage completed and at least one finding is at or above `--min-severity` |
| `2` | Usage, I/O or CSV error (missing file, missing header, missing required column, invalid UTF-8, bad flag) |

## Input columns

| Column | Required | Values | Notes |
| --- | --- | --- | --- |
| `host` | yes (column) | text | blank values raise `VT-010` and are not grouped for `VT-006` |
| `ip` | yes (column) | text | informational |
| `cve` | yes (column) | text | uppercased; blank values raise `VT-009` |
| `cvss` | yes (column) | 0.0-10.0 | blank raises `VT-007`; non-numeric or out-of-range raises `VT-008` |
| `severity` | optional | critical, high, medium, low, info | compared with the CVSS band for `VT-013` |
| `asset` | optional | text | informational |
| `exposure` | optional | internet, internal, unknown | blank becomes `unknown` and raises `VT-012`; other values also raise `VT-012` |
| `exploit_known` | optional | true/yes/y/1/t or false/no/n/0/f/blank | truthy values add 25 points and raise `VT-003` |
| `criticality` | optional | high, medium, low | adds 10, 5 or 0 points; other values add 0 |
| `title` | optional | text | shown in the ranked table and JSON |

Column names are matched case-insensitively; spaces and dashes become underscores (`Exploit Known` matches `exploit_known`).

## Rules

| ID | Severity | Detects |
| --- | --- | --- |
| VT-001 | critical | CVSS 9.0 to 10.0 |
| VT-002 | high | CVSS 7.0 to 8.9 |
| VT-003 | critical | `exploit_known` is true |
| VT-004 | critical | CVSS 9.0+ on an `internet` exposed host |
| VT-005 | high | CVSS 7.0 to 8.9 on an `internet` exposed host |
| VT-006 | high | one host with at least 5 unique critical CVEs (CVSS 9.0+) |
| VT-007 | medium | CVSS value is blank |
| VT-008 | medium | CVSS value is not a number from 0.0 to 10.0 |
| VT-009 | low | CVE identifier is blank |
| VT-010 | low | host is blank |
| VT-011 | low | exact duplicate row (one finding per extra copy) |
| VT-012 | low | exposure is blank, `unknown` or not `internet`/`internal` |
| VT-013 | medium | declared severity does not match the CVSS band, or is not a standard severity |
| VT-014 | medium | CVSS 7.0+ but exposure is not `internet`/`internal` |

Every finding carries the rule ID, severity, source file, line, host, CVE, plain detail, evidence map and a concrete fix. `python -m vulntriage rules` prints the same catalog.

## Project layout

```
vulntriage/
  __init__.py    version
  __main__.py    python -m vulntriage entry point
  models.py      Rule, VulnRow, Finding, TriageResult, VulnError
  rules.py       14 rules, CVSS bands, priority score, row/host/duplicate evaluation
  engine.py      CSV parsing, validation, dedupe, triage orchestration, file loading
  formats.py     text and JSON renderers, rules listing
  cli.py         argparse CLI and exit codes
tests/           unittest suite (221 tests)
examples/        four sample scanner exports
```

## Tests

```
python -m unittest discover -s tests -v
```

The suite has 221 tests and covers CVSS parsing and boundaries, header normalization and missing columns, quoted and multiline fields, every rule (positive and negative), priority scoring and rounding, deduplication, host grouping, ranking and sorting, text and JSON output, and CLI exit codes and thresholds. CI runs the same tests and demo commands on Python 3.10, 3.11 and 3.12.

## Limitations

- Triage only. It does not collect data, scan hosts, call vulnerability databases or check whether a CVE is really exploitable in your environment.
- The priority score is a transparent heuristic, not a prediction. It does not replace asset ownership, business context or analyst judgment.
- Rules are deterministic checks on the CSV columns. Descriptions, advisories and patch availability are not fetched.
- Duplicate detection compares normalized rows, so the same CVE with a different title or asset counts as a separate unique row (except `VT-006`, which counts unique CVEs per host).
- CVSS v4 vectors are not parsed; the tool expects the numeric base score in the `cvss` column.
- CSV only. JSON, XML and Excel scanner exports must be converted first.

## License

MIT. See [LICENSE](LICENSE).
