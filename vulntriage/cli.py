"""Command line interface for vulntriage."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from . import __version__
from .engine import triage_file
from .formats import FORMATS, format_rules_text, render
from .models import SEVERITIES, SEVERITY_RANK, VulnError


def _non_negative_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid int value: {value!r}") from exc
    if number < 0:
        raise argparse.ArgumentTypeError("must be 0 or greater")
    return number


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vulntriage",
        description=(
            "Vulnerability scan triage: dedupe scanner CSV rows, score them by "
            "risk and report what to fix first."
        ),
    )
    parser.add_argument(
        "--version", action="version", version=f"vulntriage {__version__}"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    triage = subparsers.add_parser(
        "triage", help="triage one scanner CSV export"
    )
    triage.add_argument("path", help="scanner CSV file")
    triage.add_argument(
        "--format",
        choices=FORMATS,
        default="text",
        help="report format (default: text)",
    )
    triage.add_argument(
        "--min-severity",
        choices=SEVERITIES,
        default="high",
        help="lowest severity that makes the exit code 1 (default: high)",
    )
    triage.add_argument(
        "--top",
        type=_non_negative_int,
        default=10,
        metavar="N",
        help="number of rows in the text ranked table; 0 shows all (default: 10)",
    )
    triage.add_argument(
        "-o",
        "--output",
        metavar="FILE",
        help="write the report to FILE instead of stdout",
    )

    subparsers.add_parser("rules", help="list all detection rules")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "rules":
        sys.stdout.write(format_rules_text())
        return 0

    if args.command == "triage":
        try:
            result = triage_file(args.path)
        except VulnError as exc:
            print(f"vulntriage: error: {exc}", file=sys.stderr)
            return 2

        report = render(result, args.format, args.top)
        if args.output:
            try:
                Path(args.output).write_text(report, encoding="utf-8")
            except OSError as exc:
                print(
                    f"vulntriage: error: cannot write {args.output}: "
                    f"{exc.strerror or exc}",
                    file=sys.stderr,
                )
                return 2
        else:
            sys.stdout.write(report)

        threshold = SEVERITY_RANK[args.min_severity]
        if any(SEVERITY_RANK[f.severity] >= threshold for f in result.findings):
            return 1
        return 0

    parser.error(f"unknown command: {args.command}")  # pragma: no cover
    return 2
