# SPDX-License-Identifier: MIT
"""CLI for extracting noise-stripped, signal-only Box64 CI RCA summaries."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
from typing import Sequence

from .extractor import SignalReport, extract_signal_report
from .renderer import render_github_annotations, render_signal_markdown


def _collect_inputs(raw_paths: Sequence[str]) -> list[tuple[str, str]]:
    collected: list[tuple[str, str]] = []
    for raw in raw_paths:
        if raw == "-":
            collected.append(("<stdin>", sys.stdin.read()))
            continue
        p = Path(raw)
        if p.is_dir():
            for child in sorted(p.rglob("*")):
                if child.is_file() and child.suffix.lower() in (".log", ".stderr", ".txt", ".json"):
                    collected.append((str(child), child.read_text(encoding="utf-8", errors="replace")))
        elif p.is_file():
            collected.append((str(p), p.read_text(encoding="utf-8", errors="replace")))
        else:
            raise FileNotFoundError(f"Input path not found: {raw}")
    return collected


def _write_github_output(report: SignalReport, output_path: Path) -> None:
    lines = [
        f"status={report.status}",
        f"primary_route={report.primary_route}",
        f"finding_count={report.unique_findings_count}",
        f"error_count={report.error_count}",
        f"warning_count={report.warning_count}",
        f"has_findings={'true' if report.unique_findings_count > 0 else 'false'}",
        f"top_fingerprint={report.top_fingerprint or ''}",
        f"noise_reduction_pct={report.noise_reduction_pct}",
    ]
    with output_path.open("a", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="box64-ci-rca",
        description=(
            "Strip noise from Box64 CI logs and companion JSON reports (box64-triage, "
            "box64-wrapper-diff, box64-dynarec-oracle) to emit concise, deduplicated RCA signal."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_ext = sub.add_parser(
        "extract",
        help="Extract deduplicated signal-only RCA findings from logs/JSON files or directories.",
    )
    p_ext.add_argument(
        "inputs",
        nargs="+",
        help="Input log/JSON file paths, directories to scan, or '-' for stdin.",
    )
    p_ext.add_argument("--title", default="Box64 CI RCA", help="Markdown section title.")
    p_ext.add_argument("--max-findings", type=int, default=15, help="Max unique findings in Markdown table.")
    p_ext.add_argument("--include-warnings", action="store_true", help="Include severity=warning findings.")
    p_ext.add_argument(
        "--include-missing-opcodes",
        action="store_true",
        help="Include BOX64_DYNAREC_MISSING opcode stop warnings from raw logs.",
    )
    p_ext.add_argument("--sticky-marker", action="store_true", help="Prepend <!-- box64-ci-rca --> marker.")
    p_ext.add_argument("--format", choices=("markdown", "json"), default="markdown")
    p_ext.add_argument("--json-out", default=None, help="Write structured signal_rca.json to path.")
    p_ext.add_argument("--markdown-out", default=None, help="Write signal Markdown to path.")
    p_ext.add_argument(
        "--github-step-summary",
        action="store_true",
        help="Append signal Markdown to $GITHUB_STEP_SUMMARY if set.",
    )
    p_ext.add_argument(
        "--github-output",
        action="store_true",
        help="Write structured outputs to $GITHUB_OUTPUT if set.",
    )
    p_ext.add_argument(
        "--annotations",
        action="store_true",
        help="Print native GitHub Actions ::error / ::warning workflow annotations to stdout.",
    )
    p_ext.add_argument(
        "--fail-on-error",
        action="store_true",
        help="Exit with code 1 if any severity=error finding is present.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "extract":
        try:
            inputs = _collect_inputs(args.inputs)
        except (FileNotFoundError, OSError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

        report = extract_signal_report(
            inputs,
            include_warnings=args.include_warnings,
            include_missing_opcodes=args.include_missing_opcodes,
        )
        md = render_signal_markdown(
            report,
            max_findings=args.max_findings,
            include_marker=args.sticky_marker,
            title=args.title,
        )

        if args.json_out:
            out_p = Path(args.json_out)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(json.dumps(report.to_dict(), indent=2) + "\n", encoding="utf-8")

        if args.markdown_out:
            md_p = Path(args.markdown_out)
            md_p.parent.mkdir(parents=True, exist_ok=True)
            md_p.write_text(md, encoding="utf-8")

        if args.github_step_summary:
            summary_env = os.environ.get("GITHUB_STEP_SUMMARY")
            if summary_env:
                with Path(summary_env).open("a", encoding="utf-8") as fh:
                    fh.write(md)

        if args.github_output:
            output_env = os.environ.get("GITHUB_OUTPUT")
            if output_env:
                _write_github_output(report, Path(output_env))

        if args.annotations:
            for ann in render_github_annotations(report):
                print(ann)

        if args.format == "json":
            sys.stdout.write(json.dumps(report.to_dict(), indent=2) + "\n")
        else:
            sys.stdout.write(md)

        if args.fail_on_error and report.error_count > 0:
            return 1
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
