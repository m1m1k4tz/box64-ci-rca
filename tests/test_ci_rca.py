# SPDX-License-Identifier: MIT
"""Unit and CLI integration tests for box64-ci-rca."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from box64_ci_rca.cli import main
from box64_ci_rca.extractor import (
    extract_from_json_payload,
    extract_signal_report,
    make_fingerprint,
)
from box64_ci_rca.renderer import (
    STICKY_COMMENT_MARKER,
    render_github_annotations,
    render_signal_markdown,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURE_LOG = REPO_ROOT / "tests" / "fixtures" / "noisy_ci_failure.log"


class TestBox64CiRca(unittest.TestCase):
    def test_noisy_raw_log_strips_noise_and_deduplicates(self) -> None:
        raw_text = FIXTURE_LOG.read_text(encoding="utf-8")
        report = extract_signal_report([(str(FIXTURE_LOG), raw_text)])

        self.assertEqual(report.status, "fail")
        self.assertEqual(report.primary_route, "route_a_wrapper_gap")
        # 3 identical PltResolver errors collapse into 1 finding + 1 CTest failure = 2 unique findings
        self.assertEqual(report.raw_findings_count, 4)
        self.assertEqual(report.unique_findings_count, 2)
        self.assertGreater(report.noise_reduction_pct, 70.0)

        by_cat = {f.category: f for f in report.findings}
        self.assertEqual(by_cat["wrapper_gap"].occurrences, 3)
        self.assertIn("//GO(crc32_combine_gen, ", by_cat["wrapper_gap"].action)
        self.assertEqual(by_cat["ctest_failure"].location, "test_zlib")

        md = render_signal_markdown(report, include_marker=True)
        self.assertIn(STICKY_COMMENT_MARKER, md)
        self.assertIn("crc32_combine_gen", md)
        self.assertNotIn("Using native(wrapped) libc.so.6", md)

    def test_fingerprint_is_aslr_invariant(self) -> None:
        fp1 = make_fingerprint("crash_signal", "SIGSEGV", "RIP=0x7f1122334455")
        fp2 = make_fingerprint("crash_signal", "SIGSEGV", "RIP=0x7faabbccddee")
        self.assertEqual(fp1, fp2)

    def test_ingests_triage_pr_test_lint_and_bench_json(self) -> None:
        triage_route_b = {
            "route": "route_b_dynarec_bug",
            "repro_command": "BOX64_LOG=1 box64 app",
            "baseline": {
                "classification": {
                    "returncode": 139,
                    "crash_signal": "SIGSEGV",
                    "faulting_rip": "0x402000",
                    "faulting_opcode_hex": "66 0F 38 2A",
                }
            },
            "bisect": {
                "is_dynarec_bug": True,
                "likely_subsystem": "memory_ordering_strongmem",
                "masking_flags": ["DYNAREC=0", "STRONGMEM=2"],
            },
            "dynarec_result": {
                "matrix_locate": {
                    "key": "0x66_0x0F_0x38_0x2A",
                    "mnemonic": "MOVNTDQA",
                    "targets": {
                        "rv64": {
                            "implemented": True,
                            "locations": [
                                {"file": "src/dynarec/rv64/dynarec_rv64_660f38.c", "line": 400}
                            ],
                        }
                    },
                }
            },
        }
        pr_test_json = {
            "mode": "pr_regression_test",
            "pr_number": 4962,
            "arch": "x86_64",
            "status": "fail",
            "ctest": {
                # pre_existing_fail is NOT in newly_failed and must be stripped as noise
                "base": {"failed_tests": ["pre_existing_fail"]},
                "head": {"failed_tests": ["pre_existing_fail", "test_strtold"]},
                "newly_failed": ["test_strtold"],
                "newly_fixed": [],
            },
        }
        lint_json = {
            "header": "src/wrapped32/wrappedlibc_private.h",
            "bits": 32,
            "findings": [
                {
                    "code": "sret_endptr_arity_hazard",
                    "severity": "error",
                    "symbol": "strtold",
                    "line_number": 1767,
                    "signature": "pEEpBp_",
                    "message": "expected >= 2 leading pointers before Bp_",
                },
                {
                    "code": "ifdef_branch_partial_coverage",
                    "severity": "warning",
                    "symbol": "__errno",
                    "line_number": 2266,
                    "message": "active in one branch only",
                },
            ],
        }
        bench_json = {
            "mode": "bench_micro",
            "arch": "rv64",
            "status": "fail",
            "kernels": [
                {"kernel": "alu_flags_loop", "status": "pass", "emitted_inst_delta": 0},
                {
                    "kernel": "fp_rounding_zfa",
                    "status": "fail",
                    "ab_verdict": "regressed",
                    "error": "qNaN mismatch",
                },
            ],
        }

        report = extract_signal_report(
            [
                ("rca_report.json", json.dumps(triage_route_b)),
                ("pr_test.json", json.dumps(pr_test_json)),
                ("lint.json", json.dumps(lint_json)),
                ("bench.json", json.dumps(bench_json)),
            ],
            include_warnings=False,
        )
        # Warning (__errno) and passing kernel and pre-existing ctest fail must be excluded
        self.assertEqual(report.unique_findings_count, 4)
        cats = {f.category for f in report.findings}
        self.assertEqual(cats, {"dynarec_bug", "ctest_failure", "wrapper_lint", "bench_regression"})

        anns = render_github_annotations(report)
        self.assertTrue(
            any("file=src/wrapped32/wrappedlibc_private.h,line=1767" in a for a in anns)
        )

    def test_clean_run_emits_zero_findings_and_passes(self) -> None:
        clean_log = (
            "[BOX64] Dynarec for RV64\n"
            "[BOX64] Using native(wrapped) libc.so.6\n"
            "1/1 Test #1: test01 ...........................   Passed    0.01 sec\n"
        )
        report = extract_signal_report([("clean.log", clean_log)])
        self.assertEqual(report.status, "pass")
        self.assertEqual(report.primary_route, "clean")
        self.assertEqual(report.unique_findings_count, 0)
        md = render_signal_markdown(report)
        self.assertIn("0 findings", md)

    def test_cli_writes_github_step_summary_and_output(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            summary_f = td_p / "step_summary.md"
            output_f = td_p / "gh_output.txt"
            json_f = td_p / "signal.json"

            env = os.environ.copy()
            env["PYTHONPATH"] = str(REPO_ROOT / "src")
            env["GITHUB_STEP_SUMMARY"] = str(summary_f)
            env["GITHUB_OUTPUT"] = str(output_f)

            proc = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "scripts" / "box64_ci_rca.py"),
                    "extract",
                    str(FIXTURE_LOG),
                    "--github-step-summary",
                    "--github-output",
                    "--annotations",
                    "--json-out",
                    str(json_f),
                    "--fail-on-error",
                ],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1)
            self.assertIn("::error ", proc.stdout)
            self.assertIn("crc32_combine_gen", summary_f.read_text(encoding="utf-8"))
            gh_out = output_f.read_text(encoding="utf-8")
            self.assertIn("finding_count=2", gh_out)
            self.assertIn("primary_route=route_a_wrapper_gap", gh_out)
            data = json.loads(json_f.read_text(encoding="utf-8"))
            self.assertEqual(data["summary"]["unique_findings"], 2)

    def test_ingests_wrapper_arity_and_box32_suite_json(self) -> None:
        arity_json = {
            "box64_repo": "/tmp/box64",
            "bits": 32,
            "checked_count": 811,
            "skipped_variadic": 40,
            "unresolved_targets": 250,
            "mismatch_count": 2,
            "critical_count": 1,
            "mismatches": [
                {
                    "header_file": "src/wrapped32/wrappedlibc_private.h",
                    "header_line": 1759,
                    "macro": "GOS",
                    "symbol": "strtof128",
                    "target_func": "my32_strtof128",
                    "signature": "pEEpBp_",
                    "sig_arity": 3,
                    "c_file": "src/wrapped32/wrappedlibc.c",
                    "c_line": 1718,
                    "c_arity": 4,
                    "severity": "critical",
                    "reason": "Signature passes 3 arg(s) but my32_strtof128 expects 4",
                },
                {
                    "header_file": "src/wrapped32/wrappedlibc_private.h",
                    "header_line": 100,
                    "macro": "GO2",
                    "symbol": "__realpath_chk",
                    "target_func": "my32_realpath",
                    "signature": "pEEppi",
                    "sig_arity": 4,
                    "c_file": "src/wrapped32/wrappedlibc.c",
                    "c_line": 200,
                    "c_arity": 3,
                    "severity": "warning",
                    "reason": "trailing guest arg ignored",
                },
            ],
        }
        box32_ab_json = {
            "mode": "box32_suite",
            "status": "fail",
            "arch": "x86_64",
            "total": 3,
            "passed": 2,
            "failed": 1,
            "cases": [
                {"name": "mmap32_boundary", "status": "pass", "ab_verdict": "both_pass"},
                {
                    "name": "strtold_convert",
                    "status": "fail",
                    "ab_verdict": "both_fail",
                    "b": {"status": "fail", "returncode": -6, "stderr": "Symbol strtold not found"},
                },
                {
                    "name": "float128_convert",
                    "status": "pass",
                    "ab_verdict": "regression",
                    "b": {"status": "fail", "returncode": -11, "stderr": "SIGSEGV in libc.so.6"},
                },
            ],
        }

        report = extract_signal_report(
            [
                ("arity.json", json.dumps(arity_json)),
                ("box32_test.json", json.dumps(box32_ab_json)),
            ],
            include_warnings=False,
        )
        # Warning (__realpath_chk) and pre-existing both_fail (strtold_convert) must be stripped
        self.assertEqual(report.status, "fail")
        self.assertEqual(report.primary_route, "route_a_wrapper_gap")
        self.assertEqual(report.unique_findings_count, 2)
        cats = {f.category for f in report.findings}
        self.assertEqual(cats, {"wrapper_arity", "box32_regression"})
        anns = render_github_annotations(report)
        self.assertTrue(
            any("file=src/wrapped32/wrappedlibc_private.h,line=1759" in a for a in anns)
        )


if __name__ == "__main__":
    unittest.main()
