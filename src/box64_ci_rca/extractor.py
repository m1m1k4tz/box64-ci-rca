# SPDX-License-Identifier: MIT
"""Noise-stripping, fingerprint-deduplicating RCA signal extractor for Box64 CI."""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
import re
from typing import Iterable, Sequence

# ANSI CSI escapes & GitHub Actions UTC timestamps
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_GHA_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z\s+")

# Benign chatter dropped outright from raw Box64 / CTest / Ninja / CMake logs
_NOISE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^(?:\[BOX(?:64|32)\]\s*)?Dynarec (?:for |will |ARM64|RV64|LA64|PPC64)"),
    re.compile(r"^(?:\[BOX(?:64|32)\]\s*)?Box64 (?:with|on)\b"),
    re.compile(r"^(?:\[BOX(?:64|32)\]\s*)?Rename process to\b"),
    re.compile(r"^(?:\[BOX(?:64|32)\]\s*)?Running on\b"),
    re.compile(r"^(?:\[BOX(?:64|32)\]\s*)?Params database\b"),
    re.compile(r"^(?:\[BOX(?:64|32)\]\s*)?Using (?:native\(wrapped\)|emulated)\b"),
    re.compile(r"^(?:\[BOX(?:64|32)\]\s*)?(?:Will use|Look for|BOX64_[A-Z0-9_]+=)"),
    re.compile(r"^(?:\[BOX(?:64|32)\]\s*)?Counted \d+ Env var"),
    re.compile(r"^(?:\[BOX(?:64|32)\]\s*)?\d+\|Emitting \d+ bytes for \d+ x(?:64|86) bytes"),
    re.compile(r"^\s*\d+/\d+\s+Test\s+#\d+:.*Passed\s+[\d.]+\s+sec"),
    re.compile(r"^\s*Start\s+\d+:"),
    re.compile(r"^\[\d+/\d+\]\s+(?:Building|Linking|Generating)\b"),
    re.compile(r"^--\s+(?:Looking for|Found|Performing Test|Configuring|Generating|Build files)\b"),
)

# High-signal raw log extractors
_PLT_MISSING_RE = re.compile(
    r"Error:\s*(?:PltResolver(?:32)?:\s*)?Symbol\s+(?P<sym>[^\s(]+)"
    r"(?:\([^)]*?:\s*(?P<ver_sym>[^\s)]+)\))?\s+not found"
    r"(?:.*?\bin\s+(?P<lib>[^\s(,]+))?"
)
_SYM_QUOTED_MISSING_RE = re.compile(
    r'Symbol\s+"(?P<sym>[^"]+)"\s+not found(?:\s+in\s+0x[0-9a-fA-F]+\((?P<lib>[^)]+)\))?'
)
_DLOPEN_FAIL_RE = re.compile(
    r'(?:Cannot dlopen\("(?P<lib1>[^"]+)"|Error loading needed lib\s+(?P<lib2>[^\s\n]+))'
)
_DYNAREC_STOPPED_RE = re.compile(
    r"Dynarec stopped because of (?P<mode>x64|x86) Opcode (?P<bytes>[0-9A-Fa-f ]+?)(?:\s*=>\s*(?P<disasm>.+))?$"
)
_CRASH_SIGNAL_RE = re.compile(
    r"(?P<sig>SigSEGV|SIGSEGV|SIGILL|SIGBUS|SIGABRT|SIGFPE).*?"
    r"(?:(?:RIP|EIP)=?(?P<ip>0x[0-9a-fA-F]+))?"
)
_OPCODE_LINE_RE = re.compile(
    r"(?:x64|x86)\s+Opcode\s*(?:bytes)?[:=]\s*(?P<bytes>(?:[0-9a-fA-F]{2}\s+){1,8}[0-9a-fA-F]{2})"
)
_MMAP32_RE = re.compile(
    r"(?:MAP_32BIT|32bit mmap|Cannot allocate .* below 4GB|box32.*mmap.*failed)",
    re.IGNORECASE,
)
_CTEST_FAIL_ITEM_RE = re.compile(r"^\s*\d+\s*-\s*(?P<name>[^\s(]+)\s*\((?P<reason>[^)]+)\)")


@dataclass
class SignalFinding:
    """Single deduplicated, maintainer-actionable CI RCA finding."""

    fingerprint: str
    category: str
    severity: str  # "error" | "warning"
    title: str
    location: str | None = None
    action: str = ""
    repro: str | None = None
    occurrences: int = 1
    sources: list[str] = field(default_factory=list)
    meta: dict[str, object] = field(default_factory=dict)

    def to_dict(self) -> dict[str, object]:
        out: dict[str, object] = {
            "fingerprint": self.fingerprint,
            "category": self.category,
            "severity": self.severity,
            "title": self.title,
            "occurrences": self.occurrences,
        }
        if self.location:
            out["location"] = self.location
        if self.action:
            out["action"] = self.action
        if self.repro:
            out["repro"] = self.repro
        if self.sources:
            out["sources"] = list(self.sources)
        if self.meta:
            out["meta"] = dict(self.meta)
        return out


@dataclass
class SignalReport:
    """Aggregated signal-only RCA output with noise-stripping telemetry."""

    status: str  # "pass" | "fail"
    primary_route: str
    total_raw_lines: int
    noise_lines_stripped: int
    signal_lines_kept: int
    raw_findings_count: int
    findings: list[SignalFinding]

    @property
    def unique_findings_count(self) -> int:
        return len(self.findings)

    @property
    def error_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "error")

    @property
    def warning_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "warning")

    @property
    def noise_reduction_pct(self) -> float:
        if self.total_raw_lines <= 0:
            return 0.0
        return round((self.noise_lines_stripped / self.total_raw_lines) * 100.0, 1)

    @property
    def top_fingerprint(self) -> str | None:
        return self.findings[0].fingerprint if self.findings else None

    def to_dict(self) -> dict[str, object]:
        return {
            "status": self.status,
            "primary_route": self.primary_route,
            "summary": {
                "total_raw_lines": self.total_raw_lines,
                "noise_lines_stripped": self.noise_lines_stripped,
                "signal_lines_kept": self.signal_lines_kept,
                "noise_reduction_pct": self.noise_reduction_pct,
                "raw_findings": self.raw_findings_count,
                "unique_findings": self.unique_findings_count,
                "errors": self.error_count,
                "warnings": self.warning_count,
                "top_fingerprint": self.top_fingerprint,
            },
            "findings": [f.to_dict() for f in self.findings],
        }


def make_fingerprint(*parts: str) -> str:
    """Compute a stable 12-hex-char fingerprint immune to volatile addresses and paths."""
    normalized: list[str] = []
    for p in parts:
        s = re.sub(r"0x[0-9a-fA-F]+", "0xADDR", p.strip().lower())
        s = re.sub(r"\s+", " ", s)
        normalized.append(s)
    digest = hashlib.sha1("|".join(normalized).encode("utf-8")).hexdigest()
    return digest[:12]


def clean_line(raw: str) -> str:
    """Strip ANSI escape codes and leading GitHub Actions timestamps."""
    s = _ANSI_RE.sub("", raw).rstrip("\r\n")
    s = _GHA_TS_RE.sub("", s)
    return s.strip()


def is_noise_line(line: str) -> bool:
    if not line:
        return True
    return any(p.search(line) for p in _NOISE_PATTERNS)


def extract_from_raw_log(
    text: str,
    *,
    source: str = "<log>",
    include_missing_opcodes: bool = False,
) -> tuple[list[SignalFinding], int, int, int]:
    """Strip benign chatter from raw Box64/CTest logs and extract structured findings.

    Returns (findings, total_lines, noise_lines, signal_lines).
    """
    findings: list[SignalFinding] = []
    total_lines = 0
    noise_lines = 0
    signal_lines = 0
    in_ctest_failed = False
    last_crash: SignalFinding | None = None

    for raw in text.splitlines():
        total_lines += 1
        line = clean_line(raw)
        if is_noise_line(line):
            noise_lines += 1
            continue

        if "The following tests FAILED:" in line:
            in_ctest_failed = True
            signal_lines += 1
            continue

        if in_ctest_failed:
            m_ct = _CTEST_FAIL_ITEM_RE.match(line)
            if m_ct:
                signal_lines += 1
                tname = m_ct.group("name")
                reason = m_ct.group("reason").strip()
                findings.append(
                    SignalFinding(
                        fingerprint=make_fingerprint("ctest_failure", tname),
                        category="ctest_failure",
                        severity="error",
                        title=f"CTest `{tname}` failed ({reason})",
                        location=tname,
                        action=f"ctest --output-on-failure -R '^{tname}$'",
                        sources=[source],
                        meta={"test_name": tname, "reason": reason},
                    )
                )
                continue
            if line.startswith("Errors while running CTest"):
                in_ctest_failed = False
                noise_lines += 1
                continue
            in_ctest_failed = False

        m_plt = _PLT_MISSING_RE.search(line)
        if m_plt:
            signal_lines += 1
            sym = m_plt.group("ver_sym") or m_plt.group("sym")
            lib = m_plt.group("lib") or ""
            base_sym = sym.split("@", 1)[0]
            findings.append(
                SignalFinding(
                    fingerprint=make_fingerprint("wrapper_gap", base_sym, lib),
                    category="wrapper_gap",
                    severity="error",
                    title=f"Missing symbol `{sym}`" + (f" in `{lib}`" if lib else ""),
                    location=lib or None,
                    action=f"//GO({base_sym}, ",
                    sources=[source],
                    meta={"symbol": sym, "library": lib},
                )
            )
            continue

        m_qsym = _SYM_QUOTED_MISSING_RE.search(line)
        if m_qsym:
            signal_lines += 1
            sym = m_qsym.group("sym")
            lib = m_qsym.group("lib") or ""
            findings.append(
                SignalFinding(
                    fingerprint=make_fingerprint("wrapper_gap", sym, lib),
                    category="wrapper_gap",
                    severity="error",
                    title=f"Missing symbol `{sym}`" + (f" in `{lib}`" if lib else ""),
                    location=lib or None,
                    action=f"//GO({sym}, ",
                    sources=[source],
                    meta={"symbol": sym, "library": lib},
                )
            )
            continue

        m_dl = _DLOPEN_FAIL_RE.search(line)
        if m_dl:
            signal_lines += 1
            lib = m_dl.group("lib1") or m_dl.group("lib2") or ""
            findings.append(
                SignalFinding(
                    fingerprint=make_fingerprint("dlopen_failure", lib),
                    category="dlopen_failure",
                    severity="error",
                    title=f"Cannot load library `{lib}`",
                    location=lib,
                    action="Install/bundle library or add wrapper in src/wrapped*",
                    sources=[source],
                    meta={"library": lib},
                )
            )
            continue

        m_stop = _DYNAREC_STOPPED_RE.search(line)
        if m_stop:
            if include_missing_opcodes:
                signal_lines += 1
                mode = m_stop.group("mode")
                op_bytes = " ".join(m_stop.group("bytes").split()[:4]).upper()
                disasm = (m_stop.group("disasm") or "").strip()
                mnem = disasm.split()[0] if disasm else op_bytes
                findings.append(
                    SignalFinding(
                        fingerprint=make_fingerprint("dynarec_missing_opcode", mode, mnem),
                        category="dynarec_missing_opcode",
                        severity="warning",
                        title=f"DynaRec fallback on {mode} `{mnem}` (`{op_bytes}`)",
                        action="Check box64-opcode-matrix locate / vector-gaps",
                        sources=[source],
                        meta={"mode": mode, "mnemonic": mnem, "bytes": op_bytes},
                    )
                )
            else:
                noise_lines += 1
            continue

        if _MMAP32_RE.search(line):
            signal_lines += 1
            findings.append(
                SignalFinding(
                    fingerprint=make_fingerprint("mmap_32bit"),
                    category="mmap_32bit",
                    severity="error",
                    title="Box32 32-bit virtual address / MAP_32BIT exhaustion",
                    action="Audit box_mmap(MAP_32BIT) / wrapped32 pointer conversions",
                    sources=[source],
                )
            )
            continue

        m_sig = _CRASH_SIGNAL_RE.search(line)
        if m_sig:
            signal_lines += 1
            sig_name = m_sig.group("sig").upper().replace("SIGSEGV", "SIGSEGV")
            ip = m_sig.group("ip")
            finding = SignalFinding(
                fingerprint=make_fingerprint("crash_signal", sig_name, source),
                category="crash_signal",
                severity="error",
                title=f"Crash `{sig_name}`" + (f" at `{ip}`" if ip else ""),
                location=ip,
                action="Run box64-triage run to bisect DYNAREC/STRONGMEM/SAFEFLAGS",
                sources=[source],
                meta={"signal": sig_name, "ip": ip},
            )
            findings.append(finding)
            last_crash = finding
            continue

        m_op = _OPCODE_LINE_RE.search(line)
        if m_op and last_crash is not None:
            signal_lines += 1
            op_bytes = " ".join(m_op.group("bytes").split()).upper()
            last_crash.meta["opcode_bytes"] = op_bytes
            last_crash.action = f"Opcode `{op_bytes}` — run box64-dynarec-oracle --hex \"{op_bytes}\""
            last_crash.fingerprint = make_fingerprint(
                "crash_signal", str(last_crash.meta.get("signal", "")), op_bytes[:11]
            )
            continue

        noise_lines += 1

    return findings, total_lines, noise_lines, signal_lines


def extract_from_json_payload(
    data: dict[str, object],
    *,
    source: str = "<json>",
    include_warnings: bool = False,
) -> list[SignalFinding]:
    """Auto-detect and extract signal-only findings from companion Box64 JSON reports."""
    findings: list[SignalFinding] = []

    # 1. box64-triage run (rca_report.json)
    if "route" in data and "baseline" in data:
        route = str(data.get("route"))
        repro = str(data.get("repro_command") or "") or None
        base = data.get("baseline") or {}
        cls = (base.get("classification") or {}) if isinstance(base, dict) else {}
        assert isinstance(cls, dict)

        if route == "route_a_wrapper_gap":
            wr = data.get("wrapper_result") or {}
            cands = wr.get("candidates") if isinstance(wr, dict) else None
            if isinstance(cands, list) and cands:
                for c in cands:
                    if not isinstance(c, dict):
                        continue
                    sym = str(c.get("symbol", "?"))
                    lib = str(c.get("library_name", ""))
                    kind = str(c.get("classification", "unknown"))
                    expr = str(c.get("solved_line") or c.get("stub") or "")
                    findings.append(
                        SignalFinding(
                            fingerprint=make_fingerprint("wrapper_gap", sym, lib),
                            category="wrapper_gap",
                            severity="error",
                            title=f"Missing symbol `{sym}` in `{lib}` ({kind})",
                            location=str(c.get("private_header") or lib or ""),
                            action=expr,
                            repro=repro,
                            sources=[source],
                            meta={"route": route, "classification": kind, "library": lib},
                        )
                    )
            else:
                for ms in cls.get("missing_symbols") or []:
                    sym = str(ms)
                    findings.append(
                        SignalFinding(
                            fingerprint=make_fingerprint("wrapper_gap", sym),
                            category="wrapper_gap",
                            severity="error",
                            title=f"Missing symbol `{sym}`",
                            action=f"//GO({sym.split('@', 1)[0]}, ",
                            repro=repro,
                            sources=[source],
                            meta={"route": route},
                        )
                    )
            return findings

        if route == "route_b_dynarec_bug":
            bisect = data.get("bisect") or {}
            dr = data.get("dynarec_result") or {}
            assert isinstance(bisect, dict) and isinstance(dr, dict)
            subsys = str(bisect.get("likely_subsystem") or "dynarec")
            masking = ", ".join(str(x) for x in (bisect.get("masking_flags") or [])) or "DYNAREC=0"
            ml = dr.get("matrix_locate") if isinstance(dr.get("matrix_locate"), dict) else {}
            op_key = str(ml.get("key") or "")
            mnem = str(ml.get("mnemonic") or "")
            op_hex = str(cls.get("faulting_opcode_hex") or "")
            loc_str = None
            targets = ml.get("targets") if isinstance(ml, dict) else None
            if isinstance(targets, dict):
                for arch_name, tinfo in targets.items():
                    if not isinstance(tinfo, dict):
                        continue
                    pts = tinfo.get("insertion_points") or tinfo.get("locations") or []
                    if isinstance(pts, list) and pts and isinstance(pts[0], dict):
                        p0 = pts[0]
                        ln = p0.get("line") or p0.get("switch_line")
                        loc_str = f"{p0.get('file')}:{ln} ({arch_name})"
                        break
            label = f"{mnem} ({op_key})" if mnem and op_key else (op_hex or subsys)
            findings.append(
                SignalFinding(
                    fingerprint=make_fingerprint("dynarec_bug", op_key or op_hex, subsys, masking),
                    category="dynarec_bug",
                    severity="error",
                    title=f"DynaRec bug `{label}` [{subsys}]",
                    location=loc_str or str(cls.get("faulting_rip") or cls.get("faulting_eip") or ""),
                    action=f"Masked by `{masking}`",
                    repro=repro,
                    sources=[source],
                    meta={"route": route, "subsystem": subsys, "masking_flags": masking},
                )
            )
            return findings

        # Route C or other failure
        rc = cls.get("returncode")
        if rc not in (0, None):
            sig = str(cls.get("crash_signal") or f"exit={rc}")
            ip = str(cls.get("faulting_rip") or cls.get("faulting_eip") or "")
            findings.append(
                SignalFinding(
                    fingerprint=make_fingerprint("crash_signal", route, sig, str(cls.get("faulting_symbol") or "")),
                    category="crash_signal",
                    severity="error",
                    title=f"Failure `{sig}` ({route})",
                    location=ip or str(cls.get("faulting_symbol") or ""),
                    action="Inspect baseline stderr or rerun with BOX64_DYNAREC=0",
                    repro=repro,
                    sources=[source],
                    meta={"route": route, "returncode": rc},
                )
            )
        return findings

    # 2. box64-triage pr-test (pr_regression_test)
    if data.get("mode") == "pr_regression_test":
        pr_num = data.get("pr_number")
        tag = f"PR #{pr_num}" if pr_num is not None else "ref diff"
        if data.get("status") == "build_failed":
            findings.append(
                SignalFinding(
                    fingerprint=make_fingerprint("build_failed", str(pr_num or ""), str(data.get("arch") or "")),
                    category="ctest_failure",
                    severity="error",
                    title=f"{tag} build failed (`{data.get('arch')}`)",
                    action="Check Ninja/compiler error in head_build",
                    sources=[source],
                )
            )
            return findings
        ct = data.get("ctest")
        if isinstance(ct, dict):
            # Only report NEWLY failing tests vs exact base (strip pre-existing noise!)
            for tname in ct.get("newly_failed") or []:
                findings.append(
                    SignalFinding(
                        fingerprint=make_fingerprint("ctest_failure", str(tname)),
                        category="ctest_failure",
                        severity="error",
                        title=f"{tag} regressed CTest `{tname}` (passed on base)",
                        location=str(tname),
                        action=f"ctest --output-on-failure -R '^{tname}$'",
                        sources=[source],
                        meta={"pr_number": pr_num, "newly_failed": True},
                    )
                )
        if isinstance(data.get("bench"), dict):
            findings.extend(
                extract_from_json_payload(data["bench"], source=source, include_warnings=include_warnings)
            )
        if isinstance(data.get("ab"), dict):
            findings.extend(
                extract_from_json_payload(data["ab"], source=source, include_warnings=include_warnings)
            )
        return findings

    # 3. box64-triage bench (bench_micro / bench_macro)
    if data.get("mode") == "bench_micro":
        for row in data.get("kernels") or []:
            if not isinstance(row, dict):
                continue
            kname = str(row.get("kernel", "?"))
            st = str(row.get("status", "pass"))
            verdict = str(row.get("ab_verdict") or "")
            inst_delta = row.get("emitted_inst_delta")
            if st != "pass" or verdict == "regressed":
                findings.append(
                    SignalFinding(
                        fingerprint=make_fingerprint("bench_regression", kname, str(data.get("arch") or "")),
                        category="bench_regression",
                        severity="error",
                        title=f"Micro-kernel `{kname}` {verdict or st} (`{data.get('arch')}`)",
                        location=kname,
                        action=str(row.get("error") or "Run box64-triage bench --kernels " + kname),
                        sources=[source],
                        meta={"kernel": kname, "status": st, "ab_verdict": verdict},
                    )
                )
            elif include_warnings and isinstance(inst_delta, int) and inst_delta > 0:
                findings.append(
                    SignalFinding(
                        fingerprint=make_fingerprint("bench_bloat", kname, str(data.get("arch") or "")),
                        category="bench_regression",
                        severity="warning",
                        title=f"Micro-kernel `{kname}` emitted +{inst_delta} host insts",
                        location=kname,
                        action=f"Check codegen deltas: {row.get('codegen_deltas')}",
                        sources=[source],
                        meta={"kernel": kname, "emitted_inst_delta": inst_delta},
                    )
                )
        return findings

    if data.get("mode") == "bench_macro":
        if data.get("status") != "pass":
            findings.append(
                SignalFinding(
                    fingerprint=make_fingerprint("bench_macro_fail", str(data.get("arch") or "")),
                    category="bench_regression",
                    severity="error",
                    title=f"Macro benchmark failed (`{data.get('arch')}`)",
                    action="Inspect box64_a / box64_b exit codes",
                    sources=[source],
                )
            )
        return findings

    # 4. box64-wrapper-diff lint JSON
    if "findings" in data and "header" in data and "bits" in data:
        header = str(data.get("header"))
        for item in data.get("findings") or []:
            if not isinstance(item, dict):
                continue
            sev = str(item.get("severity", "warning"))
            if sev != "error" and not include_warnings:
                continue
            code = str(item.get("code", "lint"))
            sym = str(item.get("symbol", "?"))
            ln = item.get("line_number")
            sig = item.get("signature")
            findings.append(
                SignalFinding(
                    fingerprint=make_fingerprint("wrapper_lint", code, sym, Path(header).name),
                    category="wrapper_lint",
                    severity="error" if sev == "error" else "warning",
                    title=f"Wrapper lint `{code}` on `{sym}`" + (f" (`{sig}`)" if sig else ""),
                    location=f"{header}:{ln}" if ln else header,
                    action=str(item.get("message") or ""),
                    sources=[source],
                    meta={"file": header, "line": ln, "code": code, "symbol": sym},
                )
            )
        return findings

    # 4b. box64-wrapper-diff check-arity JSON
    if "box64_repo" in data and "mismatches" in data and "checked_count" in data:
        bits = data.get("bits", 32)
        for item in data.get("mismatches") or []:
            if not isinstance(item, dict):
                continue
            raw_sev = str(item.get("severity", "warning"))
            sev = "error" if raw_sev == "critical" else "warning"
            if sev != "error" and not include_warnings:
                continue
            sym = str(item.get("symbol", "?"))
            macro = str(item.get("macro", "GOM"))
            sig = str(item.get("signature", ""))
            hdr = str(item.get("header_file", ""))
            ln = item.get("header_line")
            c_file = Path(str(item.get("c_file", ""))).name
            c_line = item.get("c_line")
            sig_a = item.get("sig_arity")
            c_a = item.get("c_arity")
            reason = str(item.get("reason") or "")
            findings.append(
                SignalFinding(
                    fingerprint=make_fingerprint("wrapper_arity", str(bits), sym, sig),
                    category="wrapper_arity",
                    severity=sev,
                    title=f"Wrapper arity mismatch {macro}(`{sym}`, `{sig}`) [sig={sig_a} vs c={c_a}]",
                    location=f"{hdr}:{ln}" if ln else hdr,
                    action=f"{c_file}:{c_line} — {reason}" if c_file else reason,
                    sources=[source],
                    meta={"file": hdr, "line": ln, "symbol": sym, "bits": bits},
                )
            )
        return findings

    # 4c. box64-triage box32-test (box32_suite) JSON
    if data.get("mode") == "box32_suite":
        arch = str(data.get("arch") or "x86_64")
        for case in data.get("cases") or []:
            if not isinstance(case, dict):
                continue
            cname = str(case.get("name", "?"))
            verdict = case.get("ab_verdict")
            if verdict is not None:
                if verdict == "regression":
                    b_info = case.get("b") if isinstance(case.get("b"), dict) else {}
                    b_rc = b_info.get("returncode")
                    b_err = str(b_info.get("stderr") or "").splitlines()[:1]
                    findings.append(
                        SignalFinding(
                            fingerprint=make_fingerprint("box32_regression", cname, arch),
                            category="box32_regression",
                            severity="error",
                            title=f"Box32 probe `{cname}` regressed (`{arch}`, rc={b_rc})",
                            location=cname,
                            action=b_err[0] if b_err else f"Run box64-triage box32-test --cases {cname}",
                            sources=[source],
                            meta={"probe": cname, "arch": arch, "ab_verdict": verdict},
                        )
                    )
                elif verdict == "both_fail" and include_warnings:
                    findings.append(
                        SignalFinding(
                            fingerprint=make_fingerprint("box32_preexisting", cname, arch),
                            category="box32_regression",
                            severity="warning",
                            title=f"Box32 probe `{cname}` pre-existing failure on both base and head (`{arch}`)",
                            location=cname,
                            action=f"Run box64-triage box32-test --cases {cname}",
                            sources=[source],
                            meta={"probe": cname, "arch": arch, "ab_verdict": verdict},
                        )
                    )
            elif case.get("status") != "pass":
                rc = case.get("returncode")
                err_lines = str(case.get("stderr") or "").splitlines()[:1]
                findings.append(
                    SignalFinding(
                        fingerprint=make_fingerprint("box32_regression", cname, arch),
                        category="box32_regression",
                        severity="error",
                        title=f"Box32 probe `{cname}` failed (`{arch}`, rc={rc})",
                        location=cname,
                        action=err_lines[0] if err_lines else f"Run box64-triage box32-test --cases {cname}",
                        sources=[source],
                        meta={"probe": cname, "arch": arch, "returncode": rc},
                    )
                )
        return findings

    # 5. box64-dynarec-oracle report (single / ab / gap_fuzz)
    if data.get("mode") == "gap_fuzz":
        for entry in data.get("results") or []:
            if not isinstance(entry, dict):
                continue
            if entry.get("ab_delta") == "regression" or entry.get("status") == "fail":
                key = str(entry.get("key", "?"))
                mnem = str(entry.get("mnemonic") or key)
                findings.append(
                    SignalFinding(
                        fingerprint=make_fingerprint("dynarec_bug", "gap_fuzz", key),
                        category="dynarec_bug",
                        severity="error",
                        title=f"Opcode gap fuzz failure `{mnem}` (`{key}`)",
                        location=key,
                        action=f"ab_delta={entry.get('ab_delta') or entry.get('status')}",
                        sources=[source],
                    )
                )
        return findings

    if "status" in data and ("mismatches" in data or "entries" in data):
        if data.get("status") == "fail":
            entries = data.get("entries")
            if isinstance(entries, list):
                for e in entries:
                    if not isinstance(e, dict) or e.get("status") != "fail":
                        continue
                    prof = str(e.get("profile") or data.get("arch") or "oracle")
                    verdict = str(e.get("ab_verdict") or "fail")
                    findings.append(
                        SignalFinding(
                            fingerprint=make_fingerprint("dynarec_bug", "oracle", prof, verdict),
                            category="dynarec_bug",
                            severity="error",
                            title=f"DynaRec oracle mismatch on `{prof}` (`{verdict}`)",
                            location=prof,
                            action=str(e.get("error") or f"mismatches={e.get('mismatch_count', '?')}"),
                            sources=[source],
                        )
                    )
            else:
                mm = data.get("mismatches") or []
                cnt = len(mm) if isinstance(mm, list) else 1
                findings.append(
                    SignalFinding(
                        fingerprint=make_fingerprint("dynarec_bug", "oracle", str(data.get("arch") or "")),
                        category="dynarec_bug",
                        severity="error",
                        title=f"DynaRec oracle mismatch ({cnt} diff(s), arch=`{data.get('arch')}`)",
                        action=str(data.get("error") or "Inspect oracle mismatch registers/host_disassembly"),
                        sources=[source],
                    )
                )

    return findings


def deduplicate_findings(findings: Iterable[SignalFinding]) -> list[SignalFinding]:
    """Collapse findings with identical root-cause fingerprints into single counted entries."""
    by_fp: dict[str, SignalFinding] = {}
    for f in findings:
        existing = by_fp.get(f.fingerprint)
        if existing is None:
            by_fp[f.fingerprint] = SignalFinding(
                fingerprint=f.fingerprint,
                category=f.category,
                severity=f.severity,
                title=f.title,
                location=f.location,
                action=f.action,
                repro=f.repro,
                occurrences=f.occurrences,
                sources=list(dict.fromkeys(f.sources)),
                meta=dict(f.meta),
            )
            continue
        existing.occurrences += f.occurrences
        if f.severity == "error":
            existing.severity = "error"
        if not existing.location and f.location:
            existing.location = f.location
        if len(f.action) > len(existing.action):
            existing.action = f.action
        if not existing.repro and f.repro:
            existing.repro = f.repro
        for src in f.sources:
            if src not in existing.sources:
                existing.sources.append(src)

    result = list(by_fp.values())
    result.sort(key=lambda item: (0 if item.severity == "error" else 1, -item.occurrences, item.category, item.title))
    return result


def _determine_primary_route(findings: Sequence[SignalFinding]) -> str:
    if not findings:
        return "clean"
    cats = {f.category for f in findings if f.severity == "error"} or {f.category for f in findings}
    if cats & {"wrapper_gap", "dlopen_failure", "wrapper_lint", "wrapper_arity"}:
        return "route_a_wrapper_gap"
    if cats & {"dynarec_bug", "dynarec_missing_opcode", "bench_regression"}:
        return "route_b_dynarec_bug"
    return "route_c_test_or_crash"


def extract_signal_report(
    inputs: Sequence[tuple[str, str]],
    *,
    include_warnings: bool = False,
    include_missing_opcodes: bool = False,
) -> SignalReport:
    """Ingest raw logs and/or JSON artifacts `(source_name, text)` into one deduplicated SignalReport."""
    raw_findings: list[SignalFinding] = []
    total_lines = 0
    noise_lines = 0
    signal_lines = 0

    for source_name, content in inputs:
        stripped = content.lstrip()
        parsed_json = False
        if stripped.startswith("{"):
            try:
                payload = json.loads(content)
                if isinstance(payload, dict):
                    j_findings = extract_from_json_payload(
                        payload, source=source_name, include_warnings=include_warnings
                    )
                    raw_findings.extend(j_findings)
                    n_lines = len(content.splitlines())
                    total_lines += n_lines
                    signal_lines += len(j_findings)
                    noise_lines += max(0, n_lines - len(j_findings))
                    parsed_json = True
            except json.JSONDecodeError:
                parsed_json = False

        if not parsed_json:
            l_findings, tot, noise, sig = extract_from_raw_log(
                content,
                source=source_name,
                include_missing_opcodes=include_missing_opcodes,
            )
            raw_findings.extend(l_findings)
            total_lines += tot
            noise_lines += noise
            signal_lines += sig

    deduped = deduplicate_findings(raw_findings)
    if not include_warnings:
        deduped = [f for f in deduped if f.severity == "error"]

    status = "fail" if any(f.severity == "error" for f in deduped) else "pass"
    return SignalReport(
        status=status,
        primary_route=_determine_primary_route(deduped),
        total_raw_lines=total_lines,
        noise_lines_stripped=noise_lines,
        signal_lines_kept=signal_lines,
        raw_findings_count=len(raw_findings),
        findings=deduped,
    )
