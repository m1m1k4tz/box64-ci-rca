# SPDX-License-Identifier: MIT
"""Maintainer-only Markdown summary, sticky PR comment, and GitHub Actions annotation renderers."""

from __future__ import annotations

from .extractor import SignalReport

STICKY_COMMENT_MARKER = "<!-- box64-ci-rca -->"


def _escape_md_cell(text: str, *, max_len: int = 120) -> str:
    cleaned = text.replace("\n", " ").replace("|", "\\|").strip()
    if len(cleaned) > max_len:
        cleaned = cleaned[: max_len - 1].rstrip() + "…"
    return cleaned


def render_signal_markdown(
    report: SignalReport,
    *,
    max_findings: int = 15,
    include_marker: bool = False,
    title: str = "Box64 CI RCA",
) -> str:
    """Render an ultra-terse, noise-stripped Markdown summary for $GITHUB_STEP_SUMMARY or PR comments."""
    lines: list[str] = []
    if include_marker:
        lines.append(STICKY_COMMENT_MARKER)

    if not report.findings:
        lines.append(
            f"**{title}:** 0 findings "
            f"(stripped {report.noise_lines_stripped}/{report.total_raw_lines} noise lines, "
            f"{report.noise_reduction_pct}% reduction)."
        )
        return "\n".join(lines) + "\n"

    lines.append(f"### {title} — `{report.primary_route}`")
    lines.append("")
    lines.append(
        f"**{report.unique_findings_count} unique finding(s)** "
        f"({report.error_count} error, {report.warning_count} warning; "
        f"collapsed from {report.raw_findings_count} raw hits, "
        f"stripped {report.noise_lines_stripped}/{report.total_raw_lines} noise lines = {report.noise_reduction_pct}%)"
    )
    lines.append("")
    lines.append("| Sev | Category | Finding | Location | Action / Fix Hint | Hits |")
    lines.append("| :---: | :--- | :--- | :--- | :--- | ---: |")

    shown = report.findings[:max_findings]
    for f in shown:
        sev = "ERR" if f.severity == "error" else "WARN"
        loc = f"`{_escape_md_cell(f.location, max_len=60)}`" if f.location else "-"
        act = f"`{_escape_md_cell(f.action, max_len=90)}`" if f.action else "-"
        lines.append(
            f"| **{sev}** | `{f.category}` | {_escape_md_cell(f.title, max_len=90)} "
            f"| {loc} | {act} | {f.occurrences} |"
        )

    omitted = report.unique_findings_count - len(shown)
    if omitted > 0:
        lines.append("")
        lines.append(f"*({omitted} additional unique finding(s) omitted; inspect `signal_rca.json` artifact.)*")

    repros = list(dict.fromkeys(f.repro for f in shown if f.repro))
    if repros:
        lines.extend(["", "<details><summary>Copy-paste reproducer(s)</summary>", "", "```bash"])
        lines.extend(repros[:5])
        lines.extend(["```", "</details>"])

    return "\n".join(lines) + "\n"


def render_github_annotations(report: SignalReport, *, max_annotations: int = 10) -> list[str]:
    """Emit native GitHub Actions `::error` / `::warning` workflow commands."""
    out: list[str] = []
    for f in report.findings[:max_annotations]:
        level = "error" if f.severity == "error" else "warning"
        meta_parts: list[str] = [f"title=Box64 RCA ({f.category})"]
        file_val = f.meta.get("file")
        line_val = f.meta.get("line")
        if isinstance(file_val, str) and file_val:
            meta_parts.append(f"file={file_val}")
            if isinstance(line_val, int):
                meta_parts.append(f"line={line_val}")
        msg = f"{f.title}" + (f" — {f.action}" if f.action else "")
        msg = msg.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
        out.append(f"::{level} {','.join(meta_parts)}::{msg}")
    return out
