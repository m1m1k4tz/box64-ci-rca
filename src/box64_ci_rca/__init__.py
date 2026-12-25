# SPDX-License-Identifier: MIT
"""Noise-stripping, signal-only Box64 CI RCA extractor and GitHub Actions toolkit."""

from .extractor import (
    SignalFinding,
    SignalReport,
    deduplicate_findings,
    extract_from_json_payload,
    extract_from_raw_log,
    extract_signal_report,
    make_fingerprint,
)
from .renderer import STICKY_COMMENT_MARKER, render_github_annotations, render_signal_markdown

__all__ = [
    "STICKY_COMMENT_MARKER",
    "SignalFinding",
    "SignalReport",
    "deduplicate_findings",
    "extract_from_json_payload",
    "extract_from_raw_log",
    "extract_signal_report",
    "make_fingerprint",
    "render_github_annotations",
    "render_signal_markdown",
]
