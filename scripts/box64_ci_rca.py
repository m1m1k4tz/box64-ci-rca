#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Standalone CLI entrypoint for box64-ci-rca (no pip install required)."""

from __future__ import annotations

from pathlib import Path
import sys

SCRIPT_DIR = str(Path(__file__).resolve().parent)
sys.path = [p for p in sys.path if p != SCRIPT_DIR]
ROOT = Path(__file__).resolve().parent.parent
SRC = str(ROOT / "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)

from box64_ci_rca.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
