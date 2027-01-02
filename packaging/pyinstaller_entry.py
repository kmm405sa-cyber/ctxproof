"""Frozen-safe PyInstaller entrypoint for standalone ctxproof binaries."""

from __future__ import annotations

import multiprocessing
import sys
from pathlib import Path

if not getattr(sys, "frozen", False):
    _REPO_ROOT = Path(__file__).resolve().parents[1]
    if str(_REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(_REPO_ROOT))

from ctxproof.cli import main

if __name__ == "__main__":
    multiprocessing.freeze_support()
    raise SystemExit(main())
