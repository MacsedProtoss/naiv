#!/usr/bin/env python3
"""Thin CLI entrypoint for the naios_mkrootfs package.

Parallel Python OverlayBD rootfs builder for naiOS.
"""

from __future__ import annotations

import sys
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from naios_mkrootfs.cli import main

if __name__ == "__main__":
    sys.exit(main())
