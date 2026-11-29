#!/usr/bin/env python3
"""Convenience entry point for the v0.7 read-only migration tool."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from prooflayer.foundation.migration_cli import main


if __name__ == "__main__":
    raise SystemExit(main())
