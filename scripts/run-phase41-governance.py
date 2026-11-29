#!/usr/bin/env python3
"""Run Phase41 governance from any working directory on Windows or Linux."""
from pathlib import Path
import runpy
import sys
root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root / 'milestones/phase41'))
runpy.run_path(str(root / 'milestones/phase41' / 'phase41_gate.py'), run_name='__main__')
