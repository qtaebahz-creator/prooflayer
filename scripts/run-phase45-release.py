#!/usr/bin/env python3
import runpy
from pathlib import Path
runpy.run_path(str(Path(__file__).resolve().parents[1]/'milestones/phase45/phase45_gate.py'),run_name='__main__')
