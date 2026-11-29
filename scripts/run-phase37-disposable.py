#!/usr/bin/env python3
"""Entry point for the Phase37 Nginx hardening and disposable regression."""
from pathlib import Path
import runpy
runpy.run_path(str(Path(__file__).resolve().parents[1]/'milestones/phase37'/'phase37_gate.py'), run_name='__main__')
