#!/usr/bin/env python3
from pathlib import Path
import runpy,sys
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'milestones/phase44'))
runpy.run_path(str(ROOT/'milestones/phase44/phase44_gate.py'),run_name='__main__')
