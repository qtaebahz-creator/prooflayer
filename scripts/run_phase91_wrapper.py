"""Importable wrapper for the Phase91 CLI tests."""
import importlib.util
from pathlib import Path
path=Path(__file__).with_name('run-phase91-evidence.py')
spec=importlib.util.spec_from_file_location('phase91_cli',path)
module=importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
main=module.main
