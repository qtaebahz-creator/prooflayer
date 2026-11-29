"""Reuse the validated Phase 16 ephemeral Docker lifecycle without a duplicate implementation."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path

_path = Path(__file__).with_name('run-phase16-postgres.py')
_spec = spec_from_file_location('_prooflayer_phase16_disposable', _path)
_module = module_from_spec(_spec)
_spec.loader.exec_module(_module)
docker_cluster = _module.docker_cluster
