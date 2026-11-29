"""Static and pure tests for new Phase22 disposable backup/outage runner."""
import ast
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'scripts/run-phase22-recovery.py'
SOURCE = SCRIPT.read_text(encoding='utf-8')
COMPOSE = (ROOT / 'milestones/phase21/compose.phase21.yml').read_text(encoding='utf-8')


class Phase22RecoverySafetyTests(unittest.TestCase):
    def test_script_is_syntactically_valid(self):
        ast.parse(SOURCE)

    def test_explicit_disposable_acknowledgement(self):
        self.assertIn("'--ack-disposable'", SOURCE)
        self.assertIn('if not args.ack_disposable:', SOURCE)
        self.assertIn("'prooflayer-phase22-' + secrets.token_hex(5)", SOURCE)

    def test_database_remains_tmpfs_and_unpublished(self):
        postgres = COMPOSE.split('  postgres:', 1)[1].split('  seed:', 1)[0]
        self.assertIn('/var/lib/postgresql/data', postgres)
        self.assertNotIn('ports:', postgres)
        self.assertIn('internal: true', COMPOSE)
        self.assertIn('127.0.0.1:18443:8443', COMPOSE)

    def test_restore_is_separate_database(self):
        self.assertIn("RESTORE_DB = 'prooflayer_phase22_restored'", SOURCE)
        self.assertIn("'createdb'", SOURCE)
        self.assertIn("'pg_restore'", SOURCE)
        self.assertIn("'pg_dump'", SOURCE)
        self.assertIn('PGDMP', SOURCE)
        self.assertIn('relforcerowsecurity', SOURCE)

    def test_fault_injection_only_in_disposable_compose_project(self):
        self.assertIn("compose('pause', 'postgres'", SOURCE)
        self.assertIn("compose('unpause', 'postgres'", SOURCE)
        self.assertIn("compose('restart', 'backend'", SOURCE)
        self.assertIn("compose('down', '--remove-orphans'", SOURCE)
        self.assertNotIn("'down', '-v'", SOURCE)

    def test_safety_guard_rejects_published_postgres_port(self):
        spec = importlib.util.spec_from_file_location('phase22_runner', SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with self.assertRaises(RuntimeError):
            module.is_temporary_compose_safe(COMPOSE.replace(
                '    tmpfs:\n      - /var/lib/postgresql/data',
                '    ports: ["55432:5432"]\n    tmpfs:\n      - /var/lib/postgresql/data'))
        module.is_temporary_compose_safe(COMPOSE)


if __name__ == '__main__':
    unittest.main()
