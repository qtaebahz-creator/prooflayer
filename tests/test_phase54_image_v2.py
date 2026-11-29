"""Phase54 Fix1 explicit v2 image pin and no regression to historical pins."""
import importlib.util
from pathlib import Path
import unittest
from milestones.phase52.ha import IMAGE,PINNED_POSTGRES_IMAGE_ID

P=Path(__file__).resolve().parents[1]/'scripts/run-phase54-quorum.py'
spec=importlib.util.spec_from_file_location('p54_v2',P)
runner=importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)

class Phase54ImageV2Tests(unittest.TestCase):
    def test_v2_exact_pin(self):
        runner.validate_phase54_image(runner.IMAGE_V2,runner.PINNED_IMAGE_V2_ID)
    def test_old_exact_pin_preserved(self):
        runner.validate_phase54_image(IMAGE,PINNED_POSTGRES_IMAGE_ID)
    def test_v2_rejects_old(self):
        with self.assertRaises(ValueError):runner.validate_phase54_image(runner.IMAGE_V2,PINNED_POSTGRES_IMAGE_ID)
    def test_old_rejects_v2(self):
        with self.assertRaises(ValueError):runner.validate_phase54_image(IMAGE,runner.PINNED_IMAGE_V2_ID)
    def test_unknown_image_rejected(self):
        with self.assertRaises(ValueError):runner.validate_phase54_image('postgres:latest',runner.PINNED_IMAGE_V2_ID)
    def test_invalid_v2_digest_rejected(self):
        with self.assertRaises(ValueError):runner.validate_phase54_image(runner.IMAGE_V2,'sha256:'+'0'*64)
    def test_all_container_image_uses_selected_image(self):
        code=P.read_text()
        self.assertNotIn("'--entrypoint','sh',IMAGE", code)
        self.assertNotIn("'--entrypoint','pg_basebackup',IMAGE", code)
        self.assertNotIn("data',IMAGE", code)
        self.assertIn('selected_image',code)
    def test_production_not_claimed(self):
        self.assertIn('PHASE54_HA: NOT_PROVEN',P.read_text())
        self.assertIn('PRODUCTION: BLOCKED',P.read_text())
