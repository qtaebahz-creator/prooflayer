"""Regression for Windows Docker backend dependency discovered in Phase 20."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]

class Phase20BackendImageTests(unittest.TestCase):
    def test_backend_built_with_cryptography_before_isolated_network_start(self):
        compose = (ROOT / "milestones/phase20/compose.phase20.yml").read_text()
        df = (ROOT / "milestones/phase20/Dockerfile.backend").read_text()
        self.assertIn("dockerfile: milestones/phase20/Dockerfile.backend", compose)
        self.assertIn("context: ..", compose)
        self.assertIn("cryptography>=42,<51", df)
        self.assertIn("FROM python:3.12-slim", df)
        self.assertIn("internal: true", compose)
        self.assertNotIn("    image: python:3.12-slim\n", compose)

if __name__ == "__main__":
    unittest.main()
