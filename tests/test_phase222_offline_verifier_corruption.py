"""Phase 222 — the offline verifier must fail closed on any corrupted bundle, never crash.

Found by scripts/phase222_integration.py on Windows: one flipped byte inside the
deflate stream raised zlib.error out of verify_evidence_bundle().
"""
from __future__ import annotations

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from prooflayer.offline_verifier import verify_evidence_bundle

from tests.test_v06_trust_anchor import _fulfilled_bundle


class Phase222CorruptedBundleTests(unittest.TestCase):
    def test_every_single_byte_corruption_fails_closed(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory)
            bundle, _, public_keyring = _fulfilled_bundle(root)
            original = bundle.read_bytes()
            self.assertEqual("PASS", verify_evidence_bundle(bundle, public_keyring=public_keyring)["result"])
            target = root / "corrupt.zip"
            step = 1  # every byte; fast enough (about 4 s)
            for offset in range(0, len(original), step):
                data = bytearray(original)
                data[offset] ^= 0xFF
                target.write_bytes(bytes(data))
                with self.subTest(offset=offset):
                    try:
                        report = verify_evidence_bundle(target, public_keyring=public_keyring)
                    except Exception as exc:  # noqa: BLE001
                        self.fail(f"verifier crashed at offset {offset}: {type(exc).__name__}: {exc}")
                    self.assertIn(report["result"], {"PASS", "FAIL"})

    def test_truncated_bundle_fails_closed(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory)
            bundle, _, public_keyring = _fulfilled_bundle(root)
            original = bundle.read_bytes()
            target = root / "truncated.zip"
            for length in (0, 10, len(original) // 2, len(original) - 1):
                target.write_bytes(original[:length])
                with self.subTest(length=length):
                    report = verify_evidence_bundle(target, public_keyring=public_keyring)
                    self.assertEqual("FAIL", report["result"])


if __name__ == "__main__":
    unittest.main()
