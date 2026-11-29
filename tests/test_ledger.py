from __future__ import annotations

import unittest

from prooflayer.ledger import EventLedger


class LedgerTests(unittest.TestCase):
    def test_hash_chain_detects_tampering(self) -> None:
        ledger = EventLedger()
        ledger.append("contract-1", "contract.registered", {"value": 1})
        ledger.append("contract-1", "contract.approved", {"value": 2})
        self.assertTrue(ledger.verify())

        ledger._events[0]["payload"]["value"] = 999  # intentional adversarial test
        self.assertFalse(ledger.verify())


if __name__ == "__main__":
    unittest.main()

