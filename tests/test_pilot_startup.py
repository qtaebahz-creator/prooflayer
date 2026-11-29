from __future__ import annotations

import json
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path

from prooflayer.gateway import ProofLayerGateway
from prooflayer.pilot import _load_bootstrap_contract


ROOT = Path(__file__).resolve().parents[1]


class PilotStartupTests(unittest.TestCase):
    def test_durable_snapshot_wins_when_packaged_bootstrap_file_differs(self) -> None:
        original = json.loads(
            (ROOT / "examples" / "delegation-parent-contract.json").read_text(
                encoding="utf-8"
            )
        )
        gateway = ProofLayerGateway()
        gateway.register_contract(original)
        events_before = gateway.get_events(original["contractId"])
        changed = deepcopy(original)
        changed["goal"]["description"] = "A changed packaged template."

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bootstrap.json"
            path.write_text(json.dumps(changed), encoding="utf-8")
            result = _load_bootstrap_contract(gateway, str(path))

        self.assertEqual("durable_snapshot", result["source"])
        self.assertFalse(result["documentMatched"])
        self.assertEqual(original, gateway.get_contract_document(original["contractId"]))
        self.assertEqual(events_before, gateway.get_events(original["contractId"]))
