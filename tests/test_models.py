from __future__ import annotations

import json
import unittest
from copy import deepcopy
from pathlib import Path

from prooflayer.errors import ContractError
from prooflayer.models import ExecutionContract


ROOT = Path(__file__).resolve().parents[1]


def example_contract() -> dict:
    return json.loads((ROOT / "examples" / "coding-contract.json").read_text(encoding="utf-8"))


class ContractModelTests(unittest.TestCase):
    def test_valid_example(self) -> None:
        contract = ExecutionContract.from_dict(example_contract())
        self.assertEqual("aec.github.fix-73", contract.contract_id)
        self.assertEqual(3, len(contract.criteria))

    def test_duplicate_criterion_id_is_rejected(self) -> None:
        document = example_contract()
        duplicate = deepcopy(document["successCriteria"][0])
        document["successCriteria"].append(duplicate)
        with self.assertRaises(ContractError):
            ExecutionContract.from_dict(document)

    def test_unbounded_tool_access_is_rejected(self) -> None:
        document = example_contract()
        document["permissions"]["allowedTools"] = []
        with self.assertRaises(ContractError):
            ExecutionContract.from_dict(document)


if __name__ == "__main__":
    unittest.main()

