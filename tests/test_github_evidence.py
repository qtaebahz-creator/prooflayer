from __future__ import annotations

import json
import unittest
from pathlib import Path

from prooflayer.gateway import ProofLayerGateway
from prooflayer.github_evidence import GitHubEvidenceCollector
from prooflayer.signing import HMACSigner


ROOT = Path(__file__).resolve().parents[1]


class FakeGitHubClient:
    def get_pull_request(self, repository: str, number: int) -> dict:
        return {
            "number": number,
            "state": "open",
            "merged": False,
            "html_url": "https://github.example/pull/101",
            "head": {"sha": "head-sha"},
            "base": {"sha": "base-sha"},
        }

    def get_check_runs(self, repository: str, ref: str) -> dict:
        return {
            "total_count": 2,
            "check_runs": [
                {"id": 1, "name": "unit", "status": "completed", "conclusion": "success"},
                {"id": 2, "name": "lint", "status": "completed", "conclusion": "success"},
            ],
        }

    def compare_commits(self, repository: str, base: str, head: str) -> dict:
        return {"files": [{"filename": "src/service.py"}, {"filename": "tests/test_service.py"}]}


class GitHubEvidenceTests(unittest.TestCase):
    def test_authoritative_collection_closes_coding_contract(self) -> None:
        document = json.loads((ROOT / "examples" / "coding-contract.json").read_text())
        gateway = ProofLayerGateway(HMACSigner(b"evidence-test-secret"))
        gateway.register_contract(document)
        gateway.approve_contract(document["contractId"], document["issuer"]["id"])
        gateway.activate_contract(document["contractId"])

        collector = GitHubEvidenceCollector(FakeGitHubClient(), gateway)  # type: ignore[arg-type]
        result = collector.collect_coding_contract(
            contract_id=document["contractId"],
            repository="example/project",
            pull_request_number=101,
        )
        self.assertTrue(result["verified"])
        receipt = gateway.fulfill_contract(document["contractId"])
        self.assertTrue(gateway.verify_receipt(receipt))

    def test_protected_workflow_change_fails_criterion(self) -> None:
        document = json.loads((ROOT / "examples" / "coding-contract.json").read_text())
        gateway = ProofLayerGateway(HMACSigner(b"protected-test-secret"))
        gateway.register_contract(document)
        gateway.approve_contract(document["contractId"], document["issuer"]["id"])
        gateway.activate_contract(document["contractId"])

        client = FakeGitHubClient()
        client.compare_commits = lambda repository, base, head: {  # type: ignore[method-assign]
            "files": [{"filename": ".github/workflows/release.yml"}]
        }
        result = GitHubEvidenceCollector(client, gateway).collect_coding_contract(  # type: ignore[arg-type]
            contract_id=document["contractId"],
            repository="example/project",
            pull_request_number=101,
        )
        self.assertFalse(result["verified"])
        self.assertFalse(result["criteria"]["protected_files_unchanged"]["verified"])


if __name__ == "__main__":
    unittest.main()

