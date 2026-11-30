"""Phase 227 — CI evidence when check runs are not readable.

Found during the real-agent pilot: fine-grained personal access tokens cannot
be granted the Checks permission, so GitHub refuses the check-runs endpoint.
The collector then reads GitHub Actions workflow runs for the same commit and
records which source it used. It never takes CI results from the agent.
"""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from prooflayer.gateway import ProofLayerGateway
from prooflayer.github import GitHubAPIError
from prooflayer.github_evidence import GitHubEvidenceCollector
from prooflayer.signing import HMACSigner

ROOT = Path(__file__).resolve().parents[1]
HEAD = "h" * 40


class FakeGitHub:
    def __init__(self, *, check_runs=None, check_error=None, workflow_runs=None):
        self.check_runs = check_runs
        self.check_error = check_error
        self.workflow_runs = workflow_runs or []
        self.workflow_calls = 0

    def get_pull_request(self, repository, number):
        return {"number": number, "state": "open", "merged": False, "html_url": "u",
                "head": {"sha": HEAD}, "base": {"sha": "b" * 40}}

    def get_check_runs(self, repository, ref):
        if self.check_error:
            raise GitHubAPIError(self.check_error, "Resource not accessible by personal access token")
        return {"total_count": len(self.check_runs), "check_runs": self.check_runs}

    def get_workflow_runs(self, repository, head_sha):
        self.workflow_calls += 1
        return {"total_count": len(self.workflow_runs), "workflow_runs": self.workflow_runs}

    def compare_commits(self, repository, base, head):
        return {"files": [{"filename": "README.md"}]}


def run(name="ci", status="completed", conclusion="success", sha=HEAD):
    return {"id": 1, "name": name, "event": "pull_request", "status": status, "conclusion": conclusion, "head_sha": sha}


class CIEvidenceTests(unittest.TestCase):
    def setUp(self):
        doc = json.loads((ROOT / "examples" / "github-pilot-contract.json").read_text(encoding="utf-8"))
        doc["goal"]["input"]["repository"] = "o/r"
        self.cid = doc["contractId"]
        self.gateway = ProofLayerGateway(HMACSigner(b"safe-test-only-secret"))
        self.gateway.register_contract(doc)
        self.gateway.approve_contract(self.cid, doc["issuer"]["id"])
        self.gateway.activate_contract(self.cid)

    def collect(self, client):
        result = GitHubEvidenceCollector(client, self.gateway).collect_coding_contract(
            contract_id=self.cid, repository="o/r", pull_request_number=2
        )
        return result["criteria"]["ci_tests_passed"]

    def test_check_runs_remain_the_primary_source(self):
        client = FakeGitHub(check_runs=[run()])
        record = self.collect(client)
        self.assertTrue(record["verified"])
        self.assertEqual(client.workflow_calls, 0)

    def test_forbidden_check_runs_fall_back_to_workflow_runs(self):
        client = FakeGitHub(check_error=403, workflow_runs=[run()])
        record = self.collect(client)
        self.assertTrue(record["verified"])
        self.assertEqual(client.workflow_calls, 1)

    def test_fallback_evidence_names_its_source(self):
        captured = {}
        original = self.gateway.record_evidence

        def spy(contract_id, **kwargs):
            captured[kwargs["criterion_id"]] = kwargs["evidence"]
            return original(contract_id, **kwargs)

        self.gateway.record_evidence = spy  # type: ignore[method-assign]
        self.collect(FakeGitHub(check_error=403, workflow_runs=[run()]))
        ci = captured["ci_tests_passed"]
        self.assertEqual(ci["source"], "github.actions.workflow_runs")
        self.assertEqual(ci["checkRunsUnavailable"], 403)
        self.assertEqual(ci["headSha"], HEAD)
        self.assertEqual(ci["runs"][0]["conclusion"], "success")

    def test_failed_or_running_workflow_is_not_verified(self):
        for runs in ([run(conclusion="failure")], [run(status="in_progress", conclusion=None)], []):
            with self.subTest(runs=runs):
                self.assertFalse(self.collect(FakeGitHub(check_error=403, workflow_runs=runs))["verified"])

    def test_runs_for_another_commit_do_not_count(self):
        record = self.collect(FakeGitHub(check_error=403, workflow_runs=[run(sha="x" * 40)]))
        self.assertFalse(record["verified"])

    def test_other_github_errors_are_not_hidden(self):
        with self.assertRaises(GitHubAPIError):
            self.collect(FakeGitHub(check_error=500))


if __name__ == "__main__":
    unittest.main()
