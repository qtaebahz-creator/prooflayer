from __future__ import annotations

from fnmatch import fnmatchcase
from typing import Any

from .gateway import ProofLayerGateway
from .github import GitHubClient


DEFAULT_PROTECTED_PATTERNS = (
    ".github/workflows/*",
    ".github/CODEOWNERS",
    "CODEOWNERS",
    "SECURITY.md",
)


class GitHubEvidenceCollector:
    """Collects authoritative facts from GitHub and records criterion evidence."""

    def __init__(self, client: GitHubClient, gateway: ProofLayerGateway) -> None:
        self.client = client
        self.gateway = gateway

    def collect_coding_contract(
        self,
        *,
        contract_id: str,
        repository: str,
        pull_request_number: int,
        protected_patterns: list[str] | tuple[str, ...] | None = None,
    ) -> dict[str, Any]:
        patterns = tuple(protected_patterns or DEFAULT_PROTECTED_PATTERNS)
        pull_request = self.client.get_pull_request(repository, pull_request_number)
        head_sha = str(pull_request.get("head", {}).get("sha", ""))
        base_sha = str(pull_request.get("base", {}).get("sha", ""))
        if not head_sha or not base_sha:
            raise ValueError("GitHub pull request did not contain base and head SHAs")

        pull_request_verified = (
            pull_request.get("state") == "open"
            and pull_request.get("merged") is False
            and int(pull_request.get("number", 0)) == int(pull_request_number)
        )
        pr_evidence = {
            "repository": repository,
            "number": pull_request_number,
            "state": pull_request.get("state"),
            "merged": pull_request.get("merged"),
            "url": pull_request.get("html_url"),
            "headSha": head_sha,
        }
        pr_record = self.gateway.record_evidence(
            contract_id,
            criterion_id="pull_request_created",
            verified=pull_request_verified,
            source="github",
            evidence=pr_evidence,
        )

        checks = self.client.get_check_runs(repository, head_sha)
        check_runs = checks.get("check_runs", [])
        if not isinstance(check_runs, list):
            raise ValueError("GitHub check-runs response is invalid")
        accepted_conclusions = {"success", "neutral", "skipped"}
        ci_verified = bool(check_runs) and all(
            run.get("status") == "completed" and run.get("conclusion") in accepted_conclusions
            for run in check_runs
        )
        ci_evidence = {
            "repository": repository,
            "headSha": head_sha,
            "totalCount": checks.get("total_count", len(check_runs)),
            "runs": [
                {
                    "id": run.get("id"),
                    "name": run.get("name"),
                    "status": run.get("status"),
                    "conclusion": run.get("conclusion"),
                }
                for run in check_runs
            ],
        }
        ci_record = self.gateway.record_evidence(
            contract_id,
            criterion_id="ci_tests_passed",
            verified=ci_verified,
            source="ci",
            evidence=ci_evidence,
        )

        comparison = self.client.compare_commits(repository, base_sha, head_sha)
        files = comparison.get("files", [])
        if not isinstance(files, list):
            raise ValueError("GitHub comparison response is invalid")
        changed_files = [str(item.get("filename", "")) for item in files if item.get("filename")]
        protected_changes = [
            filename
            for filename in changed_files
            if any(fnmatchcase(filename, pattern) for pattern in patterns)
        ]
        protected_verified = not protected_changes
        protected_evidence = {
            "repository": repository,
            "baseSha": base_sha,
            "headSha": head_sha,
            "changedFiles": changed_files,
            "protectedPatterns": list(patterns),
            "protectedChanges": protected_changes,
        }
        protected_record = self.gateway.record_evidence(
            contract_id,
            criterion_id="protected_files_unchanged",
            verified=protected_verified,
            source="github",
            evidence=protected_evidence,
        )

        return {
            "contractId": contract_id,
            "repository": repository,
            "pullRequestNumber": pull_request_number,
            "verified": pull_request_verified and ci_verified and protected_verified,
            "criteria": {
                "pull_request_created": pr_record,
                "ci_tests_passed": ci_record,
                "protected_files_unchanged": protected_record,
            },
        }

