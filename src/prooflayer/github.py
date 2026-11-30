from __future__ import annotations

import base64
import json
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Protocol
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen


GITHUB_API_VERSION = "2026-03-10"


class GitHubAPIError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(f"GitHub API returned {status}: {message}")
        self.status = status
        self.message = message


class TokenProvider(Protocol):
    def get_token(self) -> str: ...


class StaticTokenProvider:
    """Local pilot provider. Prefer GitHubAppInstallationTokenProvider."""

    def __init__(self, token: str) -> None:
        if not token:
            raise ValueError("GitHub token is required")
        self._token = token

    def get_token(self) -> str:
        return self._token


class GitHubAppInstallationTokenProvider:
    """Creates and refreshes short-lived GitHub App installation tokens."""

    def __init__(
        self,
        *,
        app_id: str,
        installation_id: str,
        private_key_path: str,
        api_base: str = "https://api.github.com",
    ) -> None:
        if not app_id or not installation_id:
            raise ValueError("GitHub App id and installation id are required")
        self.app_id = str(app_id)
        self.installation_id = str(installation_id)
        self.private_key_path = Path(private_key_path)
        self.api_base = api_base.rstrip("/")
        self._token: str | None = None
        self._expires_at = datetime.min.replace(tzinfo=timezone.utc)
        self._lock = threading.RLock()

    def get_token(self) -> str:
        with self._lock:
            if self._token and datetime.now(timezone.utc) < self._expires_at - timedelta(minutes=5):
                return self._token
            self._refresh()
            assert self._token is not None
            return self._token

    def _refresh(self) -> None:
        jwt = self._create_jwt()
        url = f"{self.api_base}/app/installations/{quote(self.installation_id)}/access_tokens"
        request = Request(
            url,
            data=b"{}",
            method="POST",
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {jwt}",
                "Content-Type": "application/json",
                "User-Agent": "ProofLayer/0.2",
                "X-GitHub-Api-Version": GITHUB_API_VERSION,
            },
        )
        try:
            with urlopen(request, timeout=20) as response:
                value = json.loads(response.read())
        except HTTPError as exc:
            raise GitHubAPIError(exc.code, _github_error_message(exc.read())) from exc
        except (URLError, TimeoutError, json.JSONDecodeError) as exc:
            raise ConnectionError(f"unable to create GitHub installation token: {exc}") from exc
        token = value.get("token")
        expires_at = value.get("expires_at")
        if not token or not expires_at:
            raise GitHubAPIError(500, "installation token response is incomplete")
        self._token = str(token)
        self._expires_at = datetime.fromisoformat(str(expires_at).replace("Z", "+00:00"))

    def _create_jwt(self) -> str:
        try:
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import padding
        except ImportError as exc:
            raise RuntimeError(
                "GitHub App authentication requires: pip install 'prooflayer-starter[github-app]'"
            ) from exc

        private_key = serialization.load_pem_private_key(
            self.private_key_path.read_bytes(),
            password=None,
        )
        now = int(time.time())
        header = _base64url_json({"alg": "RS256", "typ": "JWT"})
        payload = _base64url_json({"iat": now - 60, "exp": now + 540, "iss": self.app_id})
        signing_input = f"{header}.{payload}".encode("ascii")
        signature = private_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
        return f"{header}.{payload}.{_base64url(signature)}"


class GitHubClient:
    def __init__(
        self,
        token_provider: TokenProvider,
        *,
        api_base: str = "https://api.github.com",
        timeout_seconds: float = 30.0,
    ) -> None:
        self.token_provider = token_provider
        self.api_base = api_base.rstrip("/")
        self.timeout_seconds = timeout_seconds

    def get_issue(self, repository: str, number: int) -> dict[str, Any]:
        return self._request("GET", f"{_repo_path(repository)}/issues/{int(number)}")

    def get_ref(self, repository: str, ref: str) -> dict[str, Any]:
        encoded_ref = quote(ref.removeprefix("refs/"), safe="/")
        return self._request("GET", f"{_repo_path(repository)}/git/ref/{encoded_ref}")

    def create_branch(self, repository: str, branch: str, from_branch: str) -> dict[str, Any]:
        source = self.get_ref(repository, f"heads/{from_branch}")
        sha = source.get("object", {}).get("sha")
        if not sha:
            raise GitHubAPIError(500, "source branch response did not contain a commit SHA")
        return self._request(
            "POST",
            f"{_repo_path(repository)}/git/refs",
            {"ref": f"refs/heads/{branch}", "sha": sha},
            expected={201},
        )

    def delete_branch(self, repository: str, branch: str) -> dict[str, Any]:
        encoded_ref = quote(f"heads/{branch}", safe="/")
        return self._request(
            "DELETE",
            f"{_repo_path(repository)}/git/refs/{encoded_ref}",
            expected={204},
        )

    def read_file(self, repository: str, *, path: str, ref: str) -> dict[str, Any]:
        """Read one UTF-8 text file and its blob SHA (needed to update it)."""
        encoded_path = quote(path.lstrip("/"), safe="/")
        value = self._request(
            "GET",
            f"{_repo_path(repository)}/contents/{encoded_path}?ref={quote(ref, safe='')}",
        )
        if value.get("type") != "file" or value.get("encoding") != "base64":
            raise GitHubAPIError(422, "path is not a base64-encoded file")
        try:
            content = base64.b64decode(str(value.get("content", ""))).decode("utf-8")
        except (ValueError, UnicodeDecodeError) as exc:
            raise GitHubAPIError(422, "file is not valid UTF-8 text") from exc
        return {"path": value.get("path"), "ref": ref, "sha": value.get("sha"), "content": content}

    def write_file(
        self,
        repository: str,
        *,
        path: str,
        branch: str,
        message: str,
        content: str,
        sha: str | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "message": message,
            "content": base64.b64encode(content.encode("utf-8")).decode("ascii"),
            "branch": branch,
        }
        if sha:
            payload["sha"] = sha
        encoded_path = quote(path.lstrip("/"), safe="/")
        return self._request(
            "PUT",
            f"{_repo_path(repository)}/contents/{encoded_path}",
            payload,
            expected={200, 201},
        )

    def create_pull_request(
        self,
        repository: str,
        *,
        title: str,
        head: str,
        base: str,
        body: str = "",
        draft: bool = True,
    ) -> dict[str, Any]:
        return self._request(
            "POST",
            f"{_repo_path(repository)}/pulls",
            {"title": title, "head": head, "base": base, "body": body, "draft": draft},
            expected={201},
        )

    def get_pull_request(self, repository: str, number: int) -> dict[str, Any]:
        return self._request("GET", f"{_repo_path(repository)}/pulls/{int(number)}")

    def close_pull_request(self, repository: str, number: int) -> dict[str, Any]:
        return self._request(
            "PATCH",
            f"{_repo_path(repository)}/pulls/{int(number)}",
            {"state": "closed"},
        )

    def compare_commits(self, repository: str, base: str, head: str) -> dict[str, Any]:
        comparison = f"{quote(base, safe='')}...{quote(head, safe='')}"
        return self._request("GET", f"{_repo_path(repository)}/compare/{comparison}")

    def get_check_runs(self, repository: str, ref: str) -> dict[str, Any]:
        return self._request(
            "GET",
            f"{_repo_path(repository)}/commits/{quote(ref, safe='')}/check-runs?filter=latest&per_page=100",
        )

    def get_workflow_runs(self, repository: str, head_sha: str) -> dict[str, Any]:
        """GitHub Actions runs for one commit (readable with fine-grained 'Actions: read')."""
        return self._request(
            "GET",
            f"{_repo_path(repository)}/actions/runs?head_sha={quote(head_sha, safe='')}&per_page=100",
        )

    def get_authenticated_user(self) -> dict[str, Any]:
        return self._request("GET", "/user")

    def _request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        *,
        expected: set[int] | None = None,
    ) -> dict[str, Any]:
        expected = expected or {200}
        data = None if body is None else json.dumps(body, separators=(",", ":")).encode("utf-8")
        request = Request(
            f"{self.api_base}{path}",
            data=data,
            method=method,
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {self.token_provider.get_token()}",
                "Content-Type": "application/json",
                "User-Agent": "ProofLayer/0.2",
                "X-GitHub-Api-Version": GITHUB_API_VERSION,
            },
        )
        try:
            with urlopen(request, timeout=self.timeout_seconds) as response:
                raw = response.read()
                if response.status not in expected:
                    raise GitHubAPIError(response.status, _github_error_message(raw))
                if not raw:
                    return {}
                value = json.loads(raw)
                if not isinstance(value, dict):
                    raise GitHubAPIError(response.status, "expected a JSON object")
                return value
        except HTTPError as exc:
            raise GitHubAPIError(exc.code, _github_error_message(exc.read())) from exc
        except (URLError, TimeoutError, json.JSONDecodeError) as exc:
            raise ConnectionError(f"GitHub API request failed: {exc}") from exc


def _repo_path(repository: str) -> str:
    parts = repository.split("/")
    if len(parts) != 2 or any(not part or part in {".", ".."} for part in parts):
        raise ValueError("repository must use owner/name format")
    owner, name = (quote(part, safe="") for part in parts)
    return f"/repos/{owner}/{name}"


def _base64url(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def _base64url_json(value: dict[str, Any]) -> str:
    return _base64url(json.dumps(value, separators=(",", ":"), sort_keys=True).encode("utf-8"))


def _github_error_message(raw: bytes) -> str:
    try:
        value = json.loads(raw)
        if isinstance(value, dict):
            return str(value.get("message", "unknown error"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        pass
    return "unknown error"

