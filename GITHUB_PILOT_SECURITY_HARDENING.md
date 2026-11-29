# GitHub Pilot security hardening — local candidate

**Scope:** This candidate is for a disposable, single-issue GitHub pilot, not production use.

- `pilot-github` generates an ephemeral private upstream shared secret and restricts upstream requests to those carrying it. This blocks unauthenticated direct requests to the GitHub MCP HTTP listener; it is **not** isolation against fully compromised local processes or privileged users.
- `pilot-github` enables a strict MCP proxy scope policy on tool calls using the contract's `goal.input.repository` and `issueNumber`:
  - `github.read_issue`: only the nominated issue.
  - `github.create_branch`: only a branch under `prooflayer/issue-<N>-`, based on `main`.
  - `github.write_file`: only root `README.md` on a scoped branch.
  - `github.create_pull_request`: only a draft PR from scoped branch into `main`.
  - `github.get_pull_request`: read-only in the nominated repository.
  - All other GitHub tool actions denied in pilot mode, even if the contract allowlist is broader.
- Authorization/approval from the original gateway is still required after scope checking.
- No Docker and no GitHub write operations are performed by the tests.
- Local app credentials, network access, GitHub token provider, and GitHub repo branch protection must be reviewed independently before any live write.
- The original Phase 112 candidate is unchanged; do not restore an old pilot process using the unhardened version.
- Restart with a *new* trial database if you need entirely reproducible isolated results. Never overwrite or erase existing pilot SQLite files.

Run from extracted project root, with compatible Python environment:

```powershell
$env:PYTHONPATH = "."
python -B -m unittest discover -s tests -p "test_github_pilot_hardening.py" -v
python -B -m unittest discover -s tests -p "test_end_to_end.py" -v
```

**Not proven:** effective GitHub repository branch protections, complete Windows E2E, CI success, real PR creation, hostile-local-process resistance, production readiness.
