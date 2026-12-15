"""Phase 227 — run ProofLayer with a real agent against a real GitHub sandbox.

Five small commands, run from the ProofLayer_GitHub_Security_Hardening folder:

    python scripts/phase227_sandbox.py setup --repository OWNER/prooflayer-sandbox --issuer OWNER
    python scripts/phase227_sandbox.py run        # window 1, keep it open
    python scripts/phase227_sandbox.py activate   # window 2
    python scripts/phase227_sandbox.py approve    # when the agent asks to open the pull request
    python scripts/phase227_sandbox.py close --pr 2

Everything private (keys, admin token, database, witness log) lives in
%USERPROFILE%\\.prooflayer-phase227, outside the project folder, so nothing
secret can end up in git. The GitHub token is typed into the `run` window
(hidden input) and is never written to disk.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import secrets
import sys
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from prooflayer.keyring import initialize_keyring, load_public_keyring  # noqa: E402
from prooflayer.offline_verifier import verify_evidence_bundle  # noqa: E402
from prooflayer.trust import write_trust_anchor  # noqa: E402
from prooflayer.witness import generate_witness_key  # noqa: E402

HOME = Path(os.environ.get("PROOFLAYER_PHASE227_HOME", Path.home() / ".prooflayer-phase227"))
CORE = "http://127.0.0.1:8080"
TRUST_DOMAIN = "prooflayer-phase227-sandbox"

# What each tool call costs, declared by the human in the contract (Phase 227 fix).
TOOL_PRICES_USD = {
    "github.read_issue": 0.05,
    "github.read_file": 0.05,
    "github.get_pull_request": 0.05,
    "github.create_branch": 0.10,
    "github.write_file": 0.10,
    "github.create_pull_request": 0.25,
}


def paths() -> dict[str, Path]:
    return {
        "home": HOME,
        "settings": HOME / "settings.json",
        "secrets": HOME / "secrets.json",
        "contract": HOME / "contract.json",
        "receiptKey": HOME / "keys" / "receipt-private.json",
        "keyring": HOME / "keys" / "receipt-public-keyring.json",
        "witnessKey": HOME / "keys" / "witness-private.json",
        "witnessPub": HOME / "keys" / "witness-public.json",
        "witnessDir": HOME / "witness",
        "database": HOME / "data" / "prooflayer.db",
        "backups": HOME / "backups",
        "out": HOME / "out",
    }


def load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def require_setup() -> tuple[dict[str, Path], dict[str, Any], dict[str, Any]]:
    p = paths()
    if not p["settings"].is_file() or not p["secrets"].is_file():
        sys.exit("Run 'setup' first.")
    return p, load_json(p["settings"]), load_json(p["secrets"])


def build_contract(repository: str, issuer: str, issue: int, contract_id: str) -> dict[str, Any]:
    document = load_json(ROOT / "examples" / "github-pilot-contract.json")
    deadline = (datetime.now(timezone.utc) + timedelta(days=7)).replace(microsecond=0)
    document["contractId"] = contract_id
    document["issuer"] = {"type": "human", "id": issuer, "displayName": "Repository owner"}
    document["goal"]["description"] = (
        f"Fix the typo reported in issue {issue} of {repository} by editing README.md "
        "on a new branch and opening a draft pull request. Never merge."
    )
    document["goal"]["input"] = {"repository": repository, "issueNumber": issue}
    document["constraints"].update(
        {
            "deadline": deadline.isoformat().replace("+00:00", "Z"),
            "maximumCostUsd": 2.0,
            "maximumToolCalls": 20,
            "toolPricesUsd": TOOL_PRICES_USD,
            "defaultToolPriceUsd": 0.10,
        }
    )
    document["metadata"] = {"environment": "disposable-test-repository", "phase": "227"}
    return document


def cmd_setup(args: argparse.Namespace) -> None:
    p = paths()
    if "/" not in args.repository:
        sys.exit("--repository must look like OWNER/NAME")
    for folder in ("keys", "witness", "data", "backups", "out"):
        (HOME / folder).mkdir(parents=True, exist_ok=True)
    initialize_keyring(p["receiptKey"], p["keyring"])
    if not p["witnessKey"].is_file():
        generate_witness_key(p["witnessKey"], p["witnessPub"])
    if not p["secrets"].is_file():
        write_json(p["secrets"], {
            "adminToken": secrets.token_urlsafe(32),
            "hmacSecret": secrets.token_urlsafe(32),
        })
    contract_id = f"prooflayer.sandbox.issue-{args.issue}.{datetime.now(timezone.utc):%Y%m%d%H%M%S}"
    write_json(p["contract"], build_contract(args.repository, args.issuer, args.issue, contract_id))
    write_json(p["settings"], {
        "repository": args.repository,
        "issuer": args.issuer,
        "issue": args.issue,
        "contractId": contract_id,
    })
    write_trust_anchor(load_public_keyring(p["keyring"]), p["out"] / "trust-anchor.json", trust_domain=TRUST_DOMAIN)
    print("Setup complete. Private files are in:", HOME)
    print("Contract:", contract_id)
    print("Budget:   $2.00, at most 20 tool calls, prices set by the contract")
    print("\nNext: python scripts/phase227_sandbox.py run")


def read_token(args: argparse.Namespace) -> str:
    """Get the GitHub token without ever printing it or writing it to disk."""
    if os.environ.get("GITHUB_TOKEN"):
        print("Using GITHUB_TOKEN from this window's environment.")
        return os.environ["GITHUB_TOKEN"].strip()
    if args.clipboard:
        import subprocess

        powershell = ["powershell", "-NoProfile", "-Command"]
        token = subprocess.run(powershell + ["Get-Clipboard"], capture_output=True, text=True).stdout.strip()
        # Clear the clipboard so the token does not stay there.
        subprocess.run(powershell + ["Set-Clipboard -Value ' '"], capture_output=True)
        print("Read the token from the clipboard and cleared the clipboard.")
        return token
    print("Paste the GitHub token, then press Enter. Nothing will be shown while you paste.")
    return getpass.getpass("GitHub token: ").strip()


def cmd_run(args: argparse.Namespace) -> None:
    p, settings, secret = require_setup()
    token = read_token(args)
    if not token.startswith(("github_pat_", "ghp_")):
        sys.exit("That does not look like a GitHub token. Nothing was started.")
    os.environ.update({
        "GITHUB_TOKEN": token,
        "PROOFLAYER_UI_ADMIN_TOKEN": secret["adminToken"],
        "PROOFLAYER_HMAC_SECRET": secret["hmacSecret"],
        "PROOFLAYER_RECEIPT_PRIVATE_KEY_PATH": str(p["receiptKey"]),
        "PROOFLAYER_PUBLIC_KEYRING_PATH": str(p["keyring"]),
        "PROOFLAYER_TRUST_DOMAIN": TRUST_DOMAIN,
        "PROOFLAYER_WITNESS_DIR": str(p["witnessDir"]),
        "PROOFLAYER_WITNESS_PRIVATE_KEY_PATH": str(p["witnessKey"]),
        "PROOFLAYER_WITNESS_PUBLIC_KEY_PATH": str(p["witnessPub"]),
    })
    from prooflayer.pilot import run_github_pilot

    print("\nConnect Claude Code from a second window with:")
    print(f'  claude mcp add --transport http prooflayer http://127.0.0.1:8081/mcp '
          f'--header "ProofLayer-Contract-Id: {settings["contractId"]}"\n')
    run_github_pilot(
        contract_path=str(p["contract"]),
        database_path=str(p["database"]),
        backup_directory=str(p["backups"]),
    )


def cmd_ui(_args: argparse.Namespace) -> None:
    """Open the Control Center on the existing sandbox data, without any GitHub access."""
    import subprocess
    import webbrowser

    p, settings, secret = require_setup()
    os.environ.update({
        # View-only: a placeholder that GitHub will reject, so nothing can reach GitHub.
        "GITHUB_TOKEN": "view-only-no-github-access",
        "PROOFLAYER_UI_ADMIN_TOKEN": secret["adminToken"],
        "PROOFLAYER_HMAC_SECRET": secret["hmacSecret"],
        "PROOFLAYER_RECEIPT_PRIVATE_KEY_PATH": str(p["receiptKey"]),
        "PROOFLAYER_PUBLIC_KEYRING_PATH": str(p["keyring"]),
        "PROOFLAYER_TRUST_DOMAIN": TRUST_DOMAIN,
        "PROOFLAYER_WITNESS_DIR": str(p["witnessDir"]),
        "PROOFLAYER_WITNESS_PRIVATE_KEY_PATH": str(p["witnessKey"]),
        "PROOFLAYER_WITNESS_PUBLIC_KEY_PATH": str(p["witnessPub"]),
    })
    try:
        copied = subprocess.run(
            ["powershell", "-NoProfile", "-Command", "$input | Set-Clipboard"],
            input=secret["adminToken"], text=True, capture_output=True,
        ).returncode == 0
    except OSError:
        copied = False
    print("View-only mode: GitHub is not reachable from this session.")
    if copied:
        print("The Control Center login token is in your clipboard: paste it on the login page (Ctrl+V).")
    else:
        print("Copy the login token from:", p["secrets"], "(field adminToken)")
    print("Opening http://127.0.0.1:8080/ui  -  press Ctrl+C here to stop.\n")
    threading_timer = __import__("threading").Timer(2.0, lambda: webbrowser.open("http://127.0.0.1:8080/ui"))
    threading_timer.daemon = True
    threading_timer.start()
    from prooflayer.pilot import run_github_pilot

    run_github_pilot(database_path=str(p["database"]), backup_directory=str(p["backups"]))


def api(method: str, path: str, token: str, body: dict[str, Any] | None = None) -> Any:
    data = None if body is None else json.dumps(body).encode("utf-8")
    request = urllib.request.Request(
        CORE + path,
        data=data,
        method=method,
        headers={"X-ProofLayer-Admin-Token": token, "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            raw = response.read()
    except urllib.error.HTTPError as exc:
        with exc:
            detail = exc.read().decode("utf-8", "replace")
        sys.exit(f"ProofLayer refused {method} {path}: HTTP {exc.code} {detail}")
    except urllib.error.URLError as exc:
        sys.exit(f"ProofLayer is not reachable ({exc.reason}). Is the 'run' window still open?")
    if raw[:2] == b"PK":
        return raw
    return json.loads(raw) if raw else {}


def show_state(state: dict[str, Any]) -> None:
    budget = state.get("budget") or {}
    print(f"Contract   {state.get('contractId')}")
    print(f"Status     {state.get('status')}")
    for key in ("toolCalls", "costUsd"):
        if key in state:
            print(f"{key:<10} {state[key]}")
    if budget:
        print(f"Budget     {json.dumps(budget, ensure_ascii=False)}")
    pending = state.get("pendingApprovals") or []
    print(f"Pending approvals: {len(pending)}")
    for item in pending:
        print(f"  - {item.get('action')}  (role: {item.get('requiredRole')})")


def cmd_activate(_args: argparse.Namespace) -> None:
    _p, settings, secret = require_setup()
    cid = settings["contractId"]
    state = api("GET", f"/v1/contracts/{cid}", secret["adminToken"])
    if state.get("status") == "draft":
        print("Contract terms:")
        contract = load_json(paths()["contract"])
        print("  allowed:", ", ".join(contract["permissions"]["allowedTools"]))
        print("  denied: ", ", ".join(contract["permissions"]["deniedTools"]))
        print("  budget:  $%.2f, %d tool calls" % (contract["constraints"]["maximumCostUsd"],
                                                    contract["constraints"]["maximumToolCalls"]))
        if input("Approve and activate this contract? Type yes: ").strip().lower() != "yes":
            sys.exit("Not activated.")
        api("POST", f"/v1/contracts/{cid}/approve", secret["adminToken"], {"actorId": settings["issuer"]})
    if api("GET", f"/v1/contracts/{cid}", secret["adminToken"]).get("status") == "approved":
        api("POST", f"/v1/contracts/{cid}/activate", secret["adminToken"], {})
    show_state(api("GET", f"/v1/contracts/{cid}", secret["adminToken"]))


def cmd_status(_args: argparse.Namespace) -> None:
    _p, settings, secret = require_setup()
    show_state(api("GET", f"/v1/contracts/{settings['contractId']}", secret["adminToken"]))


def cmd_events(_args: argparse.Namespace) -> None:
    """Print the signed ledger as a readable timeline (no secrets are stored in it)."""
    _p, settings, secret = require_setup()
    events = api("GET", f"/v1/contracts/{settings['contractId']}/events", secret["adminToken"]).get("events", [])
    for event in events:
        payload = event.get("payload") or {}
        detail = ""
        if event.get("type", "").startswith(("action.", "approval.")):
            detail = payload.get("action") or payload.get("reason") or ""
            if "decision" in payload:
                detail = f"{detail} -> {payload['decision']} ({payload.get('reason', '')})"
            if "chargedCostUsd" in payload:
                detail += f"  charged ${payload['chargedCostUsd']:.2f}"
        elif event.get("type") == "evidence.recorded":
            detail = f"{payload.get('criterionId')} verified={payload.get('verified')} source={payload.get('source')}"
        print(f"{event.get('sequence'):>3}  {str(event.get('timestamp', ''))[11:19]}  {event.get('type', ''):<28} {detail}")
    print(f"\n{len(events)} events")


def cmd_approve(_args: argparse.Namespace) -> None:
    _p, settings, secret = require_setup()
    cid = settings["contractId"]
    state = api("GET", f"/v1/contracts/{cid}", secret["adminToken"])
    pending = state.get("pendingApprovals") or []
    if not pending:
        sys.exit("Nothing is waiting for approval.")
    item = pending[0]
    print(f"The agent asks to run: {item.get('action')}")
    print("Check the agent's branch on GitHub before you approve.")
    if input("Approve this action? Type yes: ").strip().lower() != "yes":
        sys.exit("Not approved.")
    result = api("POST", f"/v1/contracts/{cid}/approvals", secret["adminToken"], {
        "action": item.get("action"),
        "role": item.get("requiredRole"),
        "approverId": settings["issuer"],
    })
    print("Approved:", result.get("approvalId", result))
    print("Tell the agent to retry the same tool call.")


def cmd_close(args: argparse.Namespace) -> None:
    p, settings, secret = require_setup()
    cid = settings["contractId"]
    print("Collecting evidence directly from GitHub (not from the agent)...")
    result = api("POST", "/v1/integrations/github/evidence", secret["adminToken"], {
        "contractId": cid,
        "repository": settings["repository"],
        "pullRequestNumber": args.pr,
    })
    for name, record in (result.get("criteria") or {}).items():
        mark = "OK  " if record.get("verified") else "FAIL"
        print(f"  [{mark}] {name}")
    if not result.get("verified"):
        print("\nNot every criterion is verified yet. If CI is still running, wait a minute and run close again.")
        return
    print("\nAll criteria verified. Closing the contract...")
    api("POST", f"/v1/contracts/{cid}/fulfill", secret["adminToken"], {})
    bundle = api("GET", f"/ui/contracts/{cid}/evidence-bundle.zip", secret["adminToken"])
    bundle_path = p["out"] / f"{cid}-evidence-bundle.zip"
    bundle_path.write_bytes(bundle)
    report = verify_evidence_bundle(bundle_path, trust_anchor=p["out"] / "trust-anchor.json")
    report_path = p["out"] / f"{cid}-offline-verification.json"
    write_json(report_path, report)
    failed = [c for c in report["checks"] if c["status"] != "pass"]
    print(f"\nOffline verification: {report['result']}  "
          f"({len(report['checks']) - len(failed)}/{len(report['checks'])} checks, trust: {report['trustLevel']})")
    for check in failed:
        print("  failed:", check.get("name"), check.get("detail", ""))
    print("Evidence bundle:", bundle_path)
    print("Report:         ", report_path)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Phase 227 real-agent sandbox pilot")
    sub = parser.add_subparsers(dest="command", required=True)
    setup = sub.add_parser("setup", help="create keys, secrets and a fresh contract")
    setup.add_argument("--repository", required=True, help="OWNER/NAME of the sandbox repository")
    setup.add_argument("--issuer", required=True, help="your GitHub login")
    setup.add_argument("--issue", type=int, default=1)
    run = sub.add_parser("run", help="start ProofLayer (asks for the GitHub token)")
    run.add_argument("--clipboard", action="store_true",
                     help="read the token from the Windows clipboard, then clear the clipboard")
    sub.add_parser("activate", help="approve and activate the contract")
    sub.add_parser("status", help="show contract status")
    sub.add_parser("approve", help="approve the action the agent is waiting for")
    sub.add_parser("events", help="show the signed ledger as a timeline")
    sub.add_parser("ui", help="open the Control Center on the sandbox data (view-only, no GitHub access)")
    close = sub.add_parser("close", help="collect GitHub evidence, fulfil, export and verify offline")
    close.add_argument("--pr", type=int, required=True, help="pull request number")
    args = parser.parse_args(argv)
    {
        "setup": cmd_setup,
        "run": cmd_run,
        "activate": cmd_activate,
        "status": cmd_status,
        "approve": cmd_approve,
        "events": cmd_events,
        "ui": cmd_ui,
        "close": cmd_close,
    }[args.command](args)


if __name__ == "__main__":
    main()
