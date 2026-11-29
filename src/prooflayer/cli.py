from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from typing import Any

from .api import serve
from .gateway import ProofLayerGateway
from .launcher import ALREADY_RUNNING, BLOCKED, diagnose_startup
from .keyring import (
    initialize_keyring,
    key_status,
    load_public_keyring,
    revoke_key,
    rotate_keyring,
)
from .mcp import HTTPMCPUpstream, MCPProxy, serve_mcp_proxy
from .models import ExecutionContract
from .offline_verifier import (
    secret_from_environment,
    verify_evidence_bundle,
    write_verification_report,
)
from .pilot import run_github_pilot
from .signing import HMACSigner
from .trust import write_trust_anchor
from .witness import generate_witness_key


def _load(path: str) -> dict[str, Any]:
    value = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError("contract file must contain a JSON object")
    return value


def _gateway() -> ProofLayerGateway:
    secret = os.environ.get("PROOFLAYER_HMAC_SECRET", "prooflayer-development-secret")
    return ProofLayerGateway(HMACSigner(secret.encode("utf-8")))


def validate(path: str) -> None:
    contract = ExecutionContract.from_dict(_load(path))
    print(json.dumps({"valid": True, "contractId": contract.contract_id}, indent=2))


def demo(path: str) -> None:
    document = _load(path)
    gateway = _gateway()
    contract_id = document["contractId"]
    issuer_id = document["issuer"]["id"]

    gateway.register_contract(document)
    gateway.approve_contract(contract_id, issuer_id)
    gateway.activate_contract(contract_id)
    gateway.authorize_action(
        contract_id,
        action="github.read_issue",
        arguments={"issue": 73},
        idempotency_key="demo-read-73",
    )

    first_pr_attempt = gateway.authorize_action(
        contract_id,
        action="github.create_pull_request",
        arguments={"branch": "fix-73"},
    )
    gateway.record_approval(
        contract_id,
        action="github.create_pull_request",
        role="repository_owner",
        approver_id=issuer_id,
    )
    approved_pr_attempt = gateway.authorize_action(
        contract_id,
        action="github.create_pull_request",
        arguments={"branch": "fix-73"},
        idempotency_key="demo-create-pr",
    )

    gateway.record_evidence(
        contract_id,
        criterion_id="ci_tests_passed",
        verified=True,
        source="ci",
        evidence={"runId": "ci-100", "conclusion": "success"},
    )
    gateway.record_evidence(
        contract_id,
        criterion_id="pull_request_created",
        verified=True,
        source="github",
        evidence={"number": 101, "state": "open", "merged": False},
    )
    gateway.record_evidence(
        contract_id,
        criterion_id="protected_files_unchanged",
        verified=True,
        source="github",
        evidence={"protectedChanges": []},
    )
    receipt = gateway.fulfill_contract(contract_id)
    print(
        json.dumps(
            {
                "firstPullRequestAttempt": first_pr_attempt,
                "approvedPullRequestAttempt": approved_pr_attempt,
                "receipt": receipt,
                "receiptSignatureValid": gateway.verify_receipt(receipt),
                "ledgerValid": gateway.ledger.verify(),
            },
            indent=2,
            ensure_ascii=False,
        )
    )


def verify_bundle(
    path: str,
    *,
    report_path: str | None,
    json_output: bool,
    public_keyring: str | None = None,
    trust_anchor: str | None = None,
) -> bool:
    report = verify_evidence_bundle(
        path,
        hmac_secret=secret_from_environment(),
        public_keyring=public_keyring,
        trust_anchor=trust_anchor,
    )
    saved_report = write_verification_report(report, report_path) if report_path else None
    if json_output:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print("ProofLayer Portable Offline Verifier")
        print(f"Result: {report['result']}")
        if report.get("contractId"):
            print(f"Contract: {report['contractId']}")
        if report.get("trustLevel"):
            print(f"Trust level: {report['trustLevel']}")
        for check in report["checks"]:
            marker = "PASS" if check["status"] == "pass" else "FAIL"
            print(f"[{marker}] {check['id']}: {check['message']}")
        if saved_report:
            print(f"JSON report: {saved_report}")
    return report["result"] == "PASS"


def startup_diagnostic(
    *,
    host: str,
    core_port: int,
    proxy_port: int,
    github_port: int,
    resume_state: str | None,
    json_output: bool,
) -> int:
    report = diagnose_startup(
        host=host,
        core_port=core_port,
        proxy_port=proxy_port,
        github_port=github_port,
        resume_state_path=resume_state,
    )
    if json_output:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(f"ProofLayer startup status: {report['status'].upper()}")
        print(report["message"])
        for item in report["ports"]:
            marker = "BUSY" if item["busy"] else "FREE"
            print(f"[{marker}] {item['port']} {item['role']}")
        previous = report.get("resumeState")
        if previous:
            print(
                "Previous run: "
                f"{previous.get('status', 'unknown')} "
                f"{previous.get('version', 'unknown version')} "
                f"from {previous.get('projectRoot', 'unknown folder')}"
            )
    if report["status"] == ALREADY_RUNNING:
        return 10
    if report["status"] == BLOCKED:
        return 20
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(prog="prooflayer")
    subparsers = parser.add_subparsers(dest="command", required=True)

    validate_parser = subparsers.add_parser("validate", help="validate an execution contract")
    validate_parser.add_argument("contract")

    demo_parser = subparsers.add_parser("demo", help="run the GitHub contract demonstration")
    demo_parser.add_argument("contract")

    verifier_parser = subparsers.add_parser(
        "verify-bundle",
        help="verify an evidence bundle without starting ProofLayer services",
    )
    verifier_parser.add_argument("bundle")
    verifier_parser.add_argument(
        "--report",
        help="write a machine-readable JSON verification report",
    )
    verifier_parser.add_argument(
        "--json",
        action="store_true",
        help="print the complete JSON report instead of the human summary",
    )
    verifier_parser.add_argument(
        "--public-keyring",
        help="pin verification to a public keyring obtained through an independent channel",
    )
    verifier_parser.add_argument(
        "--trust-anchor",
        help="pin the exact keyring digest and active identity through an independently distributed trust anchor",
    )

    key_init_parser = subparsers.add_parser("key-init", help="create or validate the Ed25519 receipt identity")
    key_init_parser.add_argument("--private-key", required=True)
    key_init_parser.add_argument("--public-keyring", required=True)

    key_status_parser = subparsers.add_parser("key-status", help="validate the Ed25519 receipt identity")
    key_status_parser.add_argument("--private-key", required=True)
    key_status_parser.add_argument("--public-keyring", required=True)

    key_rotate_parser = subparsers.add_parser("key-rotate", help="rotate the Ed25519 receipt identity")
    key_rotate_parser.add_argument("--private-key", required=True)
    key_rotate_parser.add_argument("--public-keyring", required=True)
    key_rotate_parser.add_argument("--archive-directory", required=True)

    key_revoke_parser = subparsers.add_parser(
        "key-revoke",
        help="hard-revoke one retired Ed25519 receipt key",
    )
    key_revoke_parser.add_argument("--private-key", required=True)
    key_revoke_parser.add_argument("--public-keyring", required=True)
    key_revoke_parser.add_argument("--key-id", required=True)
    key_revoke_parser.add_argument("--reason", required=True)

    witness_init_parser = subparsers.add_parser(
        "witness-init",
        help="create a dedicated Ed25519 witness key pair for control C03",
    )
    witness_init_parser.add_argument("--private-key", required=True)
    witness_init_parser.add_argument("--public-key", required=True)

    trust_anchor_parser = subparsers.add_parser(
        "trust-anchor-export",
        help="export a secret-free exact keyring pin for independent distribution",
    )
    trust_anchor_parser.add_argument("--public-keyring", required=True)
    trust_anchor_parser.add_argument("--output", required=True)
    trust_anchor_parser.add_argument("--trust-domain", default="prooflayer-local")

    diagnostic_parser = subparsers.add_parser(
        "diagnose-startup",
        help="check required local ports and previous-run metadata without starting services",
    )
    diagnostic_parser.add_argument("--host", default="127.0.0.1")
    diagnostic_parser.add_argument("--core-port", default=8080, type=int)
    diagnostic_parser.add_argument("--proxy-port", default=8081, type=int)
    diagnostic_parser.add_argument("--github-port", default=8082, type=int)
    diagnostic_parser.add_argument("--resume-state")
    diagnostic_parser.add_argument("--json", action="store_true")

    serve_parser = subparsers.add_parser("serve", help="run the reference HTTP API")
    serve_parser.add_argument("--host", default="127.0.0.1")
    serve_parser.add_argument("--port", default=8080, type=int)

    proxy_parser = subparsers.add_parser("serve-mcp-proxy", help="run a ProofLayer MCP proxy")
    proxy_parser.add_argument("--host", default="127.0.0.1")
    proxy_parser.add_argument("--port", default=8081, type=int)
    proxy_parser.add_argument("--upstream", required=True)

    pilot_parser = subparsers.add_parser(
        "pilot-github",
        help="run the contract API, MCP proxy, and GitHub MCP server",
    )
    pilot_parser.add_argument("--host", default="127.0.0.1")
    pilot_parser.add_argument("--core-port", default=8080, type=int)
    pilot_parser.add_argument("--proxy-port", default=8081, type=int)
    pilot_parser.add_argument("--github-port", default=8082, type=int)
    pilot_parser.add_argument("--contract")
    pilot_parser.add_argument(
        "--database",
        help="persist contracts and the event ledger in a local SQLite database",
    )
    pilot_parser.add_argument(
        "--backup-directory",
        help="store validated SQLite backups outside the live database directory",
    )
    pilot_parser.add_argument(
        "--open-browser",
        action="store_true",
        help="open the local ProofLayer Control Center after startup",
    )
    pilot_parser.add_argument(
        "--resume-state",
        help="write non-secret runtime metadata for safe Windows resume guidance",
    )
    pilot_parser.add_argument(
        "--project-root",
        help="record the extracted project folder in the non-secret resume state",
    )

    args = parser.parse_args()
    if args.command == "validate":
        validate(args.contract)
    elif args.command == "demo":
        demo(args.contract)
    elif args.command == "verify-bundle":
        if not verify_bundle(
            args.bundle,
            report_path=args.report,
            json_output=args.json,
            public_keyring=args.public_keyring,
            trust_anchor=args.trust_anchor,
        ):
            raise SystemExit(2)
    elif args.command == "key-init":
        print(json.dumps(initialize_keyring(args.private_key, args.public_keyring), indent=2))
    elif args.command == "key-status":
        print(json.dumps(key_status(args.private_key, args.public_keyring), indent=2))
    elif args.command == "key-rotate":
        print(json.dumps(rotate_keyring(args.private_key, args.public_keyring, args.archive_directory), indent=2))
    elif args.command == "key-revoke":
        print(
            json.dumps(
                revoke_key(
                    args.private_key,
                    args.public_keyring,
                    args.key_id,
                    args.reason,
                ),
                indent=2,
            )
        )
    elif args.command == "witness-init":
        document = generate_witness_key(args.private_key, args.public_key)
        print(json.dumps({"created": True, "fingerprint": document["fingerprint"]}, indent=2))
    elif args.command == "trust-anchor-export":
        document = write_trust_anchor(
            load_public_keyring(args.public_keyring),
            args.output,
            trust_domain=args.trust_domain,
        )
        print(
            json.dumps(
                {
                    "valid": True,
                    "anchorId": document["anchorId"],
                    "trustDomain": document["trustDomain"],
                    "keyringSha256": document["keyring"]["sha256"],
                    "outputPath": str(Path(args.output).expanduser().resolve()),
                },
                indent=2,
            )
        )
    elif args.command == "diagnose-startup":
        raise SystemExit(
            startup_diagnostic(
                host=args.host,
                core_port=args.core_port,
                proxy_port=args.proxy_port,
                github_port=args.github_port,
                resume_state=args.resume_state,
                json_output=args.json,
            )
        )
    elif args.command == "serve":
        serve(_gateway(), host=args.host, port=args.port)
    elif args.command == "serve-mcp-proxy":
        serve_mcp_proxy(
            MCPProxy(_gateway(), HTTPMCPUpstream(args.upstream)),
            host=args.host,
            port=args.port,
        )
    else:
        run_github_pilot(
            host=args.host,
            core_port=args.core_port,
            proxy_port=args.proxy_port,
            github_port=args.github_port,
            contract_path=args.contract,
            database_path=args.database,
            backup_directory=args.backup_directory,
            open_browser=args.open_browser,
            resume_state_path=args.resume_state,
            project_root=args.project_root,
        )
