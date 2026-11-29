"""Phase 222 — rebuilt local integration test (replaces the lost phase219_integration.py).

Runs a real ProofLayer HTTP server on 127.0.0.1 with:
  SQLite storage + Ed25519 keyring + trust anchor + C03 witness,
and checks phases 219 (integration), 220 (API hardening) and 221 (witness / F3).

Usage (from the ProofLayer_GitHub_Security_Hardening folder):
    set PYTHONPATH=src                       (Windows)   |  export PYTHONPATH=src  (Linux)
    python scripts/phase222_integration.py [--report milestones/phase222/integration_report.json] [--keep]

Exit code 0 only when every check passes.  Uses a temporary directory; nothing outside it is touched.
"""
from __future__ import annotations

import argparse
import json
import platform
import shutil
import sqlite3
import sys
import tempfile
import threading
import traceback
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from prooflayer import __version__  # noqa: E402
from prooflayer.api import ProofLayerHTTPServer  # noqa: E402
from prooflayer.gateway import ProofLayerGateway  # noqa: E402
from prooflayer.keyring import initialize_keyring, load_composite_signer, load_public_keyring  # noqa: E402
from prooflayer.offline_verifier import verify_evidence_bundle  # noqa: E402
from prooflayer.storage import SQLiteEventLedger, SQLiteStateStore  # noqa: E402
from prooflayer.trust import build_trust_anchor, write_trust_anchor  # noqa: E402
from prooflayer.witness import (  # noqa: E402
    FileWitnessStore,
    WitnessError,
    attach_witness,
    generate_witness_key,
    load_witness_private_key,
    load_witness_public_key,
    sign_receipt,
)
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

TOKEN = "phase222-integration-admin-token"


class Report:
    def __init__(self) -> None:
        self.checks: list[dict] = []

    def check(self, check_id: str, ok: bool, detail: str = "") -> bool:
        self.checks.append({"id": check_id, "status": "PASS" if ok else "FAIL", "detail": detail})
        print(f"  [{'PASS' if ok else 'FAIL'}] {check_id}" + (f" — {detail}" if detail and not ok else ""))
        return ok

    def section(self, title: str) -> None:
        print(f"\n== {title}")


class Node:
    """One running ProofLayer instance (SQLite + witness + HTTP)."""

    def __init__(self, work: Path, signer, keyring: dict, anchor: dict, minimum: int = 0) -> None:
        self.store = SQLiteStateStore(work / "data" / "prooflayer.sqlite3")
        self.gateway = ProofLayerGateway(signer, ledger=SQLiteEventLedger(self.store), state_store=self.store)
        try:
            if not self.gateway.ledger.verify():
                raise RuntimeError("ledger_invalid")
            self.witness = attach_witness(
                self.gateway,
                FileWitnessStore(work / "witness"),
                private_key=load_witness_private_key(work / "keys" / "witness.pem"),
                trusted_public_key=load_witness_public_key(work / "keys" / "witness.pub.json"),
                minimum_event_count=minimum,
            )
        except Exception:
            self.store.close()
            raise
        self.server = ProofLayerHTTPServer(
            ("127.0.0.1", 0),
            self.gateway,
            admin_token=TOKEN,
            storage_info={"mode": "sqlite", "databasePath": str(self.store.database_path), "recoveredContracts": self.gateway.recovered_contract_count},
            public_keyring=keyring,
            public_trust_anchor=anchor,
        )
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"

    def call(self, method: str, path: str, body=None, *, token: str | None = TOKEN, raw: bool = False):
        headers = {"Content-Type": "application/json"}
        if token:
            headers["X-ProofLayer-Admin-Token"] = token
        data = json.dumps(body).encode("utf-8") if body is not None else None
        request = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                content = response.read()
                return response.status, (content if raw else json.loads(content or b"{}"))
        except urllib.error.HTTPError as exc:
            with exc:
                content = exc.read()
            try:
                return exc.code, json.loads(content or b"{}")
            except json.JSONDecodeError:
                return exc.code, {}

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)
        self.store.close()


def _example(suffix: str = "") -> dict:
    document = json.loads((ROOT / "examples" / "coding-contract.json").read_text(encoding="utf-8"))
    document["contractId"] += suffix
    return document


def _db(work: Path) -> Path:
    return work / "data" / "prooflayer.sqlite3"


def _copy_db(work: Path, target: Path) -> None:
    shutil.copy2(_db(work), target)


def _replace_db(work: Path, source: Path) -> None:
    for suffix in ("", "-wal", "-shm"):
        Path(str(_db(work)) + suffix).unlink(missing_ok=True)
    shutil.copy2(source, _db(work))


def _startup_rejection(work: Path, signer, keyring, anchor, minimum: int = 0) -> str | None:
    try:
        node = Node(work, signer, keyring, anchor, minimum)
    except WitnessError as exc:
        return exc.reason
    node.stop()
    return None


def run(work: Path, report: Report) -> None:
    (work / "keys").mkdir(parents=True)
    initialize_keyring(work / "keys" / "receipt.pem", work / "keys" / "public-keyring.json")
    signer = load_composite_signer(work / "keys" / "receipt.pem", work / "keys" / "public-keyring.json")
    keyring = load_public_keyring(work / "keys" / "public-keyring.json")
    anchor_path = work / "keys" / "trust-anchor.json"
    write_trust_anchor(keyring, anchor_path, trust_domain="prooflayer-phase222")
    anchor = build_trust_anchor(keyring, trust_domain="prooflayer-phase222")
    generate_witness_key(work / "keys" / "witness.pem", work / "keys" / "witness.pub.json")

    report.section("A. Startup (SQLite + Ed25519 + trust anchor + C03 witness)")
    node = Node(work, signer, keyring, anchor)
    status, health = node.call("GET", "/health", token=None)
    report.check("A1.health_ok", status == 200 and health.get("status") == "ok", str(health))
    report.check("A2.health_version", health.get("version") == __version__)
    report.check("A3.health_witness_ok", health.get("witness") == {"status": "ok"}, str(health.get("witness")))
    report.check("A4.health_hides_witness_details", "location" not in json.dumps(health))
    report.check("A5.ledger_empty_and_valid", node.gateway.ledger.verify() and not node.gateway.ledger.export())

    report.section("B. Phase 220 — admin token enforcement (F4/F5)")
    document = _example()
    cid = document["contractId"]
    status, _ = node.call("POST", "/v1/contracts", document, token=None)
    report.check("B1.register_without_token_401", status == 401, str(status))
    status, _ = node.call("POST", "/v1/contracts", document, token="wrong-token-value")
    report.check("B2.register_wrong_token_401", status == 401, str(status))
    status, state = node.call("POST", "/v1/contracts", document)
    report.check("B3.register_with_token_201", status == 201 and state.get("status") == "draft", str(status))
    status, _ = node.call("GET", f"/v1/contracts/{cid}", token=None)
    report.check("B4.F4_state_without_token_401", status == 401, str(status))
    status, _ = node.call("GET", f"/v1/contracts/{cid}/events", token=None)
    report.check("B5.F4_events_without_token_401", status == 401, str(status))
    status, _ = node.call("GET", f"/v1/contracts/{cid}/recovery/dry-run", token=None)
    report.check("B6.F4_dry_run_without_token_401", status == 401, str(status))
    events_before = len(node.gateway.ledger.export())
    status, _ = node.call(
        "POST", f"/v1/contracts/{cid}/actions/authorize",
        {"action": "github.read_issue", "arguments": {}, "estimatedCostUsd": 0.1}, token=None,
    )
    report.check("B7.F5_authorize_without_token_401", status == 401, str(status))
    report.check("B8.F5_no_side_effect", len(node.gateway.ledger.export()) == events_before)

    report.section("C. Phase 220 — secrets refused (F1/F2)")
    for index, key in enumerate(("apiKey", "password", "accessKey", "clientCredential", "connectionString"), 1):
        bad = _example(f"-secret-{index}")
        bad["metadata"] = {key: "must-not-be-stored"}
        status, _ = node.call("POST", "/v1/contracts", bad)
        report.check(f"C{index}.secret_field_{key}_400", status == 400, str(status))
    status, _ = node.call("GET", f"/v1/contracts/{cid}-secret-1")
    report.check("C6.secret_contract_not_stored", status == 404, str(status))
    report.check("C7.secret_not_in_database", b"must-not-be-stored" not in _db(work).read_bytes())

    report.section("D. Contract lifecycle over HTTP")
    status, state = node.call("POST", f"/v1/contracts/{cid}/approve", {"actorId": document["issuer"]["id"]})
    report.check("D1.approve", status == 200, f"{status} {state}")
    status, state = node.call("POST", f"/v1/contracts/{cid}/activate", {})
    report.check("D2.activate", status == 200 and state.get("status") == "active", f"{status} {state.get('status')}")
    status, decision = node.call(
        "POST", f"/v1/contracts/{cid}/actions/authorize",
        {"action": "github.read_issue", "arguments": {"number": 73}, "estimatedCostUsd": 0.1},
    )
    report.check("D3.allowed_tool_allow", status == 200 and decision.get("decision") == "allow", str(decision))
    auth_id = decision.get("authorizationId", "")
    status, validation = node.call("GET", f"/v1/contracts/{cid}/authorizations/{auth_id}/validate")
    report.check("D4.authorization_validates", status == 200, f"{status} {validation}")
    status, decision = node.call(
        "POST", f"/v1/contracts/{cid}/actions/authorize",
        {"action": "github.merge_pull_request", "arguments": {}, "estimatedCostUsd": 0.1},
    )
    report.check("D5.denied_tool_deny", decision.get("decision") == "deny", str(decision))
    status, decision = node.call(
        "POST", f"/v1/contracts/{cid}/actions/authorize",
        {"action": "github.create_pull_request", "arguments": {}, "estimatedCostUsd": 0.1},
    )
    report.check("D6.pull_request_needs_approval", decision.get("decision") == "require_approval", str(decision))
    status, decision = node.call(
        "POST", f"/v1/contracts/{cid}/actions/authorize",
        {"action": "github.delete_everything", "arguments": {}, "estimatedCostUsd": 0.1},
    )
    report.check("D7.unknown_tool_deny", decision.get("decision") == "deny", str(decision))
    status, state = node.call("GET", f"/v1/contracts/{cid}")
    report.check("D8.budget_counts_only_allowed", state.get("toolCalls") == 1, str(state.get("toolCalls")))
    for index, (criterion, source) in enumerate(
        (("ci_tests_passed", "ci"), ("pull_request_created", "github"), ("protected_files_unchanged", "github")), 1
    ):
        status, _ = node.call(
            "POST", f"/v1/contracts/{cid}/evidence",
            {"criterionId": criterion, "verified": True, "source": source, "evidence": {"criterion": criterion}},
        )
        report.check(f"D{8 + index}.evidence_{criterion}", status == 200, str(status))
    status, receipt = node.call("POST", f"/v1/contracts/{cid}/fulfill", {})
    report.check(
        "D12.fulfill_signed_receipt",
        status == 200 and receipt.get("finalStatus") == "fulfilled" and "signature" in receipt,
        f"{status} {receipt.get('finalStatus')}",
    )
    status, state = node.call("GET", f"/v1/contracts/{cid}")
    report.check("D13.state_fulfilled", state.get("status") == "fulfilled", str(state.get("status")))

    report.section("E. Ledger and witness consistency")
    events = node.gateway.ledger.export()
    report.check("E1.ledger_chain_valid", node.gateway.ledger.inner.verify())
    report.check("E2.witness_matches_ledger", node.witness.status()["witnessedEventCount"] == len(events),
                 f"{node.witness.status()['witnessedEventCount']} vs {len(events)}")
    report.check("E3.verify_includes_witness", node.gateway.ledger.verify())
    status, payload = node.call("GET", f"/v1/contracts/{cid}/events")
    report.check("E4.events_api_matches", status == 200 and len(payload.get("events", [])) == len(node.gateway.ledger.events_for(cid)))

    report.section("F. Evidence bundle verified offline with pinned trust anchor")
    status, bundle = node.call("GET", f"/ui/contracts/{cid}/evidence-bundle.zip?token={TOKEN}", token=None, raw=True)
    bundle_path = work / "bundle.zip"
    if status == 200:
        bundle_path.write_bytes(bundle)
    report.check("F1.bundle_download", status == 200 and bundle_path.exists(), str(status))
    if bundle_path.exists():
        result = verify_evidence_bundle(bundle_path, public_keyring=work / "keys" / "public-keyring.json", trust_anchor=anchor_path)
        report.check("F2.offline_verify_pass", result["result"] == "PASS",
                     ",".join(c["id"] for c in result["checks"] if c["status"] != "pass"))
        report.check("F3.trust_level_pinned", result["trustLevel"] == "pinned-trust-anchor", result["trustLevel"])
        tampered = work / "bundle-tampered.zip"
        data = bytearray(bundle)
        data[len(data) // 2] ^= 0xFF
        tampered.write_bytes(bytes(data))
        result = verify_evidence_bundle(tampered, public_keyring=work / "keys" / "public-keyring.json", trust_anchor=anchor_path)
        report.check("F4.tampered_bundle_fails", result["result"] == "FAIL")
    else:
        report.check("F2.offline_verify_pass", False, "no bundle")

    report.section("G. C03 fail-closed while the witness cannot write")
    original_append = node.witness.store.append_receipt

    def broken(_receipt):
        raise OSError("simulated disk failure")

    node.witness.store.append_receipt = broken
    status, _ = node.call("POST", "/v1/contracts", _example("-g1"))
    report.check("G1.event_written_witness_degraded", status == 201 and node.witness.status()["status"] == "degraded", str(status))
    status, payload = node.call("POST", "/v1/contracts", _example("-g2"))
    report.check("G2.mutation_blocked_503", status == 503 and payload.get("error") == "witness_unavailable", str(status))
    status, health = node.call("GET", "/health", token=None)
    report.check("G3.health_degraded_503", status == 503 and health.get("status") == "degraded", str(status))
    node.witness.store.append_receipt = original_append
    status, _ = node.call("POST", "/v1/contracts", _example("-g2"))
    report.check("G4.recovers_after_fix", status == 201 and node.witness.status()["status"] == "ok", str(status))
    final_count = len(node.gateway.ledger.export())
    report.check("G5.witness_caught_up", node.witness.status()["witnessedEventCount"] == final_count)
    node.stop()

    report.section("H. Restart and persistence")
    node = Node(work, signer, keyring, anchor, minimum=final_count)
    status, state = node.call("GET", f"/v1/contracts/{cid}")
    report.check("H1.state_recovered_after_restart", status == 200 and state.get("status") == "fulfilled", str(state.get("status")))
    report.check("H2.witness_ok_after_restart", node.witness.status()["status"] == "ok")
    report.check("H3.pinned_minimum_accepted", node.witness.last_verification["eventCount"] == final_count)
    node.stop()

    report.section("I. Tampering scenarios (each must stop startup)")
    good = work / "good.sqlite3"
    _copy_db(work, good)
    witness_log = work / "witness" / "witness.jsonl"
    good_witness = witness_log.read_bytes()

    connection = sqlite3.connect(_db(work))
    connection.execute("DELETE FROM events WHERE sequence = (SELECT MAX(sequence) FROM events)")
    connection.commit()
    connection.close()
    check_store = SQLiteStateStore(_db(work))
    chain_still_valid = SQLiteEventLedger(check_store).verify()
    check_store.close()
    report.check("I1.F3_truncated_chain_alone_looks_valid", chain_still_valid)
    reason = _startup_rejection(work, signer, keyring, anchor)
    report.check("I2.F3_delete_last_event_rejected", reason == "ledger_rollback", str(reason))

    _replace_db(work, good)
    reason = _startup_rejection(work, signer, keyring, anchor)
    report.check("I3.good_copy_starts_cleanly", reason is None, str(reason))

    old = work / "old.sqlite3"
    connection = sqlite3.connect(good)
    connection.execute("DELETE FROM events WHERE sequence > 3")
    connection.commit()
    connection.close()
    shutil.copy2(good, old)
    _replace_db(work, old)
    reason = _startup_rejection(work, signer, keyring, anchor)
    report.check("I4.old_database_restore_rejected", reason == "ledger_rollback", str(reason))

    _copy_db(work, work / "unused.sqlite3")
    lines = good_witness.decode("utf-8").splitlines()
    last = json.loads(lines[-1])["body"]
    forged_body = dict(last, witnessSequence=last["witnessSequence"] + 1, eventCount=3)
    witness_log.write_text("\n".join(lines + [json.dumps(sign_receipt(Ed25519PrivateKey.generate(), forged_body))]) + "\n", encoding="utf-8")
    reason = _startup_rejection(work, signer, keyring, anchor)
    report.check("I5.forged_receipt_rejected", reason == "receipt_signature_invalid", str(reason))

    witness_log.write_text("\n".join(lines[:2] + lines[3:]) + "\n", encoding="utf-8")
    reason = _startup_rejection(work, signer, keyring, anchor)
    report.check("I6.removed_receipt_rejected", reason == "receipt_sequence_gap", str(reason))

    witness_log.unlink()
    reason = _startup_rejection(work, signer, keyring, anchor, minimum=final_count)
    report.check("I7.witness_deleted_below_pin_rejected", reason == "witness_rollback", str(reason))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--report", help="write the JSON report to this path")
    parser.add_argument("--keep", action="store_true", help="keep the temporary working directory")
    args = parser.parse_args()

    work = Path(tempfile.mkdtemp(prefix="prooflayer-phase222-"))
    report = Report()
    error = None
    print(f"ProofLayer {__version__} — phase 222 integration — work dir: {work}")
    try:
        run(work, report)
    except Exception:
        error = traceback.format_exc()
        report.check("Z.unexpected_error", False, error.strip().splitlines()[-1])
        print(error)
    finally:
        if not args.keep:
            shutil.rmtree(work, ignore_errors=True)

    passed = sum(c["status"] == "PASS" for c in report.checks)
    total = len(report.checks)
    result = {
        "format": "prooflayer-phase222-integration/0.1",
        "version": __version__,
        "ranAt": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "platform": platform.platform(),
        "python": platform.python_version(),
        "result": "PASS" if error is None and passed == total else "FAIL",
        "passed": passed,
        "total": total,
        "checks": report.checks,
        "controls": {"C03": "IMPLEMENTED_LOCAL (witness on same machine; not VERIFIED)"},
    }
    if args.report:
        path = Path(args.report)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"\nRESULT: {result['result']}  {passed}/{total}")
    return 0 if result["result"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
