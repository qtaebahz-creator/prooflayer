#!/usr/bin/env python3
"""ProofLayer — a two-minute, narrated terminal demo for screen recording.

Everything runs locally in a temporary folder with the real ProofLayer code: Ed25519 keys,
a SQLite ledger, the C03 witness and the offline bundle verifier. Only the GitHub/CI
results are supplied as evidence by the script (no network, no GitHub account needed).

    set PYTHONPATH=src                     (Windows)   |   export PYTHONPATH=src
    python scripts/demo_walkthrough.py               # paced for recording
    python scripts/demo_walkthrough.py --pace 0      # no pauses (quick check)
    python scripts/demo_walkthrough.py --step        # press Enter between scenes
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from prooflayer.evidence_bundle import build_evidence_bundle  # noqa: E402
from prooflayer.gateway import ProofLayerGateway  # noqa: E402
from prooflayer.keyring import initialize_keyring, load_composite_signer, load_public_keyring  # noqa: E402
from prooflayer.offline_verifier import verify_evidence_bundle  # noqa: E402
from prooflayer.storage import SQLiteEventLedger, SQLiteStateStore  # noqa: E402
from prooflayer.trust import write_trust_anchor  # noqa: E402
from prooflayer.witness import (  # noqa: E402
    FileWitnessStore,
    WitnessError,
    attach_witness,
    generate_witness_key,
    load_witness_private_key,
    load_witness_public_key,
)


class Screen:
    def __init__(self, pace: float, step: bool, color: bool) -> None:
        self.pace, self.step, self.color = pace, step, color
        if color and os.name == "nt":
            os.system("")  # enables ANSI colours in the Windows console

    def _c(self, code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.color else text

    def bold(self, t: str) -> str: return self._c("1", t)
    def dim(self, t: str) -> str: return self._c("2", t)
    def green(self, t: str) -> str: return self._c("1;32", t)
    def red(self, t: str) -> str: return self._c("1;31", t)
    def yellow(self, t: str) -> str: return self._c("1;33", t)
    def cyan(self, t: str) -> str: return self._c("1;36", t)

    def pause(self, factor: float = 1.0) -> None:
        if self.pace > 0:
            time.sleep(self.pace * factor)

    def scene(self, number: int, title: str) -> None:
        if self.step:
            input(self.dim("\n   [Enter] next scene "))
        print("\n" + self.cyan(f" {number}. {title}"))
        print(self.dim(" " + "─" * 66))
        self.pause(0.6)

    def line(self, text: str = "", factor: float = 0.35) -> None:
        print("   " + text)
        self.pause(factor)


def decision_tag(screen: Screen, decision: str) -> str:
    return {
        "allow": screen.green("[ ALLOW ]"),
        "deny": screen.red("[ DENY  ]"),
        "require_approval": screen.yellow("[ WAIT  ]"),
    }.get(decision, decision)


def run(screen: Screen, work: Path) -> int:
    document = json.loads((ROOT / "examples" / "coding-contract.json").read_text(encoding="utf-8"))
    cid, owner = document["contractId"], document["issuer"]["id"]

    keys = work / "keys"
    keys.mkdir()
    initialize_keyring(keys / "receipt.pem", keys / "public-keyring.json")
    signer = load_composite_signer(keys / "receipt.pem", keys / "public-keyring.json")
    keyring = load_public_keyring(keys / "public-keyring.json")
    anchor = keys / "trust-anchor.json"
    write_trust_anchor(keyring, anchor, trust_domain="prooflayer-demo")
    generate_witness_key(keys / "witness.pem", keys / "witness.pub.json")
    database = work / "data" / "prooflayer.sqlite3"

    def start() -> tuple[ProofLayerGateway, SQLiteStateStore]:
        store = SQLiteStateStore(database)
        gw = ProofLayerGateway(signer, ledger=SQLiteEventLedger(store), state_store=store)
        try:
            attach_witness(gw, FileWitnessStore(work / "witness"),
                           private_key=load_witness_private_key(keys / "witness.pem"),
                           trusted_public_key=load_witness_public_key(keys / "witness.pub.json"))
        except Exception:
            store.close()
            raise
        return gw, store

    gw, store = start()

    # ------------------------------------------------------------------ 1
    print()
    print(screen.bold("   ProofLayer"))
    print("   Prove that an AI agent did the job it was given —")
    print("   with a signed receipt anyone can verify offline.")
    screen.pause(2.0)

    # ------------------------------------------------------------------ 2
    screen.scene(1, "A human hires an AI agent — with a contract")
    screen.line(f"Goal      {document['goal']['description']}")
    screen.line(f"May use   {', '.join(document['permissions']['allowedTools'])}")
    screen.line(f"Must not  {', '.join(document['permissions']['deniedTools'])}")
    c = document["constraints"]
    screen.line(f"Budget    ${c['maximumCostUsd']:.2f}  ·  max {c['maximumToolCalls']} tool calls  ·  deadline {c['deadline'][:10]}")
    screen.line(f"Approval  a human must approve '{document['approvals'][0]['before']}'")
    screen.line("Done when " + "  ·  ".join(s["id"] for s in document["successCriteria"]), factor=1.5)
    gw.register_contract(document)
    gw.approve_contract(cid, owner)
    gw.activate_contract(cid)

    # ------------------------------------------------------------------ 3
    screen.scene(2, "The agent works — every action goes through ProofLayer")
    attempts = [
        ("github.read_issue", {"issue": 73}),
        ("github.create_pull_request", {"branch": "fix-73"}),
        ("github.merge_pull_request", {"number": 101}),
        ("shell.rm_rf", {"path": "/"}),
    ]
    for action, arguments in attempts:
        result = gw.authorize_action(cid, action=action, arguments=arguments, estimated_cost_usd=0.01)
        screen.line(f"agent → {action:<28} {decision_tag(screen, result['decision'])}  {screen.dim(result.get('reason', ''))}",
                    factor=0.9)
    screen.pause(1.2)

    # ------------------------------------------------------------------ 4
    screen.scene(3, "A human approves the pull request")
    gw.record_approval(cid, action="github.create_pull_request", role="repository_owner", approver_id=owner)
    screen.line(f"repository owner approved  {screen.dim('(recorded in the ledger)')}")
    result = gw.authorize_action(cid, action="github.create_pull_request", arguments={"branch": "fix-73"},
                                 estimated_cost_usd=0.01, idempotency_key="demo-create-pr")
    screen.line(f"agent → {'github.create_pull_request':<28} {decision_tag(screen, result['decision'])}  {screen.dim(result.get('reason', ''))}",
                factor=1.2)

    # ------------------------------------------------------------------ 5
    screen.scene(4, "Evidence comes from CI and GitHub — not from the agent")
    evidence = [
        ("ci_tests_passed", "ci", {"runId": "ci-100", "conclusion": "success"}),
        ("pull_request_created", "github", {"number": 101, "state": "open", "merged": False}),
        ("protected_files_unchanged", "github", {"protectedChanges": []}),
    ]
    for criterion, source, payload in evidence:
        gw.record_evidence(cid, criterion_id=criterion, verified=True, source=source, evidence=payload)
        screen.line(f"{screen.green('[  OK  ]')} {criterion:<28} {screen.dim('source: ' + source)}", factor=0.7)
    screen.pause(0.8)

    # ------------------------------------------------------------------ 6
    screen.scene(5, "Work is closed only when every criterion is verified")
    receipt = gw.fulfill_contract(cid)
    state = gw.get_state(cid)
    sig = receipt["signature"]
    screen.line(f"status          {screen.green(receipt['finalStatus'].upper())}")
    screen.line(f"tool calls      {state.get('toolCalls')}   (denied actions cost nothing)")
    screen.line(f"signed with     {sig.get('algorithm')}  key {sig.get('keyId', '')[:24]}")
    screen.line(f"ledger root     {receipt['eventsRootHash'][:32]}…")
    screen.line(f"receipt valid   {screen.green('yes') if gw.verify_receipt(receipt) else screen.red('NO')}", factor=1.5)

    # ------------------------------------------------------------------ 7
    screen.scene(6, "Anyone can verify it later — offline, without ProofLayer running")
    bundle = work / "evidence-bundle.zip"
    bundle.write_bytes(build_evidence_bundle(gw, cid))
    report = verify_evidence_bundle(bundle, trust_anchor=anchor)
    passed = sum(1 for check in report["checks"] if check["status"] == "pass")
    screen.line(f"evidence-bundle.zip  ({bundle.stat().st_size // 1024} KB)")
    screen.line(f"offline verifier     {screen.green(report['result']) if report['result'] == 'PASS' else screen.red(report['result'])}"
                f"   {passed}/{len(report['checks'])} checks   trust: {report['trustLevel']}", factor=1.5)

    # ------------------------------------------------------------------ 8
    screen.scene(7, "Someone edits the bundle: budget $5 → $500 … and the proof breaks")
    tampered = work / "tampered.zip"
    with zipfile.ZipFile(bundle) as source, zipfile.ZipFile(tampered, "w", zipfile.ZIP_DEFLATED) as target:
        for item in source.infolist():
            content = source.read(item)
            if item.filename == "contract.json":
                contract = json.loads(content)
                contract["constraints"]["maximumCostUsd"] = 500.0
                content = json.dumps(contract, indent=2, sort_keys=True).encode("utf-8")
            target.writestr(item, content)
    report = verify_evidence_bundle(tampered, trust_anchor=anchor)
    failed = [check["id"] for check in report["checks"] if check["status"] != "pass"]
    screen.line(f"tampered.zip         {screen.red(report['result']) if report['result'] != 'PASS' else screen.yellow(report['result'])}"
                f"   {screen.dim('failed: ' + ', '.join(failed[:2]))}", factor=1.5)

    # ------------------------------------------------------------------ 9
    screen.scene(8, "Someone deletes the last event from the database")
    events_before = len(gw.ledger.export())
    gw_store = store
    gw_store.close()
    connection = sqlite3.connect(database)
    connection.execute("DELETE FROM events WHERE sequence = (SELECT MAX(sequence) FROM events)")
    connection.commit()
    connection.close()
    screen.line(f"events: {events_before} → {events_before - 1}   {screen.dim('(the remaining hash chain still looks valid)')}")
    try:
        _, store2 = start()
        store2.close()
        screen.line(screen.red("restart accepted — this should not happen"))
        return 1
    except WitnessError as exc:
        screen.line(f"restart              {screen.red('REFUSED')}   {screen.dim(exc.reason)}  — the signed witness remembers", factor=1.5)

    # ------------------------------------------------------------------ 10
    print()
    print(screen.bold("   Contract → controlled actions → independent evidence → signed, verifiable proof."))
    print("   ProofLayer · open source (Apache-2.0) · reference implementation, not yet production")
    print()
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--pace", type=float, default=2.6, help="seconds per pause unit (0 = no pauses)")
    parser.add_argument("--step", action="store_true", help="wait for Enter before each scene")
    parser.add_argument("--no-color", action="store_true")
    args = parser.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    screen = Screen(max(0.0, args.pace), args.step, not args.no_color)
    work = Path(tempfile.mkdtemp(prefix="prooflayer-demo-"))
    try:
        return run(screen, work)
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
