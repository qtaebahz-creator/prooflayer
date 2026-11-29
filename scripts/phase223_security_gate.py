#!/usr/bin/env python3
"""Phase 223 local-only, fail-closed image security gate for the refreshed images.

Same decision rules as the Phase 33 gate (scripts/phase33_security_gate.py is reused,
not edited): backend must have no findings at all, postgres no HIGH/CRITICAL/UNKNOWN,
proxy exactly the one documented go-jose/v3 HIGH finding. Production is never approved.

Differences from Phase 33:
* scans the new tags built from milestones/phase223/Dockerfile.*-patched-v3 (historical tags untouched);
* image identities are pinned in milestones/phase223/image-pins.json, written by an explicit,
  reviewed `pin` step (trust on first use, recorded with time and tag);
* reports go to milestones/phase223/local-reports/ (excluded from git, like milestones/phase33/local-reports).

Usage (project root, Docker Desktop running, Trivy installed):
    python scripts/phase223_security_gate.py pin  --ack-pin-local-images
    python scripts/phase223_security_gate.py scan --ack-local-scan
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PIN_FILE = ROOT / "milestones/phase223" / "image-pins.json"
REPORT_DIR = ROOT / "milestones/phase223" / "local-reports"
PIN_SCHEMA = "prooflayer-phase223-image-pins/0.1"

_spec = importlib.util.spec_from_file_location("phase33_security_gate", ROOT / "scripts" / "phase33_security_gate.py")
phase33 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(phase33)

IMAGES = {
    "backend": "prooflayer-phase223-backend:patched-v3",
    "proxy": "prooflayer-phase32-caddy:test",
    "postgres": "prooflayer-phase223-postgres:patched-v3",
}
# The proxy image is unchanged: keep the identity already reviewed in Phase 32/33.
FIXED_IDS = {"proxy": phase33.EXPECTED_LOCAL_IDS["proxy"]}
_IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def load_pins(path: Path = PIN_FILE) -> dict:
    """Return {role: image_id}; any problem fails closed with ValueError."""
    if not path.is_file():
        raise ValueError(f"pin file missing: {path.name}; run the pin step first")
    document = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(document, dict) or document.get("schema") != PIN_SCHEMA:
        raise ValueError("pin file schema invalid")
    images = document.get("images")
    if not isinstance(images, dict) or set(images) != set(IMAGES):
        raise ValueError("pin file must list exactly backend, proxy and postgres")
    pins = {}
    for role, entry in images.items():
        if not isinstance(entry, dict) or entry.get("tag") != IMAGES[role]:
            raise ValueError(f"{role}: pinned tag does not match the expected tag")
        image_id = entry.get("local_image_id")
        if not isinstance(image_id, str) or not _IMAGE_ID.fullmatch(image_id):
            raise ValueError(f"{role}: pinned image id invalid")
        if role in FIXED_IDS and image_id != FIXED_IDS[role]:
            raise ValueError(f"{role}: pinned id differs from the reviewed Phase 32/33 identity")
        pins[role] = image_id
    return pins


def pin(inspect=phase33.inspect_image, path: Path = PIN_FILE) -> dict:
    if path.exists():
        raise RuntimeError(f"{path.name} already exists; review and move it aside before re-pinning")
    images = {}
    for role, tag in IMAGES.items():
        image_id = inspect(tag)
        if role in FIXED_IDS and image_id != FIXED_IDS[role]:
            raise RuntimeError(f"{role}: local image identity changed; expected {FIXED_IDS[role]}; got {image_id}")
        images[role] = {"tag": tag, "local_image_id": image_id}
    document = {
        "schema": PIN_SCHEMA,
        "pinned_utc": _now(),
        "note": "Local Docker image IDs (not registry digests). Trust on first use; review before relying on them.",
        "images": images,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    return document


def scan(inspect=phase33.inspect_image, run=subprocess.run, report_dir: Path = REPORT_DIR, pin_path: Path = PIN_FILE) -> dict:
    errors: list[str] = []
    images: dict = {}
    try:
        pins = load_pins(pin_path)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        pins = {}
        errors.append(f"pins: {exc}")
    report_dir.mkdir(parents=True, exist_ok=True)
    for role, tag in IMAGES.items():
        try:
            if role not in pins:
                raise RuntimeError("no reviewed pin for this image")
            local_id = inspect(tag)
            if local_id != pins[role]:
                raise RuntimeError(f"local image identity changed; pinned {pins[role]}; got {local_id}")
            report_path = report_dir / f"{role}-trivy.json"
            report_path.unlink(missing_ok=True)  # never reuse stale evidence
            proc = run(
                ["trivy", "image", "--scanners", "vuln", "--severity", "LOW,MEDIUM,HIGH,CRITICAL",
                 "--format", "json", "--output", str(report_path), tag],
                check=False,
            )
            if proc.returncode or not report_path.is_file():
                raise RuntimeError("Trivy did not complete")
            observation = phase33.analyse(json.loads(report_path.read_text(encoding="utf-8")))
            images[role] = {"tag": tag, "local_image_id": local_id, "identity_verified": True, "scanned": True, **observation}
            print(f"SCAN {role}: {observation['counts']}", flush=True)
        except (OSError, RuntimeError, ValueError, json.JSONDecodeError) as exc:
            errors.append(f"{role}: {exc}")
            images[role] = {"tag": tag, "identity_verified": False, "scanned": False}
            print(f"BLOCKED {role}: {exc}", file=sys.stderr, flush=True)
    gate = phase33.decide(images)
    if errors:
        gate["blocking_reasons"] = errors + gate["blocking_reasons"]
        gate["disposable_rehearsal_gate"] = "BLOCKED"
    evidence = {"phase": 223, "generated_utc": _now(), "scope": "LOCAL_DISPOSABLE_ONLY",
                "pin_file": PIN_FILE.name, "images": images, **gate}
    (report_dir / "phase223-decision.json").write_text(json.dumps(evidence, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return evidence


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    pin_parser = sub.add_parser("pin", help="record the local image IDs of the freshly built images")
    pin_parser.add_argument("--ack-pin-local-images", action="store_true")
    scan_parser = sub.add_parser("scan", help="verify pinned identities and scan with Trivy")
    scan_parser.add_argument("--ack-local-scan", action="store_true")
    args = parser.parse_args(argv)
    if not shutil.which("docker"):
        parser.error("Docker CLI required")
    if args.command == "pin":
        if not args.ack_pin_local_images:
            parser.error("explicit --ack-pin-local-images required")
        document = pin()
        for role, entry in document["images"].items():
            print(f"PINNED {role}: {entry['tag']}  {entry['local_image_id']}")
        print("Review these IDs, then run: python scripts/phase223_security_gate.py scan --ack-local-scan")
        return 0
    if not args.ack_local_scan:
        parser.error("explicit --ack-local-scan required")
    if not shutil.which("trivy"):
        parser.error("Trivy CLI required")
    evidence = scan()
    print("REPORT", REPORT_DIR / "phase223-decision.json")
    print("DISPOSABLE_REHEARSAL:", evidence["disposable_rehearsal_gate"])
    print("PRODUCTION: BLOCKED")
    return 0 if evidence["disposable_rehearsal_gate"] == "PASS" else 2


if __name__ == "__main__":
    sys.exit(main())
