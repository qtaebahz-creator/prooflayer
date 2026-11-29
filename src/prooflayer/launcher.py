from __future__ import annotations

import json
import os
import socket
import tempfile
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable


PORT_ROLES = {
    8080: "contract_api_and_control_center",
    8081: "agent_mcp_proxy",
    8082: "github_mcp_upstream",
}
READY = "ready"
ALREADY_RUNNING = "already_running"
BLOCKED = "blocked"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _validate_loopback(host: str) -> None:
    if host not in {"127.0.0.1", "localhost", "::1"}:
        raise ValueError("startup diagnostics are restricted to a loopback host")


def _port_is_busy(host: str, port: int, *, timeout: float = 0.25) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _prooflayer_health(
    host: str,
    port: int,
    *,
    timeout: float = 0.5,
) -> dict[str, Any] | None:
    url = f"http://{host}:{port}/health"
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response:  # noqa: S310
            if response.status != 200:
                return None
            payload = json.loads(response.read(64_000).decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, urllib.error.URLError):
        return None
    if not isinstance(payload, dict) or payload.get("service") != "prooflayer":
        return None
    return payload


def load_resume_state(path: str | os.PathLike[str] | None) -> dict[str, Any] | None:
    if not path:
        return None
    candidate = Path(path).expanduser()
    try:
        if not candidate.is_file() or candidate.stat().st_size > 64_000:
            return None
        payload = json.loads(candidate.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    return payload if isinstance(payload, dict) else None


def diagnose_startup(
    *,
    host: str = "127.0.0.1",
    core_port: int = 8080,
    proxy_port: int = 8081,
    github_port: int = 8082,
    resume_state_path: str | os.PathLike[str] | None = None,
    port_probe: Callable[[str, int], bool] | None = None,
    health_probe: Callable[[str, int], dict[str, Any] | None] | None = None,
) -> dict[str, Any]:
    """Return a non-mutating startup decision for the three local services."""
    _validate_loopback(host)
    probe_port = port_probe or _port_is_busy
    probe_health = health_probe or _prooflayer_health
    ports = (
        (core_port, "contract_api_and_control_center"),
        (proxy_port, "agent_mcp_proxy"),
        (github_port, "github_mcp_upstream"),
    )
    port_results = [
        {"port": port, "role": role, "busy": bool(probe_port(host, port))}
        for port, role in ports
    ]
    busy_ports = [item["port"] for item in port_results if item["busy"]]
    health = probe_health(host, core_port) if core_port in busy_ports else None
    existing_prooflayer = health is not None
    if existing_prooflayer:
        status = ALREADY_RUNNING
        message = "ProofLayer is already running; use the existing browser session or stop its original service window before restarting."
    elif busy_ports:
        status = BLOCKED
        message = "One or more required loopback ports are occupied by another process. No ProofLayer service was started."
    else:
        status = READY
        message = "All required loopback ports are available."
    resume_state = load_resume_state(resume_state_path)
    stale_resume = bool(
        status == READY
        and resume_state
        and resume_state.get("status") in {"running", "starting"}
    )
    return {
        "format": "prooflayer-startup-diagnostic/1",
        "checkedAt": _utc_now(),
        "host": host,
        "status": status,
        "message": message,
        "busyPorts": busy_ports,
        "ports": port_results,
        "existingProofLayer": existing_prooflayer,
        "existingService": health,
        "resumeState": resume_state,
        "staleResumeState": stale_resume,
    }


def _write_private_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(handle, "w", encoding="utf-8", newline="\n") as stream:
            json.dump(payload, stream, ensure_ascii=False, sort_keys=True, indent=2)
            stream.write("\n")
        try:
            temporary.chmod(0o600)
        except OSError:
            pass
        os.replace(temporary, path)
    finally:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass


def mark_runtime_started(
    path: str | os.PathLike[str],
    *,
    version: str,
    project_root: str,
    database_path: str | None,
    host: str,
    core_port: int,
    proxy_port: int,
    github_port: int,
) -> dict[str, Any]:
    payload = {
        "format": "prooflayer-resume-state/1",
        "status": "running",
        "version": version,
        "projectRoot": str(Path(project_root).expanduser().resolve()),
        "databasePath": str(Path(database_path).expanduser().resolve()) if database_path else None,
        "pid": os.getpid(),
        "startedAt": _utc_now(),
        "stoppedAt": None,
        "controlCenterUrl": f"http://{host}:{core_port}/ui",
        "ports": {"core": core_port, "proxy": proxy_port, "github": github_port},
    }
    _write_private_json(Path(path).expanduser(), payload)
    return payload


def mark_runtime_stopped(path: str | os.PathLike[str]) -> dict[str, Any]:
    target = Path(path).expanduser()
    payload = load_resume_state(target) or {"format": "prooflayer-resume-state/1"}
    payload["status"] = "stopped"
    payload["stoppedAt"] = _utc_now()
    _write_private_json(target, payload)
    return payload

