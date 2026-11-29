from __future__ import annotations

import json
import socket
import tempfile
import threading
import unittest
from pathlib import Path

from prooflayer import __version__
from prooflayer.api import ProofLayerHTTPServer
from prooflayer.gateway import ProofLayerGateway
from prooflayer.launcher import (
    ALREADY_RUNNING,
    BLOCKED,
    READY,
    diagnose_startup,
    load_resume_state,
    mark_runtime_started,
    mark_runtime_stopped,
)


ROOT = Path(__file__).resolve().parents[1]


class LauncherDiagnosticTests(unittest.TestCase):
    def test_ready_when_all_required_ports_are_free(self) -> None:
        result = diagnose_startup(
            port_probe=lambda _host, _port: False,
            health_probe=lambda _host, _port: None,
        )
        self.assertEqual(READY, result["status"])
        self.assertEqual([], result["busyPorts"])
        self.assertFalse(result["existingProofLayer"])

    def test_existing_prooflayer_is_not_started_twice(self) -> None:
        result = diagnose_startup(
            port_probe=lambda _host, port: port in {8080, 8081, 8082},
            health_probe=lambda _host, _port: {
                "status": "ok",
                "service": "prooflayer",
                "version": "0.4.1-alpha.3",
            },
        )
        self.assertEqual(ALREADY_RUNNING, result["status"])
        self.assertTrue(result["existingProofLayer"])
        self.assertEqual("0.4.1-alpha.3", result["existingService"]["version"])

    def test_real_health_probe_identifies_running_prooflayer_version(self) -> None:
        server = ProofLayerHTTPServer(("127.0.0.1", 0), ProofLayerGateway())
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        proxy_socket = socket.socket()
        github_socket = socket.socket()
        try:
            thread.start()
            proxy_socket.bind(("127.0.0.1", 0))
            proxy_socket.listen()
            github_socket.bind(("127.0.0.1", 0))
            github_socket.listen()
            result = diagnose_startup(
                core_port=server.server_address[1],
                proxy_port=proxy_socket.getsockname()[1],
                github_port=github_socket.getsockname()[1],
            )
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)
            proxy_socket.close()
            github_socket.close()

        self.assertEqual(ALREADY_RUNNING, result["status"])
        self.assertEqual(__version__, result["existingService"]["version"])

    def test_unrelated_busy_port_blocks_without_claiming_prooflayer(self) -> None:
        result = diagnose_startup(
            port_probe=lambda _host, port: port == 8081,
            health_probe=lambda _host, _port: None,
        )
        self.assertEqual(BLOCKED, result["status"])
        self.assertEqual([8081], result["busyPorts"])
        self.assertFalse(result["existingProofLayer"])

    def test_stale_running_marker_is_reported_but_does_not_block(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            state_path = Path(directory) / "resume-state.json"
            state_path.write_text(
                json.dumps({"status": "running", "version": "0.4.1-alpha.3"}),
                encoding="utf-8",
            )
            result = diagnose_startup(
                resume_state_path=state_path,
                port_probe=lambda _host, _port: False,
                health_probe=lambda _host, _port: None,
            )
        self.assertEqual(READY, result["status"])
        self.assertTrue(result["staleResumeState"])

    def test_non_loopback_diagnostics_are_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "loopback"):
            diagnose_startup(host="0.0.0.0")


class ResumeStateTests(unittest.TestCase):
    def test_runtime_state_records_only_resume_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            state_path = Path(directory) / "resume-state.json"
            started = mark_runtime_started(
                state_path,
                version="0.4.1",
                project_root=directory,
                database_path=str(Path(directory) / "prooflayer.db"),
                host="127.0.0.1",
                core_port=8080,
                proxy_port=8081,
                github_port=8082,
            )
            stopped = mark_runtime_stopped(state_path)
            loaded = load_resume_state(state_path)

        self.assertEqual("running", started["status"])
        self.assertEqual("stopped", stopped["status"])
        self.assertEqual("stopped", loaded["status"])
        serialized = json.dumps(loaded).lower()
        for forbidden in ("token", "secret", "privatekey", "password"):
            self.assertNotIn(forbidden, serialized)

    def test_invalid_or_oversized_resume_state_is_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            state_path = Path(directory) / "resume-state.json"
            state_path.write_text("not-json", encoding="utf-8")
            self.assertIsNone(load_resume_state(state_path))
            state_path.write_bytes(b"x" * 64_001)
            self.assertIsNone(load_resume_state(state_path))


class WindowsRepairScriptTests(unittest.TestCase):
    def test_safe_repair_has_no_process_kill_or_durable_delete_commands(self) -> None:
        script = (ROOT / "scripts" / "repair-control-center.ps1").read_text(
            encoding="utf-8"
        )
        lowered = script.lower()
        for forbidden in (
            "stop-process",
            "taskkill",
            "remove-item $databasepath",
            "remove-item $signingsecretpath",
            "remove-item $githubprivatekeypath",
            "stage latest backup restore",
        ):
            self.assertNotIn(forbidden, lowered)


if __name__ == "__main__":
    unittest.main()
