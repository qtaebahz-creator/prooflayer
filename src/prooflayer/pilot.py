from __future__ import annotations

import json
import os
import secrets
import signal
import threading
import webbrowser
from pathlib import Path

from . import __version__
from .api import ProofLayerHTTPServer
from .gateway import ProofLayerGateway
from .github import (
    GitHubAppInstallationTokenProvider,
    GitHubClient,
    StaticTokenProvider,
    TokenProvider,
)
from .github_evidence import GitHubEvidenceCollector
from .github_mcp import GitHubMCPHTTPServer, GitHubMCPService
from .mcp import HTTPMCPUpstream, MCPProxy, MCPProxyHTTPServer
from .ledger import sha256_json
from .launcher import READY, diagnose_startup, mark_runtime_started, mark_runtime_stopped
from .keyring import load_composite_signer
from .restore_startup_policy import enforce_startup_restore_policy
from .trust import build_trust_anchor
from .witness import (
    FileWitnessStore,
    WitnessError,
    attach_witness,
    load_witness_private_key,
    load_witness_public_key,
)
from .storage import (
    SQLiteEventLedger,
    SQLiteMaintenance,
    SQLiteStateStore,
    apply_staged_restore,
)


def token_provider_from_environment() -> TokenProvider:
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        return StaticTokenProvider(token)
    required = {
        "GITHUB_APP_ID": os.environ.get("GITHUB_APP_ID"),
        "GITHUB_INSTALLATION_ID": os.environ.get("GITHUB_INSTALLATION_ID"),
        "GITHUB_PRIVATE_KEY_PATH": os.environ.get("GITHUB_PRIVATE_KEY_PATH"),
    }
    missing = [name for name, value in required.items() if not value]
    if missing:
        raise RuntimeError(
            "configure a GitHub App or a disposable local token; missing: " + ", ".join(missing)
        )
    return GitHubAppInstallationTokenProvider(
        app_id=str(required["GITHUB_APP_ID"]),
        installation_id=str(required["GITHUB_INSTALLATION_ID"]),
        private_key_path=str(required["GITHUB_PRIVATE_KEY_PATH"]),
    )


def _load_bootstrap_contract(
    gateway: ProofLayerGateway,
    contract_path: str,
) -> dict[str, object]:
    """Register a new bootstrap contract or retain an immutable durable snapshot."""
    document = json.loads(Path(contract_path).read_text(encoding="utf-8"))
    contract_id = str(document.get("contractId", ""))
    if gateway.has_contract(contract_id):
        matched = gateway.contract_document_hash(contract_id) == sha256_json(document)
        if not matched:
            print(
                "Warning: the bootstrap contract file differs from the durable snapshot.\n"
                "The durable contract remains authoritative; the on-disk file was ignored.\n"
                "Use a new contractId in the Control Center to create a different contract."
            )
        return {
            "contractId": contract_id,
            "source": "durable_snapshot",
            "documentMatched": matched,
        }
    gateway.register_contract(document)
    return {
        "contractId": contract_id,
        "source": "bootstrap_file",
        "documentMatched": True,
    }


def witness_settings_from_environment(database_path: str | None) -> dict | None:
    """Phase 221 / C03 opt-in: read witness settings; None when not enabled."""
    directory = os.environ.get("PROOFLAYER_WITNESS_DIR")
    if not directory:
        return None
    if not database_path:
        raise RuntimeError("PROOFLAYER_WITNESS_DIR requires a durable SQLite database (--database)")
    private_key_path = os.environ.get("PROOFLAYER_WITNESS_PRIVATE_KEY_PATH")
    public_key_path = os.environ.get("PROOFLAYER_WITNESS_PUBLIC_KEY_PATH")
    if not private_key_path or not public_key_path:
        raise RuntimeError(
            "PROOFLAYER_WITNESS_PRIVATE_KEY_PATH and PROOFLAYER_WITNESS_PUBLIC_KEY_PATH "
            "are required when PROOFLAYER_WITNESS_DIR is set"
        )
    raw_minimum = os.environ.get("PROOFLAYER_WITNESS_MIN_EVENTS", "0")
    try:
        minimum = int(raw_minimum)
    except ValueError as exc:
        raise RuntimeError("PROOFLAYER_WITNESS_MIN_EVENTS must be a non-negative integer") from exc
    if minimum < 0:
        raise RuntimeError("PROOFLAYER_WITNESS_MIN_EVENTS must be a non-negative integer")
    witness_dir = Path(directory).expanduser().resolve()
    database_dir = Path(database_path).expanduser().resolve().parent
    if witness_dir == database_dir or database_dir in witness_dir.parents:
        raise RuntimeError("the witness directory must be outside the database directory")
    return {
        "directory": witness_dir,
        "privateKeyPath": private_key_path,
        "publicKeyPath": public_key_path,
        "minimumEventCount": minimum,
    }


def run_github_pilot(
    *,
    host: str = "127.0.0.1",
    core_port: int = 8080,
    proxy_port: int = 8081,
    github_port: int = 8082,
    contract_path: str | None = None,
    database_path: str | None = None,
    backup_directory: str | None = None,
    open_browser: bool = False,
    resume_state_path: str | None = None,
    project_root: str | None = None,
) -> None:
    if host not in {"127.0.0.1", "localhost", "::1"}:
        raise RuntimeError("the release-candidate pilot must bind to a loopback interface")
    admin_token = os.environ.get("PROOFLAYER_UI_ADMIN_TOKEN")
    if not admin_token or len(admin_token) < 16:
        raise RuntimeError("PROOFLAYER_UI_ADMIN_TOKEN must contain at least 16 characters")
    hmac_secret = os.environ.get("PROOFLAYER_HMAC_SECRET")
    if not hmac_secret or len(hmac_secret) < 16:
        raise RuntimeError("PROOFLAYER_HMAC_SECRET must contain at least 16 characters")
    receipt_private_key_path = os.environ.get("PROOFLAYER_RECEIPT_PRIVATE_KEY_PATH")
    public_keyring_path = os.environ.get("PROOFLAYER_PUBLIC_KEYRING_PATH")
    if not receipt_private_key_path or not public_keyring_path:
        raise RuntimeError(
            "PROOFLAYER_RECEIPT_PRIVATE_KEY_PATH and PROOFLAYER_PUBLIC_KEYRING_PATH are required"
        )
    signer = load_composite_signer(
        receipt_private_key_path,
        public_keyring_path,
        legacy_hmac_secret=hmac_secret.encode("utf-8"),
    )
    trust_anchor = build_trust_anchor(
        signer.public_keyring,
        trust_domain=os.environ.get("PROOFLAYER_TRUST_DOMAIN", "prooflayer-local"),
    )

    startup_diagnostic = diagnose_startup(
        host=host,
        core_port=core_port,
        proxy_port=proxy_port,
        github_port=github_port,
        resume_state_path=resume_state_path,
    )
    if startup_diagnostic["status"] != READY:
        busy = ", ".join(str(port) for port in startup_diagnostic["busyPorts"])
        raise RuntimeError(f"{startup_diagnostic['message']} Busy port(s): {busy}")

    resolved_backup_directory: Path | None = None
    restore_info: dict | None = None
    if database_path:
        database = Path(database_path).expanduser().resolve()
        resolved_backup_directory = (
            Path(backup_directory).expanduser().resolve()
            if backup_directory
            else database.parent.parent / "backups"
        )
        restore_info = enforce_startup_restore_policy(database, resolved_backup_directory)
    witness_settings = witness_settings_from_environment(database_path)
    state_store = SQLiteStateStore(database_path) if database_path else None
    ledger = SQLiteEventLedger(state_store) if state_store else None
    gateway = ProofLayerGateway(
        signer,
        ledger=ledger,
        state_store=state_store,
    )
    if ledger is not None and not ledger.verify():
        state_store.close()
        raise RuntimeError("durable event ledger verification failed; startup stopped")
    witness = None
    if witness_settings is not None:
        try:
            witness = attach_witness(
                gateway,
                FileWitnessStore(witness_settings["directory"]),
                private_key=load_witness_private_key(witness_settings["privateKeyPath"]),
                trusted_public_key=load_witness_public_key(witness_settings["publicKeyPath"]),
                minimum_event_count=witness_settings["minimumEventCount"],
            )
        except (WitnessError, OSError, ValueError) as exc:
            state_store.close()
            raise RuntimeError(f"C03 witness check failed; startup stopped: {exc}") from exc
    storage_manager = (
        SQLiteMaintenance(
            state_store,
            resolved_backup_directory,
            recovered_contracts=gateway.recovered_contract_count,
        )
        if state_store and resolved_backup_directory
        else None
    )
    if storage_manager is not None and not storage_manager.integrity_check()["ok"]:
        state_store.close()
        raise RuntimeError("durable SQLite integrity verification failed; startup stopped")
    if contract_path:
        _load_bootstrap_contract(gateway, contract_path)

    client = GitHubClient(token_provider_from_environment())
    evidence_collector = GitHubEvidenceCollector(client, gateway)
    github_service = GitHubMCPService(client)
    # Per-process secret binds the GitHub upstream to this proxy; never expose it in logs.
    upstream_secret = secrets.token_urlsafe(48)
    github_server = GitHubMCPHTTPServer(
        (host, github_port), github_service, upstream_secret=upstream_secret
    )

    upstream = HTTPMCPUpstream(
        f"http://{host}:{github_port}/mcp", upstream_secret=upstream_secret
    )
    proxy_server = MCPProxyHTTPServer(
        (host, proxy_port), MCPProxy(gateway, upstream, pilot_scope=True)
    )
    core_server = ProofLayerHTTPServer(
        (host, core_port),
        gateway,
        admin_token=admin_token,
        github_evidence_collector=evidence_collector,
        storage_info={
            "mode": "sqlite" if state_store else "memory",
            "databasePath": str(state_store.database_path) if state_store else None,
            "recoveredContracts": gateway.recovered_contract_count,
        },
        storage_manager=storage_manager,
        public_keyring=signer.public_keyring,
        public_trust_anchor=trust_anchor,
    )

    servers = [github_server, proxy_server, core_server]
    threads = [
        threading.Thread(target=server.serve_forever, daemon=True, name=f"prooflayer-{index}")
        for index, server in enumerate(servers)
    ]
    for thread in threads:
        thread.start()
    if resume_state_path:
        try:
            mark_runtime_started(
                resume_state_path,
                version=__version__,
                project_root=project_root or str(Path.cwd()),
                database_path=database_path,
                host=host,
                core_port=core_port,
                proxy_port=proxy_port,
                github_port=github_port,
            )
        except OSError as exc:
            print(f"Warning: non-secret resume state could not be written: {exc}")
    print(f"ProofLayer version:           {__version__}")
    print(f"Contract API and approvals: http://{host}:{core_port}")
    print(f"ProofLayer Control Center:  http://{host}:{core_port}/ui")
    print(f"Agent MCP endpoint:          http://{host}:{proxy_port}/mcp")
    print(f"GitHub MCP upstream:        http://{host}:{github_port}/mcp")
    if state_store:
        print(f"Durable SQLite database:    {state_store.database_path}")
        print(f"Validated backup directory: {resolved_backup_directory}")
        print(f"Recovered contracts:        {gateway.recovered_contract_count}")
        if witness is not None:
            witness_state = witness.status()
            print(f"C03 witness log:            {witness_state['store']['location']}")
            print(f"C03 witnessed events:       {witness_state['witnessedEventCount']}")
        else:
            print("C03 witness:                not enabled (set PROOFLAYER_WITNESS_DIR)")
        if restore_info:
            print("Staged restore applied:      yes")
            if restore_info.get("safetyBackupPath"):
                print(f"Pre-restore safety backup:  {restore_info['safetyBackupPath']}")
    else:
        print("Storage mode:               memory only")
    print("Press Ctrl+C to stop all pilot services.")
    if open_browser:
        webbrowser.open(f"http://{host}:{core_port}/ui")
    stop_event = threading.Event()
    previous_handlers: dict[int, object] = {}

    def request_stop(signum: int, _frame: object) -> None:
        if not stop_event.is_set():
            print("\nStopping ProofLayer safely...")
            stop_event.set()

    for signal_name in ("SIGINT", "SIGTERM"):
        signum = getattr(signal, signal_name, None)
        if signum is not None:
            previous_handlers[signum] = signal.getsignal(signum)
            signal.signal(signum, request_stop)

    try:
        while not stop_event.wait(0.5):
            if not all(thread.is_alive() for thread in threads):
                stop_event.set()
    except KeyboardInterrupt:
        request_stop(signal.SIGINT, None)
    finally:
        for signum in previous_handlers:
            signal.signal(signum, signal.SIG_IGN)
        for server, thread in zip(servers, threads):
            if thread.is_alive():
                server.shutdown()
            server.server_close()
        for thread in threads:
            thread.join(timeout=5)
        if state_store:
            state_store.close()
        if resume_state_path:
            try:
                mark_runtime_stopped(resume_state_path)
            except OSError as exc:
                print(f"Warning: non-secret resume state could not be updated: {exc}")
        for signum, previous in previous_handlers.items():
            signal.signal(signum, previous)
        print("ProofLayer stopped cleanly.")
