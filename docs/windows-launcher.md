# Windows launcher, resume, and safe repair

ProofLayer `0.6.0` checks the local runtime boundary before it loads the
Ed25519 receipt key, unlocks legacy DPAPI material, or opens durable SQLite
state.

## Startup decisions

`start-control-center.ps1` checks loopback ports `8080`, `8081`, and `8082` and
returns one of three outcomes:

1. **Ready** — all three ports are available; startup continues.
2. **Already running** — port `8080` answers with the ProofLayer health
   identity. No duplicate service and no new token are created. Use the
   existing browser session, or stop the original service window with one
   `Ctrl+C` before restarting.
3. **Blocked** — a required port is owned by an unrelated or incomplete
   process. The script reports the port and, when Windows exposes it, the
   process name and PID. It never kills the process automatically.

The same fail-closed diagnostic runs inside the Python pilot, which narrows the
race between the PowerShell preflight and socket binding. Diagnostics are
restricted to the loopback interface.

## Resume state

After all three service threads start, ProofLayer writes:

```text
%USERPROFILE%\.prooflayer\resume-state.json
```

The file contains only non-secret operational metadata:

- ProofLayer version and run status;
- extracted project folder;
- process ID and local service ports;
- Control Center loopback URL;
- durable database path; and
- start and clean-stop timestamps.

It never contains a dashboard token, HMAC secret, DPAPI ciphertext or
plaintext, GitHub private-key content, installation token, or password. A
stale `running` marker with all ports free is reported as stale and does not
block a clean resume.

## Read-only diagnosis

From the extracted RC folder:

```powershell
.\scripts\repair-control-center.ps1
```

The command checks configuration syntax, the existence of durable and
credential paths without printing their contents, the backup directory, local
Python package, port state, previous-run metadata, and SQLite `quick_check` in
read-only mode.

## Explicit safe repair

To repair only a missing local Python environment or missing backup directory:

```powershell
.\scripts\repair-control-center.ps1 -Apply
```

The repair helper is intentionally unable to:

- kill a process;
- delete, replace, migrate, or restore SQLite;
- rewrite `config.json`;
- regenerate or reveal DPAPI signing material; or
- move, regenerate, or reveal the GitHub private key.

If critical durable or credential material is missing or SQLite fails its
read-only integrity check, repair stops. Use an operator-selected validated
backup and the governed restore workflow instead of improvising a replacement.

## Upgrade preflight

`upgrade-control-center.ps1` also checks the three required ports before it
changes the project environment or creates a pre-upgrade database backup. If
ProofLayer is running, stop it cleanly and rerun the upgrade. If another
program owns a port, investigate that program; the upgrade never terminates it.
