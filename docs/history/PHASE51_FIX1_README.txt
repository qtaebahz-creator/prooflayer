ProofLayer Phase51 Fix1 - PostgreSQL final-server readiness race

Observed on Windows 2026-11-11:
  PHASE51_RECOVERY: BLOCKED
  psql: FATAL: the database system is shutting down

Cause: Phase50's socket-based pg_isready may indicate readiness on the
PostgreSQL image entrypoint's temporary, socket-only init server. The
entrypoint then stops that server to launch the final PostgreSQL server.
Phase51 called psql during this shutdown/restart window.

Fix: Phase51 waits for successful pg_isready via TCP 127.0.0.1:5432 inside
the same --network none disposable container. The temporary bootstrap
PostgreSQL server does not listen on TCP. No host ports are opened.
The readiness check fails closed on timeout.

Added tests: Phase51 tests 26, 27 and 28 for the final TCP readiness check.

Local validation:
  Phase51 test suite: 28 OK
  Other tests excluding historical Phase34 evidence fixture tests: 701 OK
  Full suite: 713 executed, with 12 errors because phase33/local-reports
  is absent from the distributed ZIP. Historic tests retained unchanged.
  No Docker runtime performed here. Verify on user's Windows Docker.

Retry from extracted ProofLayer_Phase51 project directory with existing
Phase50 original encrypted archive and key (do not regenerate the key):
  $env:PYTHONPATH = 'src'
  $keyFile = Join-Path $HOME 'prooflayer-phase50-demo-key\backup-key.bin'
  $archive = Join-Path $HOME 'prooflayer-phase50-encrypted-backups\prooflayer-phase50-disposable-a5f50716a33981.p50enc'
  $sha = '3563567654a1b9f7c1552252e3c39e60f6e31bcf3da6185a4d33a71d4a876c88'
  $dir = Join-Path $HOME 'prooflayer-phase51-recovery-copy'
  python scripts/run-phase51-dr.py rehearse --key-file "$keyFile" --archive "$archive" --expected-sha256 "$sha" --recovery-dir "$dir" --ack-disposable --ack-recovery-copy

Never assert HA or production readiness from this single-host rehearsal.
