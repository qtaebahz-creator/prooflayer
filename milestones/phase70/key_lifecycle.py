"""Phase 70: OFFLINE-only trusted-key lifecycle and cross-process SQLite replay gate.

This models multiple processes using ONE local durable DB. It is NOT a distributed
consensus service, a live fencing provider, or authorization for promotion.
Never place this SQLite database on shared/NFS storage for production HA.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
from contextlib import closing
import importlib.util

_SOURCE = Path(__file__).resolve().parents[2] / 'milestones/phase69' / 'evidence.py'
_spec = importlib.util.spec_from_file_location('prooflayer_phase69_for_phase70', _SOURCE)
phase69 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(phase69)

SIMULATION_ACCEPTED = 'VERIFIED_AND_CONSUMED_SIMULATION_ONLY'


def _good_text(s, size=128):
    return isinstance(s, str) and 1 <= len(s) <= size and s.isascii() and all(
        c.isalnum() or c in '._:-' for c in s
    )


def _timestamp(x):
    return isinstance(x, int) and not isinstance(x, bool) and 0 <= x <= 2**53


def _key_bytes(x):
    return isinstance(x, bytes) and len(x) == 32


def _digest(obj):
    return hashlib.sha256(phase69.canonical(obj)).hexdigest()


def _check_location(path, *, must_exist):
    if not isinstance(path, (str, Path)) or str(path) in ('', ':memory:'):
        raise ValueError('invalid_ledger_path')
    p = Path(path)
    if p.is_symlink():
        raise ValueError('symlink_ledger')
    if must_exist:
        st = p.lstat()
        if not stat.S_ISREG(st.st_mode):
            raise ValueError('not_regular_file')
    elif p.exists():
        raise ValueError('ledger_already_exists')
    if not p.parent.is_dir() or p.parent.is_symlink():
        raise ValueError('ledger_parent_invalid')
    return p


class LocalSimulationLedger:
    """An intentionally NON-distributed, local multi-process simulation ledger.

    sqlite BEGIN IMMEDIATE serializes verification and consumption under contention.
    A real system additionally needs a replicated linearizable register, hardened
    identity provenance, attested external fencing, and independent hosts.
    """

    def __init__(self, path):
        self.path = Path(path)

    @classmethod
    def initialize(cls, path):
        p = _check_location(path, must_exist=False)
        # Exclusive creation avoids silently accepting an untrusted existing DB.
        fd = os.open(p, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
        try:
            with closing(sqlite3.connect(str(p), timeout=5)) as c:
                c.execute('PRAGMA busy_timeout=5000')
                c.execute('PRAGMA synchronous=FULL')
                c.executescript('''
                    CREATE TABLE key_registry (
                        key_id TEXT PRIMARY KEY,
                        controller_id TEXT NOT NULL,
                        public_key BLOB NOT NULL,
                        not_before INTEGER NOT NULL,
                        not_after INTEGER NOT NULL,
                        status TEXT NOT NULL CHECK(status IN ('ACTIVE','RETIRED','REVOKED')),
                        status_at INTEGER,
                        replaced_by TEXT,
                        CHECK(not_before < not_after)
                    );
                    CREATE TABLE consumed (
                        nonce TEXT PRIMARY KEY,
                        request_id TEXT NOT NULL UNIQUE,
                        evidence_hash TEXT NOT NULL,
                        key_id TEXT NOT NULL,
                        consumed_at INTEGER NOT NULL
                    );
                    CREATE TABLE audit (
                        sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                        action TEXT NOT NULL,
                        item_id TEXT NOT NULL,
                        at_time INTEGER NOT NULL,
                        previous_hash TEXT NOT NULL,
                        event_hash TEXT NOT NULL
                    );
                ''')
                c.commit()
        except Exception:
            p.unlink(missing_ok=True)
            raise
        return cls(p)

    def _connect(self):
        p = _check_location(self.path, must_exist=True)
        c = sqlite3.connect(str(p), timeout=5, isolation_level=None)
        c.execute('PRAGMA busy_timeout=5000')
        c.execute('PRAGMA synchronous=FULL')
        return c

    @staticmethod
    def _record(c, action, item_id, when):
        prev = c.execute('SELECT event_hash FROM audit ORDER BY sequence DESC LIMIT 1').fetchone()
        parent = prev[0] if prev else '0' * 64
        event_hash = _digest({'prev': parent, 'action': action, 'item': item_id, 'at': when})
        c.execute('INSERT INTO audit(action,item_id,at_time,previous_hash,event_hash) VALUES(?,?,?,?,?)',
                  (action, item_id, when, parent, event_hash))

    def enroll(self, key_id, controller_id, public_key, valid_from, valid_until):
        if not (_good_text(key_id) and _good_text(controller_id) and _key_bytes(public_key)
                and _timestamp(valid_from) and _timestamp(valid_until) and valid_from < valid_until):
            return 'BLOCK_KEY_POLICY'
        try:
            with closing(self._connect()) as c:
                c.execute('BEGIN IMMEDIATE')
                c.execute('INSERT INTO key_registry VALUES (?,?,?,?,?,?,?,?)',
                          (key_id, controller_id, public_key, valid_from, valid_until, 'ACTIVE', None, None))
                self._record(c, 'ENROLL', key_id, valid_from)
                c.commit()
            return 'SIMULATED_KEY_ENROLLED'
        except sqlite3.IntegrityError:
            return 'BLOCK_KEY_REUSE'
        except (sqlite3.Error, OSError, ValueError):
            return 'BLOCK_LEDGER'

    def rotate(self, previous_key, new_key, controller_id, public_key, now, until):
        if not (_good_text(previous_key) and _good_text(new_key) and previous_key != new_key
                and _good_text(controller_id) and _key_bytes(public_key)
                and _timestamp(now) and _timestamp(until) and now < until):
            return 'BLOCK_KEY_POLICY'
        try:
            with closing(self._connect()) as c:
                c.execute('BEGIN IMMEDIATE')
                old = c.execute('SELECT controller_id,status,not_before,not_after FROM key_registry WHERE key_id=?',
                                (previous_key,)).fetchone()
                if not old or old[0] != controller_id or old[1] != 'ACTIVE' or not old[2] <= now < old[3]:
                    c.rollback()
                    return 'BLOCK_ROTATION_POLICY'
                c.execute('INSERT INTO key_registry VALUES (?,?,?,?,?,?,?,?)',
                          (new_key, controller_id, public_key, now, until, 'ACTIVE', None, None))
                c.execute("UPDATE key_registry SET status='RETIRED',status_at=?,replaced_by=? WHERE key_id=?",
                          (now, new_key, previous_key))
                self._record(c, 'RETIRE', previous_key, now)
                self._record(c, 'ROTATE_TO', new_key, now)
                c.commit()
            return 'SIMULATED_KEY_ROTATED'
        except sqlite3.IntegrityError:
            return 'BLOCK_KEY_REUSE'
        except (sqlite3.Error, OSError, ValueError):
            return 'BLOCK_LEDGER'

    def revoke(self, key_id, now):
        if not _good_text(key_id) or not _timestamp(now):
            return 'BLOCK_KEY_POLICY'
        try:
            with closing(self._connect()) as c:
                c.execute('BEGIN IMMEDIATE')
                row = c.execute('SELECT status,not_before FROM key_registry WHERE key_id=?', (key_id,)).fetchone()
                if not row or row[0] != 'ACTIVE' or now < row[1]:
                    c.rollback()
                    return 'BLOCK_REVOCATION_POLICY'
                c.execute("UPDATE key_registry SET status='REVOKED',status_at=? WHERE key_id=?", (now, key_id))
                self._record(c, 'REVOKE', key_id, now)
                c.commit()
            return 'SIMULATED_KEY_REVOKED'
        except (sqlite3.Error, OSError, ValueError):
            return 'BLOCK_LEDGER'

    def verify_and_consume(self, envelope, expected, now):
        # Reuse 69's strict signed-binding checks within one serialized DB txn.
        if not _timestamp(now):
            return 'BLOCK_CLOCK'
        try:
            with closing(self._connect()) as c:
                c.execute('BEGIN IMMEDIATE')
                payload = envelope.get('payload') if isinstance(envelope, dict) else None
                key_id = payload.get('key_id') if isinstance(payload, dict) else None
                if not isinstance(key_id, str) or not _good_text(key_id):
                    c.rollback()
                    return 'BLOCK_SCHEMA'
                entry = c.execute('SELECT controller_id,public_key,not_before,not_after,status FROM key_registry WHERE key_id=?',
                                  (key_id,)).fetchone()
                if not entry:
                    c.rollback()
                    return 'BLOCK_UNTRUSTED_KEY'
                controller, public, start, end, status = entry
                if status != 'ACTIVE':
                    c.rollback()
                    return 'BLOCK_TRUST_POLICY'
                if not (start <= now < end):
                    c.rollback()
                    return 'BLOCK_KEY_VALIDITY'
                trust = {key_id: {'controller_id': controller, 'public_key': public,
                                  'not_before': start, 'not_after': end, 'revoked': False}}
                result, evidence_hash = phase69._check(envelope, expected, trust, now)
                if result != 'CRYPTOGRAPHICALLY_VERIFIED_SIMULATION_ONLY':
                    c.rollback()
                    return result
                try:
                    c.execute('INSERT INTO consumed VALUES(?,?,?,?,?)',
                              (payload['nonce'], payload['request_id'], evidence_hash, key_id, now))
                except sqlite3.IntegrityError:
                    c.rollback()
                    return 'BLOCK_REPLAY'
                self._record(c, 'CONSUME_SIMULATED', payload['request_id'], now)
                c.commit()
            return SIMULATION_ACCEPTED
        except (sqlite3.Error, OSError, ValueError, TypeError):
            return 'BLOCK_LEDGER'

    def verify_audit(self):
        try:
            with closing(self._connect()) as c:
                previous = '0' * 64
                count = 0
                for action, ident, when, parent, digest in c.execute(
                        'SELECT action,item_id,at_time,previous_hash,event_hash FROM audit ORDER BY sequence'):
                    if parent != previous or digest != _digest({'prev': parent,'action': action,'item': ident,'at': when}):
                        return 'BLOCK_AUDIT'
                    previous = digest
                    count += 1
            return 'SIMULATED_AUDIT_CHAIN_VALID' if count else 'BLOCK_AUDIT'
        except (sqlite3.Error, OSError, ValueError, TypeError):
            return 'BLOCK_AUDIT'


def decision(work_directory):
    """Only ephemeral simulated keys; no network, TLS, power control or promotion."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    home = Path(work_directory)
    db = LocalSimulationLedger.initialize(home / 'phase70-simulation.sqlite')
    first = Ed25519PrivateKey.generate()
    second = Ed25519PrivateKey.generate()
    third = Ed25519PrivateKey.generate()
    exp = dict(request_id='req-70-a', target_id='sim-node-a', leader_epoch=70)
    results = {}
    results['enroll'] = db.enroll('key-v1', 'sim-controller', phase69.public_key_bytes(first), 900, 2000)
    a = phase69.make_simulated_evidence(first, key_id='key-v1', controller_id='sim-controller',
             request_id='req-70-a', target_id='sim-node-a', leader_epoch=70, nonce='nonce-70-a', now=1000)
    results['first_consume'] = db.verify_and_consume(a, exp, 1000)
    results['replay'] = db.verify_and_consume(a, exp, 1000)
    results['rotate'] = db.rotate('key-v1','key-v2','sim-controller',phase69.public_key_bytes(second),1005,2000)
    results['retired_old'] = db.verify_and_consume(a, exp, 1005)
    b = phase69.make_simulated_evidence(second, key_id='key-v2',controller_id='sim-controller',
         request_id='req-70-b',target_id='sim-node-a',leader_epoch=70,nonce='nonce-70-b',now=1006)
    results['new_consume'] = db.verify_and_consume(b, {**exp,'request_id':'req-70-b'}, 1006)
    results['revoke'] = db.revoke('key-v2',1007)
    c = phase69.make_simulated_evidence(second,key_id='key-v2',controller_id='sim-controller',
         request_id='req-70-c',target_id='sim-node-a',leader_epoch=70,nonce='nonce-70-c',now=1007)
    results['revoked'] = db.verify_and_consume(c, {**exp,'request_id':'req-70-c'}, 1007)
    results['unavailable_store'] = LocalSimulationLedger(home / 'missing.sqlite').verify_and_consume(c, exp, 1007)
    results['key_id_reuse'] = db.enroll('key-v1','sim-controller',phase69.public_key_bytes(third),1000,2000)
    results['audit'] = db.verify_audit()
    expected = dict(enroll='SIMULATED_KEY_ENROLLED',first_consume=SIMULATION_ACCEPTED,replay='BLOCK_REPLAY',
                    rotate='SIMULATED_KEY_ROTATED',retired_old='BLOCK_TRUST_POLICY',
                    new_consume=SIMULATION_ACCEPTED,revoke='SIMULATED_KEY_REVOKED',
                    revoked='BLOCK_TRUST_POLICY',unavailable_store='BLOCK_LEDGER',
                    key_id_reuse='BLOCK_KEY_REUSE',audit='SIMULATED_AUDIT_CHAIN_VALID')
    okay = all(results.get(k) == v for k, v in expected.items())
    return {'phase':70,'utc':dt.datetime.now(dt.timezone.utc).isoformat(),
            'scope':'offline-key-lifecycle-and-local-multi-process-replay-simulation-only',
            'key_lifecycle': 'PASS' if okay else 'BLOCKED',
            'shared_local_replay_gate':'PASS' if okay else 'BLOCKED',
            'simulation_results':results,
            'multi_process_local_sqlite_only':True,
            'real_distributed_consensus_executed':False,
            'external_fencing_executed':False,
            'real_promotion_authorized':False,
            'independent_key_authority_attested':False,
            'live_tls_handshake_executed':False,
            'symlink_linux_gate':'NOT_RUN_IN_CLI',
            'ha':'NOT_PROVEN','rpo_proven':'NOT_PROVEN','production':'BLOCKED','production_ready':False,
            'limitations':[
                'One local SQLite file shared by processes is NOT a distributed consensus register across hosts',
                'Local SQLite audit hash chain is tamper-evident only with external trusted anchoring',
                'Ephemeral simulated signing keys and locally provisioned trust are not externally attested',
                'Fail-closed on missing registry; never substitute an in-memory fallback',
                'No network, real fencing, TLS handshake, promotion, independent hosts, or HA guarantee']}
