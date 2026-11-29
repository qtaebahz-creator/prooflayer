"""Phase 69 — OFFLINE, SIMULATED Ed25519 evidence verification and persistent replay gate.

Never a real fencing authorization and never connects to hosts. Requires cryptography.
"""
from __future__ import annotations
import base64
import datetime as dt
from contextlib import closing
import hashlib
import json
import math
import sqlite3
import time
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives import serialization

DOMAIN = b'PROOFLAYER_PHASE69_SIMULATED_FENCE_V1\x00'
FIELDS = frozenset(('schema', 'simulated', 'audience', 'key_id', 'controller_id', 'request_id',
                    'target_id', 'leader_epoch', 'nonce', 'issued_at', 'expires_at',
                    'outcome', 'provider_state'))
EXPECTED_AUDIENCE='prooflayer-phase69-offline-simulation'


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode('ascii')


def b64(raw):
    return base64.urlsafe_b64encode(raw).decode('ascii').rstrip('=')


def unb64(s):
    if not isinstance(s,str) or len(s)>256 or not s or not all(x.isalnum() or x in '-_' for x in s):
        raise ValueError('invalid_base64')
    value=base64.urlsafe_b64decode(s+'='*((-len(s))%4))
    if b64(value)!=s:raise ValueError('noncanonical_base64')
    return value


def make_simulated_evidence(private, *, request_id='req-001', target_id='sim-node-a',
                            leader_epoch=11, nonce='nonce-unique-001', now=1000,
                            key_id='test-key-1', controller_id='sim-controller',
                            outcome='CONFIRMED_OFF', provider_state='OFF'):
    """Test-only signing helper. Callers must generate fresh ephemeral keys; no embedded secrets."""
    payload=dict(schema='phase69.simulated.v1',simulated=True,audience=EXPECTED_AUDIENCE,
                 key_id=key_id,controller_id=controller_id,request_id=request_id,target_id=target_id,
                 leader_epoch=leader_epoch,nonce=nonce,issued_at=now,expires_at=now+30,
                 outcome=outcome,provider_state=provider_state)
    return {'payload':payload,'signature':b64(private.sign(DOMAIN+canonical(payload)))}


def public_key_bytes(private):
    return private.public_key().public_bytes(encoding=serialization.Encoding.Raw,
                                              format=serialization.PublicFormat.Raw)


def initialize_ledger(connection):
    connection.execute('PRAGMA busy_timeout=5000')
    connection.execute('PRAGMA synchronous=FULL')
    connection.execute('CREATE TABLE IF NOT EXISTS consumed ('
                       'nonce TEXT PRIMARY KEY, request_id TEXT UNIQUE NOT NULL, '
                       'evidence_hash TEXT NOT NULL, consumed_at INTEGER NOT NULL)')
    connection.commit()


def _check(envelope,expected,trust,now):
    if not isinstance(envelope,dict) or set(envelope)!= {'payload','signature'}:return 'BLOCK_ENVELOPE',None
    p=envelope['payload']
    if not isinstance(p,dict) or set(p)!=FIELDS:return 'BLOCK_SCHEMA',None
    if p.get('schema')!='phase69.simulated.v1' or p.get('simulated') is not True or p.get('audience')!=EXPECTED_AUDIENCE:
        return 'BLOCK_SCOPE',None
    for f in ('key_id','controller_id','request_id','target_id','nonce'):
        if not isinstance(p[f],str) or not (1<=len(p[f])<=128):return 'BLOCK_SCHEMA',None
    if not isinstance(p['leader_epoch'],int) or isinstance(p['leader_epoch'],bool) or p['leader_epoch']<0:
        return 'BLOCK_EPOCH',None
    if not isinstance(expected,dict) or any(p[k]!=expected.get(k) for k in ('request_id','target_id','leader_epoch')):
        return 'BLOCK_BINDING',None
    if not isinstance(now,int) or isinstance(now,bool):return 'BLOCK_CLOCK',None
    if any(not isinstance(p[k],int) or isinstance(p[k],bool) for k in ('issued_at','expires_at')):
        return 'BLOCK_CLOCK',None
    if p['issued_at']>now or p['expires_at']<=now or p['expires_at']-p['issued_at']>30 or p['expires_at']<=p['issued_at']:
        return 'BLOCK_FRESHNESS',None
    if not isinstance(trust,dict) or p['key_id'] not in trust:return 'BLOCK_UNTRUSTED_KEY',None
    entry=trust[p['key_id']]
    if not isinstance(entry,dict) or entry.get('revoked') is not False or entry.get('controller_id')!=p['controller_id']:
        return 'BLOCK_TRUST_POLICY',None
    if not isinstance(entry.get('not_before'),int) or not isinstance(entry.get('not_after'),int) or not (entry['not_before']<=p['issued_at']<entry['not_after']):
        return 'BLOCK_KEY_VALIDITY',None
    pub=entry.get('public_key')
    if not isinstance(pub,bytes) or len(pub)!=32:return 'BLOCK_PUBLIC_KEY',None
    try:
        signature=unb64(envelope['signature'])
        if len(signature)!=64:return 'BLOCK_SIGNATURE',None
        Ed25519PublicKey.from_public_bytes(pub).verify(signature, DOMAIN+canonical(p))
    except (InvalidSignature,ValueError,TypeError,OverflowError):
        return 'BLOCK_SIGNATURE',None
    if p['outcome']!='CONFIRMED_OFF' or p['provider_state']!='OFF':return 'BLOCK_PROVIDER_STATE',None
    return 'CRYPTOGRAPHICALLY_VERIFIED_SIMULATION_ONLY',hashlib.sha256(DOMAIN+canonical(p)).hexdigest()


def verify_and_consume(envelope,expected,trust,now,ledger_path):
    """Atomic, durable local replay check; never emits a real promotion authorization.

    Requires a file-backed SQLite database. Missing/unwritable ledger fails closed.
    """
    status, digest=_check(envelope,expected,trust,now)
    if status!='CRYPTOGRAPHICALLY_VERIFIED_SIMULATION_ONLY':return status
    if not isinstance(ledger_path,(str,Path)):return 'BLOCK_LEDGER'
    path=Path(ledger_path)
    if str(path)==':memory:' or not path.is_file() or path.is_symlink():return 'BLOCK_LEDGER'
    try:
        with closing(sqlite3.connect(str(path),timeout=5)) as c:
            c.execute('PRAGMA synchronous=FULL')
            c.execute('BEGIN IMMEDIATE')
            c.execute('INSERT INTO consumed(nonce,request_id,evidence_hash,consumed_at) VALUES(?,?,?,?)',
                      (envelope['payload']['nonce'],envelope['payload']['request_id'],digest,now))
            c.commit()
    except sqlite3.IntegrityError:return 'BLOCK_REPLAY'
    except (sqlite3.Error,OSError):return 'BLOCK_LEDGER'
    return 'VERIFIED_AND_CONSUMED_SIMULATION_ONLY'


def run_scenarios(ledger_dir):
    """Ephemeral test key and uniquely initialized file-backed ledger, no private-key serialization."""
    private=Ed25519PrivateKey.generate()
    trust={'test-key-1':{'public_key':public_key_bytes(private),'controller_id':'sim-controller',
                         'revoked':False,'not_before':900,'not_after':2000}}
    base=dict(request_id='req-001',target_id='sim-node-a',leader_epoch=11)
    expected=base.copy(); good=make_simulated_evidence(private,now=1000,**base)
    path=Path(ledger_dir)/'replay.sqlite'
    c=sqlite3.connect(path);initialize_ledger(c);c.close()
    cases={}
    def execute(name,envelope,exp=None,trust_override=None,clock=1000):
        cases[name]=verify_and_consume(envelope,expected if exp is None else exp,
                                      trust if trust_override is None else trust_override,clock,path)
    execute('confirmed',good)
    execute('replay',good)
    execute('tampered_target',{'payload':{**good['payload'],'target_id':'sim-node-b'},'signature':good['signature']})
    execute('wrong_request_binding',good,{**expected,'request_id':'req-999'})
    execute('wrong_epoch_binding',good,{**expected,'leader_epoch':12})
    execute('untrusted_key',good,trust_override={})
    execute('revoked_key',good,trust_override={'test-key-1':{**trust['test-key-1'],'revoked':True}})
    execute('expired',good,clock=1031)
    execute('future',good,clock=999)
    execute('bad_signature',{'payload':good['payload'],'signature':b64(b'0'*64)})
    execute('failed_provider',make_simulated_evidence(private,request_id='req-other',nonce='nonce-other',
                       outcome='FAILED',now=1000),exp={'request_id':'req-other','target_id':'sim-node-a','leader_epoch':11})
    execute('wrong_audience',{'payload':{**good['payload'],'audience':'real-promotion'},'signature':good['signature']})
    # Different valid nonce but SAME request id must also be rejected.
    execute('duplicate_request',make_simulated_evidence(private,nonce='different-nonce',now=1000))
    # Simulated evidence should never be used to release a real Patroni promotion.
    return cases


def decision(directory):
    cases=run_scenarios(directory)
    okay=(cases.get('confirmed')=='VERIFIED_AND_CONSUMED_SIMULATION_ONLY' and
          all(v.startswith('BLOCK_') for k,v in cases.items() if k!='confirmed'))
    return {'phase':69,'utc':dt.datetime.now(dt.timezone.utc).isoformat(),
            'scope':'offline-signed-simulated-fencing-evidence-only',
            'ed25519_signature_verification':'PASS' if okay else 'BLOCKED',
            'persistent_replay_gate':'PASS' if cases.get('replay')=='BLOCK_REPLAY' else 'BLOCKED',
            'scenario_results':cases,'simulation_only':True,
            'real_fencing_executed':False,'live_network_probes_executed':False,
            'real_promotion_authorized':False,'independent_controller_attested':False,
            'multi_host_ha':'NOT_PROVEN','rpo_proven':'NOT_PROVEN','production':'BLOCKED',
            'production_ready':False,
            'limitations':['Ephemeral in-memory test signing key, not an attested fencing authority',
              'SQLite local replay registry is an offline simulation, not a distributed HA consensus register',
              'No TLS handshake, independent host state measurement, or real power/instance fencing',
              'Valid mock signatures never authorize promotion or establish true fence completion']}
