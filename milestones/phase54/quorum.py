"""Fail-closed, in-memory quorum authorization for disposable Phase54 testing.

Three distinct ephemeral Ed25519 keys represent *simulated* voters inside a
single Python process. There is NO external DCS, independent host, durable
quorum, lease persistence, consensus implementation, or production fencing.
A signed quorum alone NEVER establishes primary fencing.
"""
from __future__ import annotations
import datetime as dt
import json
import re
import secrets
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature
from milestones.phase52.ha import require_fenced_primary


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()


class SimulatedQuorum:
    def __init__(self, primary: str, candidate: str, primary_id: str):
        if not re.fullmatch('[a-f0-9]{64}', primary_id) or not primary or not candidate or primary == candidate:
            raise ValueError('invalid failover identities')
        self.primary, self.candidate, self.primary_id = primary, candidate, primary_id
        self.epoch = secrets.randbits(96)
        self._keys = {i: Ed25519PrivateKey.generate() for i in ('voter-a','voter-b','voter-c')}
        self.public = {i: k.public_key() for i,k in self._keys.items()}
        self._used = False
        self._issued = False

    def authorize(self, observed_primary: dict, available=('voter-a','voter-b','voter-c'),
                  *, now: dt.datetime | None = None):
        if self._issued: raise RuntimeError('duplicate election refused')
        require_fenced_primary(observed_primary, self.primary)
        if observed_primary.get('Id') != self.primary_id:
            raise RuntimeError('changed primary identity')
        voters = tuple(available)
        if len(voters) != len(set(voters)) or len(voters) < 2 or any(v not in self._keys for v in voters):
            raise RuntimeError('durable quorum not demonstrated (laboratory voters)')
        moment = now or dt.datetime.now(dt.timezone.utc)
        if moment.tzinfo is None: raise ValueError('timezone-aware time required')
        body = {'protocol':'prooflayer-p54-local-quorum-v1','epoch':self.epoch,
                'primary':self.primary,'primary_id':self.primary_id,'candidate':self.candidate,
                'expires':int(moment.timestamp())+30,'nonce':secrets.token_hex(16)}
        result={'body':body,'votes':{i:self._keys[i].sign(canonical(body)).hex() for i in voters}}
        self._issued=True
        return result

    def verify_and_consume(self, grant:dict, observed_primary:dict, *, now:dt.datetime|None=None):
        if self._used or not self._issued:raise RuntimeError('replay/unissued election')
        if not isinstance(grant,dict) or set(grant) != {'body','votes'}:raise RuntimeError('invalid grant envelope')
        body=grant['body']; votes=grant['votes']
        if not isinstance(body,dict) or set(body)!={'protocol','epoch','primary','primary_id','candidate','expires','nonce'}:
            raise RuntimeError('invalid election fields')
        if not isinstance(votes,dict) or len(votes)<2 or len(votes)>3 or any(v not in self.public for v in votes):
            raise RuntimeError('no majority')
        if body['protocol']!='prooflayer-p54-local-quorum-v1' or (body['epoch'],body['primary'],body['primary_id'],body['candidate']) != (self.epoch,self.primary,self.primary_id,self.candidate):
            raise RuntimeError('identity or epoch mismatch')
        when=now or dt.datetime.now(dt.timezone.utc)
        if when.tzinfo is None or int(when.timestamp())>body['expires']:
            raise RuntimeError('expired/invalid time')
        for voter,signature in votes.items():
            try:self.public[voter].verify(bytes.fromhex(signature),canonical(body))
            except (InvalidSignature,ValueError,TypeError) as exc:raise RuntimeError('invalid signed vote') from exc
        require_fenced_primary(observed_primary,self.primary)
        if observed_primary.get('Id')!=self.primary_id:
            raise RuntimeError('primary identity changed')
        self._used=True


def validate_acks(disposable,scan,fence,partition,quorum):
    if not all((disposable,scan,fence,partition,quorum)):
        raise ValueError('five explicit laboratory acknowledgements required')
