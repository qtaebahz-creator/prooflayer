"""Phase 71 experimental etcd v3 consensus-backed *simulation* replay registry.

Only calls private etcd gRPC JSON gateway (/v3/*), never fencing or Patroni.
No production authorization, TLS, auth, or external host probing.
"""
from __future__ import annotations
import base64
import hashlib
import importlib.util
import json
from pathlib import Path
import socket
import urllib.error
import urllib.request

_spec = importlib.util.spec_from_file_location('phase71_evidence69',Path(__file__).resolve().parents[2]/'milestones/phase69'/'evidence.py')
evidence69 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(evidence69)

ACCEPTED = 'VERIFIED_AND_CONSUMED_ETCD_LAB_ONLY'
PREFIX = '/prooflayer/phase71/disposable/v1/'


def b64(s):
    return base64.b64encode(s if isinstance(s,bytes) else s.encode('utf-8')).decode('ascii')


def encode_json(value):
    return json.dumps(value,sort_keys=True,separators=(',', ':'),ensure_ascii=True).encode('ascii')


class Unavailable(Exception): pass


class Gateway:
    """Network transport restricted to a local lab hostname, no host access policy bypass."""
    def __init__(self,endpoint='http://etcd1:2379',timeout=2):
        if endpoint not in ('http://etcd1:2379','http://etcd2:2379','http://etcd3:2379'):
            raise ValueError('only_disposable_etcd_lab_endpoints_allowed')
        self.endpoint = endpoint
        self.timeout = timeout

    def call(self,path,body):
        if path not in ('/v3/kv/txn','/v3/kv/range'):
            raise ValueError('forbidden_etcd_endpoint')
        payload = encode_json(body)
        request=urllib.request.Request(self.endpoint+path,data=payload,headers={'Content-Type':'application/json'},method='POST')
        try:
            with urllib.request.urlopen(request,timeout=self.timeout) as response:
                if response.status!=200:raise Unavailable('non_200_gateway_response')
                parsed=json.loads(response.read(1048576))
                if not isinstance(parsed,dict):raise Unavailable('invalid_gateway_response')
                return parsed
        except (urllib.error.URLError,urllib.error.HTTPError,TimeoutError,socket.timeout,OSError,ValueError,json.JSONDecodeError) as exc:
            raise Unavailable(type(exc).__name__) from exc


def _key(kind,value):
    if kind not in ('nonce','request') or not isinstance(value,str) or not 1<=len(value)<=128:
        raise ValueError('invalid_key_binding')
    return b64(PREFIX+kind+'/'+hashlib.sha256(value.encode('utf-8')).hexdigest())


def _range(client,key):
    result=client.call('/v3/kv/range',{'key':key,'serializable':False})
    if 'kvs' in result:
        rows=result['kvs']
        if not isinstance(rows,list) or len(rows)!=1 or not isinstance(rows[0].get('value'),str):raise Unavailable('malformed_range')
        return rows[0]['value']
    if result.get('count') in (None,'0',0):return None
    raise Unavailable('ambiguous_range')


class ConsensusReplayRegistry:
    """Two unique logical keys consumed in one linearizable etcd v3 Txn.

    We intentionally DO NOT mark retries as accepted; an ambiguous txn requires
    reconciliation and operator review rather than another permission grant.
    """
    def __init__(self,transport):self.transport=transport

    def consume(self,envelope,expected,trust,now):
        status,digest=evidence69._check(envelope,expected,trust,now)
        if status!='CRYPTOGRAPHICALLY_VERIFIED_SIMULATION_ONLY':return status
        p=envelope['payload']
        try:
            nonce=_key('nonce',p['nonce']);req=_key('request',p['request_id'])
            marker=b64(encode_json({'digest':digest,'request_id':p['request_id'],'nonce':p['nonce'],
                                     'audience':'prooflayer-phase71-disposable-simulation'}))
            result=self.transport.call('/v3/kv/txn',{
                'compare':[{'target':'VERSION','result':'EQUAL','key':nonce,'version':'0'},
                           {'target':'VERSION','result':'EQUAL','key':req,'version':'0'}],
                'success':[{'request_put':{'key':nonce,'value':marker}},
                           {'request_put':{'key':req,'value':marker}}],
                'failure':[]})
            # etcd v3's gRPC-JSON gateway uses proto3 JSON: an unset/false
            # boolean may be *omitted* from the response. A failed CAS can
            # therefore be {"header": {...}} without "succeeded": false.
            # Treat omission as comparison failure ONLY for a recognizable Txn
            # response carrying an etcd response header. A malformed/empty
            # response must remain UNKNOWN, never an accepted operation.
            if result.get('succeeded') is True:
                return ACCEPTED
            is_failed_compare=(
                result.get('succeeded') is False or
                ('succeeded' not in result and
                 isinstance(result.get('header'),dict) and
                 bool(result['header']))
            )
            if is_failed_compare:
                # A failed CAS is only a replay if linearizable etcd reads
                # actually observe at least one occupied binding. Quorum loss
                # and unreadable results remain blocked, never authorized.
                a=_range(self.transport,nonce);b=_range(self.transport,req)
                if a is None and b is None:
                    return 'BLOCK_INCONSISTENT_STATE'
                return 'BLOCK_REPLAY'
            return 'BLOCK_UNKNOWN_COMMIT'
        except (Unavailable,ValueError,TypeError,KeyError):
            return 'BLOCK_UNAVAILABLE_OR_UNKNOWN'

    def reconcile(self,envelope):
        """Read-only reconciliation; NEVER authorizes promotion or consumes again."""
        p=envelope.get('payload') if isinstance(envelope,dict) else None
        if not isinstance(p,dict):return 'BLOCK_SCHEMA'
        try:
            a=_range(self.transport,_key('nonce',p['nonce']))
            b=_range(self.transport,_key('request',p['request_id']))
        except (Unavailable,ValueError,TypeError,KeyError):return 'BLOCK_UNAVAILABLE_OR_UNKNOWN'
        if a is None and b is None:return 'NOT_CONSUMED_OBSERVED'
        if a is None or b is None:return 'BLOCK_INCONSISTENT_STATE'
        if a!=b:return 'BLOCK_INCONSISTENT_STATE'
        try:
            data=json.loads(base64.b64decode(a,validate=True))
            if data['request_id']==p['request_id'] and data['nonce']==p['nonce'] and data['digest']==hashlib.sha256(evidence69.DOMAIN+evidence69.canonical(p)).hexdigest():
                return 'CONSUMED_OBSERVED_NO_AUTHORIZATION'
        except (ValueError,KeyError,TypeError,UnicodeDecodeError):pass
        return 'BLOCK_CONFLICTING_EVIDENCE'
