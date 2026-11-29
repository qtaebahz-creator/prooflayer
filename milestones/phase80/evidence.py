"""Signed read-only etcdctl observations for a planned three-voter cluster.

Reports are assertions from collectors, NOT remote attestation or multi-host HA proof.
No provisioning, membership changes, Fencing, promotion, health proposals, or writes.
"""
from __future__ import annotations
import datetime as dt
import hashlib
import ipaddress
import json
import re
from urllib.parse import urlsplit
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
from milestones.phase78.network import validate_topology

SCHEMA='phase80-readonly-observation-v1'
MAX_AGE=300
HOSTID=re.compile(r'^[a-z][a-z0-9-]{2,31}$')

def canonical(obj):return json.dumps(obj,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode()
def digest(obj):return hashlib.sha256(canonical(obj)).hexdigest()
def key_pin(public):return hashlib.sha256(public.public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)).hexdigest()
def pub_hex(private):return private.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw).hex()
def private_from_pem(blob):
    k=serialization.load_pem_private_key(blob,password=None)
    if not isinstance(k,Ed25519PrivateKey):raise ValueError('ed25519_private_required')
    return k

def strict_private_endpoint(endpoint):
    u=urlsplit(endpoint)
    if u.scheme!='https' or u.username or u.password or u.query or u.fragment or u.path not in ('','/') or not u.hostname or not u.port:
        raise ValueError('https_private_endpoint_required')
    try:ip=ipaddress.ip_address(u.hostname)
    except ValueError:raise ValueError('numeric_private_endpoint_required')
    if not (ip.is_private and not(ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast)):
        raise ValueError('private_unicast_endpoint_required')
    if not 1024<=u.port<=65535:raise ValueError('invalid_port')
    return str(ip),u.port

def validate_manifest(obj):
    topo=validate_topology(obj)
    for n in obj['members']:
        if not HOSTID.fullmatch(n['id']):raise ValueError('unsafe_member_id')
        if not isinstance(n['peer_dns_san'],str) or '.' not in n['peer_dns_san'] or any(c.isspace() for c in n['peer_dns_san']):raise ValueError('invalid_dns_san')
        strict_private_endpoint('https://'+n['advertise_ip']+':'+str(n['client_port']))
    return topo

def _status(row):
    if not isinstance(row,list) or len(row)!=1 or not isinstance(row[0],dict):raise ValueError('single_endpoint_status_required')
    ent=row[0];s=ent.get('Status',{})
    header=s.get('header',{}) if isinstance(s,dict) else {}
    for name,val in [('cluster_id',header.get('cluster_id')),('member_id',header.get('member_id')),('leader',s.get('leader')),('raft_term',header.get('raft_term'))]:
        if type(val) is not int or val<1:raise ValueError('invalid_status_'+name)
    if 'errors' in ent and ent['errors']:raise ValueError('endpoint_status_error')
    return header['cluster_id'],header['member_id'],s['leader'],header['raft_term']

def _members(data):
    if not isinstance(data,dict) or set(data.keys())-{'header','members'} or not isinstance(data.get('members'),list) or len(data['members'])!=3:raise ValueError('three_members_required')
    found={}
    for m in data['members']:
        if not isinstance(m,dict) or type(m.get('ID')) is not int or m['ID']<1 or m['ID'] in found:raise ValueError('invalid_member_id')
        if m.get('isLearner') is True or not isinstance(m.get('name'),str):raise ValueError('learner_or_missing_name')
        if not isinstance(m.get('peerURLs'),list) or not isinstance(m.get('clientURLs'),list):raise ValueError('missing_member_urls')
        if not m['peerURLs'] or not m['clientURLs'] or any(not isinstance(x,str) or not x.startswith('https://') for x in m['peerURLs']+m['clientURLs']):raise ValueError('member_urls_not_https')
        found[m['ID']]=m
    return found

def observation(*,deployment,host,endpoint,status,member_list,now=None):
    strict_private_endpoint(endpoint)
    if not HOSTID.fullmatch(host) or not HOSTID.fullmatch(deployment):raise ValueError('invalid_host_or_deployment')
    cid,mid,leader,term=_status(status)
    members=_members(member_list)
    if mid not in members or leader not in members or members[mid]['name']!=host:raise ValueError('status_membership_mismatch')
    if endpoint not in members[mid]['clientURLs']:raise ValueError('endpoint_not_advertised_by_member')
    return {'schema':SCHEMA,'deployment':deployment,'host':host,'endpoint':endpoint,
            'observed_at':int(now if now is not None else dt.datetime.now(dt.timezone.utc).timestamp()),
            'cluster_id':cid,'member_id':mid,'leader_id':leader,'raft_term':term,'members':member_list['members'],
            'mode':'etcdctl_endpoint_status_and_member_list_readonly','production':'BLOCKED','promotion_authorized':False,'fencing_executed':False}

def sign_claim(claim,key):
    if not isinstance(key,Ed25519PrivateKey):raise ValueError('ed25519_private_required')
    return {'claim':claim,'public_key_hex':pub_hex(key),'signature_hex':key.sign(canonical(claim)).hex()}

def verify_receipt(receipt,pin,now=None):
    if not isinstance(receipt,dict) or set(receipt) != {'claim','public_key_hex','signature_hex'}:raise ValueError('receipt_shape')
    try:
        raw=bytes.fromhex(receipt['public_key_hex']); sig=bytes.fromhex(receipt['signature_hex']); pub=Ed25519PublicKey.from_public_bytes(raw)
        if len(sig)!=64:raise ValueError('bad_signature_length')
    except (ValueError,TypeError):raise ValueError('invalid_signing_material')
    if key_pin(pub)!=pin:raise ValueError('signer_pin_mismatch')
    try:pub.verify(sig,canonical(receipt['claim']))
    except Exception:raise ValueError('bad_signature')
    c=receipt['claim']
    if not isinstance(c,dict) or set(c)!={'schema','deployment','host','endpoint','observed_at','cluster_id','member_id','leader_id','raft_term','members','mode','production','promotion_authorized','fencing_executed'}:
        raise ValueError('claim_shape')
    if c['schema']!=SCHEMA or c['mode']!='etcdctl_endpoint_status_and_member_list_readonly' or c['production']!='BLOCKED' or c['promotion_authorized'] is not False or c['fencing_executed'] is not False:raise ValueError('unsafe_claim')
    if not HOSTID.fullmatch(c['host']) or not HOSTID.fullmatch(c['deployment']):raise ValueError('invalid_identity')
    strict_private_endpoint(c['endpoint'])
    if type(c['observed_at']) is not int:raise ValueError('invalid_timestamp')
    delta=(now if now is not None else int(dt.datetime.now(dt.timezone.utc).timestamp()))-c['observed_at']
    if delta < -30 or delta > MAX_AGE:raise ValueError('stale_or_future_receipt')
    mid=c['member_id']; leader=c['leader_id']; cid=c['cluster_id']
    if not all(type(v) is int and v>0 for v in (mid,leader,cid,c['raft_term'])):raise ValueError('invalid_raft_header')
    members=_members({'members':c['members']})
    if mid not in members or leader not in members or members[mid]['name']!=c['host'] or c['endpoint'] not in members[mid]['clientURLs']:raise ValueError('invalid_membership_claim')
    return c

def evaluate(topology,receipts,pins,now=None):
    validate_manifest(topology)
    nodes={x['id']:x for x in topology['members']}
    if not isinstance(pins,dict) or set(pins)!=set(nodes) or any(not isinstance(v,str) or not re.fullmatch('[0-9a-f]{64}',v) for v in pins.values()):raise ValueError('three_pretrusted_signer_pins_required')
    if not isinstance(receipts,list) or len(receipts)!=3:raise ValueError('three_independent_observations_required')
    results={}
    for rec in receipts:
        if not isinstance(rec,dict) or not isinstance(rec.get('claim'),dict):raise ValueError('invalid_receipt')
        host=rec['claim'].get('host')
        if host not in pins or host in results:raise ValueError('unknown_or_duplicate_host')
        c=verify_receipt(rec,pins[host],now=now)
        if c['endpoint']!='https://'+nodes[host]['advertise_ip']+':'+str(nodes[host]['client_port']):raise ValueError('endpoint_topology_mismatch')
        results[host]=c
    if set(results)!=set(nodes):raise ValueError('missing_host')
    if len({r['deployment'] for r in results.values()})!=1 or len({r['cluster_id'] for r in results.values()})!=1:raise ValueError('deployment_or_cluster_mismatch')
    if len({r['leader_id'] for r in results.values()})!=1:raise ValueError('inconsistent_leader_observed')
    if len({r['member_id'] for r in results.values()})!=3:raise ValueError('duplicated_raft_identity')
    views=[{(m['ID'],m['name'],tuple(sorted(m['clientURLs'])),tuple(sorted(m['peerURLs']))) for m in r['members']} for r in results.values()]
    if not all(v==views[0] for v in views):raise ValueError('membership_views_disagree')
    for m in results[next(iter(results))]['members']:
        n=nodes.get(m['name'])
        if n is None or m['clientURLs']!=['https://'+n['advertise_ip']+':'+str(n['client_port'])] or m['peerURLs']!=['https://'+n['peer_dns_san']+':'+str(n['peer_port'])]:
            raise ValueError('member_urls_topology_mismatch')
    for host,r in results.items():
        m=next((m for m in r['members'] if m['ID']==r['member_id']),None)
        if m is None or m['name']!=host:raise ValueError('member_name_mismatch')
    return {'status':'SIGNED_READONLY_OBSERVATIONS_CONSISTENT','three_reports_verified':True,'voter_count_observed':3,
            'majority_required':2,'leader_id_agreed':True,'cluster_ids_agreed':True,
            'operator_supplied_pins_matched':True,'out_of_band_pin_provenance_verified':False,
            'independent_physical_hosts_proven':False,'live_quorum_proven':False,
            'disruption_test_executed':False,'read_only_observation':True,
            'external_fencing_executed':False,'promotion_authorized':False,'ha':'NOT_PROVEN','rpo':'NOT_PROVEN','production':'BLOCKED'}
