"""Phase100 offline challenge/observer signature and conservative recovery gates.

Independent observer receipt = a signed claim of observation, not remote host,
TPM, encryption, external custody, physical host loss, RTO or RPO proof.
Source, snapshot and prior recovery are read-only; no Docker/network/deletion.
No evidence bytes are copied into reports. Private keys never included.
"""
from __future__ import annotations
import datetime as dt
import pathlib
import secrets
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature
from milestones.phase92 import restore as P
from milestones.phase95 import offhost as O
from milestones.phase96 import offhost_evidence as M
from milestones.phase97 import custody as C
from milestones.phase98 import attestation as A
from milestones.phase99 import enrollment as E

CHALLENGE='prooflayer-phase100-external-evidence-request-v1'
OBSERVATION='prooflayer-phase100-observer-receipt-v1'
REPORT='prooflayer-phase100-independent-recovery-gates-v1'
STATUS='OBSERVER_SIGNATURE_VALIDATED_INDEPENDENCE_NOT_PROVEN'

def _timestamp():return dt.datetime.now(dt.timezone.utc).isoformat()
def _digest(p):return P.digest(C._file(p))
def _load(path,schema):
 d=P.load(C._file(path))
 if d.get('schema')!=schema or d.get('seal_sha256')!=O.seal(d):raise ValueError('record_tampered_or_invalid')
 return d

def _verified_source(report, media, challenge, receipt, attestation, public_key,
                     enrollment, registry_pin, phase98_report, recovery_workspace):
 E.verify_report(report,media,challenge,receipt,attestation,public_key,enrollment,
                 registry_pin,phase98_report,recovery_workspace)
 r=_load(report,E.REPORT)
 if (r.get('status')!='LOCAL_ENROLLMENT_AND_SIGNATURE_VERIFIED_DR_BLOCKED' or
     r.get('production')!='BLOCKED' or r.get('dr_ready') is not False or
     r.get('storage_independence')!='NOT_PROVEN'):
  raise ValueError('source_phase99_not_fail_closed')
 return r

def _request(path):
 d=_load(path,CHALLENGE)
 if (d.get('status')!='EXTERNAL_EVIDENCE_REQUEST_CREATED' or
     not A.HEX.fullmatch(d.get('request_nonce','')) or
     not A.HEX.fullmatch(d.get('snapshot_sha256','')) or
     d.get('production')!='BLOCKED' or d.get('independence')!='NOT_PROVEN'):
  raise ValueError('request_invalid')
 return d

def prepare(report,media,challenge,receipt,attestation,public_key,enrollment,registry_pin,
            output,phase98_report=None,recovery_workspace=None):
 r=_verified_source(report,media,challenge,receipt,attestation,public_key,enrollment,
                    registry_pin,phase98_report,recovery_workspace)
 d,m=C.portable_verify(media)
 if m['snapshot_sha256']!=r['snapshot_sha256']:raise ValueError('source_snapshot_mismatch')
 target=C._new(output,[d])
 request={'schema':CHALLENGE,'status':'EXTERNAL_EVIDENCE_REQUEST_CREATED',
          'created_utc':_timestamp(),'request_nonce':secrets.token_hex(32),
          'phase99_report_sha256':_digest(report),
          'snapshot_sha256':r['snapshot_sha256'],
          'source_media_manifest_sha256':_digest(d/'phase96-media-manifest.json'),
          'independence':'NOT_PROVEN','production':'BLOCKED',
          'note':'Separate host and custody assertions require external evidence; a signature alone is not proof.'}
 request['seal_sha256']=O.seal(request)
 P._atomic_new(target,request)
 return request

def inspect(media,request):
 d,m=C.portable_verify(media);q=_request(request)
 if m['snapshot_sha256']!=q['snapshot_sha256'] or _digest(d/'phase96-media-manifest.json')!=q['source_media_manifest_sha256']:
  raise ValueError('request_snapshot_mismatch')
 return {'status':'PORTABLE_REQUEST_SNAPSHOT_SHA256_VERIFIED_NO_HOST_CLAIM',
         'snapshot_sha256':q['snapshot_sha256'],'production':'BLOCKED'}

def observe(media,request,private_key,password,output,observer_label,host_observation,
            custody_observation,encryption_evidence=None,recovery_evidence=None,
            rto_seconds=None,rpo_seconds=None):
 d,m=C.portable_verify(media);q=_request(request)
 inspect(media,request)
 for name,val,limit in [('observer_label',observer_label,100),('host_observation',host_observation,300),
                        ('custody_observation',custody_observation,300)]:
  if not isinstance(val,str) or not 3<=len(val.strip())<=limit:raise ValueError(name+'_required')
 for name,value in [('rto',rto_seconds),('rpo',rpo_seconds)]:
  if value is not None and (isinstance(value,bool) or not isinstance(value,(int,float)) or not 0<=value<=86400):
   raise ValueError(name+'_invalid')
 protected=[d]
 target=C._new(output,protected)
 key=serialization.load_pem_private_key(C._file(private_key).read_bytes(),password=password.encode())
 if not isinstance(key,Ed25519PrivateKey):raise ValueError('ed25519_key_required')
 public=key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
 ev={}
 for name,path in [('encryption',encryption_evidence),('recovery',recovery_evidence)]:
  ev[name]={'submitted':path is not None,'sha256':_digest(path) if path is not None else None,
            'verification':'UNVERIFIED_OPERATOR_SUPPLIED'}
 body={'schema':OBSERVATION,'created_utc':_timestamp(),
       'request_nonce':q['request_nonce'],'request_sha256':_digest(request),
       'phase99_report_sha256':q['phase99_report_sha256'],
       'snapshot_sha256':q['snapshot_sha256'],
       'media_manifest_sha256':q['source_media_manifest_sha256'],
       'observer_label_operator_supplied':observer_label.strip(),
       'host_observation_operator_supplied':host_observation.strip(),
       'custody_observation_operator_supplied':custody_observation.strip(),
       'evidence_hashes':ev,'rto_seconds_operator_supplied':rto_seconds,
       'rpo_seconds_operator_supplied':rpo_seconds,
       'public_key_fingerprint_sha256':A.public_fingerprint(public),
       'witness_independence':'NOT_PROVEN','physical_host_identity':'NOT_PROVEN',
       'encryption':'NOT_PROVEN','recovery_after_host_loss':'NOT_PROVEN','production':'BLOCKED'}
 obj={'signed_payload':body,'signature_ed25519_hex':key.sign(A.canonical(body)).hex()}
 P._atomic_new(target,obj)
 return obj

def _verified_observation(media,request,observation,observer_public_key,observer_fingerprint):
 inspect(media,request);q=_request(request)
 if not isinstance(observer_fingerprint,str) or not A.HEX.fullmatch(observer_fingerprint):
  raise ValueError('trusted_observer_fingerprint_required')
 keyraw=C._file(observer_public_key).read_bytes()
 if A.public_fingerprint(keyraw)!=observer_fingerprint:raise ValueError('observer_public_key_untrusted')
 key=serialization.load_pem_public_key(keyraw)
 if not isinstance(key,Ed25519PublicKey):raise ValueError('ed25519_public_key_required')
 obj=P.load(C._file(observation))
 if not isinstance(obj,dict) or set(obj)!={'signed_payload','signature_ed25519_hex'}:
  raise ValueError('observer_receipt_shape_invalid')
 body=obj['signed_payload'];sig=obj['signature_ed25519_hex']
 if not isinstance(body,dict) or body.get('schema')!=OBSERVATION or not isinstance(sig,str) or len(sig)!=128:
  raise ValueError('observer_receipt_invalid')
 try:key.verify(bytes.fromhex(sig),A.canonical(body))
 except (ValueError,InvalidSignature):raise ValueError('observer_signature_invalid')
 expected={'request_nonce':q['request_nonce'],'request_sha256':_digest(request),
           'phase99_report_sha256':q['phase99_report_sha256'],
           'snapshot_sha256':q['snapshot_sha256'],
           'media_manifest_sha256':q['source_media_manifest_sha256'],
           'public_key_fingerprint_sha256':observer_fingerprint,
           'witness_independence':'NOT_PROVEN','physical_host_identity':'NOT_PROVEN',
           'encryption':'NOT_PROVEN','recovery_after_host_loss':'NOT_PROVEN','production':'BLOCKED'}
 if any(body.get(k)!=v for k,v in expected.items()):raise ValueError('observer_context_mismatch')
 ev=body.get('evidence_hashes')
 if not isinstance(ev,dict) or set(ev)!={'encryption','recovery'}:raise ValueError('evidence_list_invalid')
 for k,v in ev.items():
  if not isinstance(v,dict) or v.get('verification')!='UNVERIFIED_OPERATOR_SUPPLIED' or not isinstance(v.get('submitted'),bool):
   raise ValueError('evidence_claim_invalid')
  if (not v['submitted'] and v.get('sha256') is not None) or (v['submitted'] and (not isinstance(v.get('sha256'),str) or not A.HEX.fullmatch(v['sha256']))):
   raise ValueError('evidence_digest_invalid')
 for k in ('rto_seconds_operator_supplied','rpo_seconds_operator_supplied'):
  v=body.get(k)
  if v is not None and (isinstance(v,bool) or not isinstance(v,(int,float)) or not 0<=v<=86400):raise ValueError('timing_claim_invalid')
 return body

def assess(report,media,challenge,receipt,attestation,public_key,enrollment,registry_pin,
           request,observation,observer_public_key,observer_fingerprint,output=None,
           phase98_report=None,recovery_workspace=None):
 original=_verified_source(report,media,challenge,receipt,attestation,public_key,enrollment,
                           registry_pin,phase98_report,recovery_workspace)
 q=_request(request)
 if q['phase99_report_sha256']!=_digest(report) or q['snapshot_sha256']!=original['snapshot_sha256']:
  raise ValueError('phase99_request_mismatch')
 body=_verified_observation(media,request,observation,observer_public_key,observer_fingerprint)
 gates={
  'phase99_evidence_chain':'PASS',
  'snapshot_portable_readback':'PASS',
  'observer_ed25519_signature':'PASS',
  'observer_key_fingerprint_pinned':'PASS',
  'independent_host_identity':'NOT_PROVEN',
  'independent_storage_fault_domain':'NOT_PROVEN',
  'encrypted_storage_proof':'NOT_PROVEN',
  'independent_witness_identity':'NOT_PROVEN',
  'physical_host_loss_restore':'NOT_PROVEN',
  'measured_rto_rpo':'NOT_PROVEN',
  'external_fencing_and_ha':'NOT_PROVEN'}
 r={'schema':REPORT,'created_utc':_timestamp(),'status':STATUS,
    'phase99_report_sha256':_digest(report),'request_sha256':_digest(request),
    'observer_receipt_sha256':_digest(observation),
    'observer_public_key_sha256':_digest(observer_public_key),
    'observer_fingerprint_sha256':observer_fingerprint,
    'snapshot_sha256':original['snapshot_sha256'],
    'operator_evidence_claims':body['evidence_hashes'],
    'operator_rto_seconds':body.get('rto_seconds_operator_supplied'),
    'operator_rpo_seconds':body.get('rpo_seconds_operator_supplied'),
    'gates':gates,'independent_host':'NOT_PROVEN','storage_independence':'NOT_PROVEN',
    'encryption_at_rest':'NOT_PROVEN','physical_host_loss_recovery':'NOT_PROVEN',
    'ha':'NOT_PROVEN','rto':'NOT_PROVEN','rpo':'NOT_PROVEN',
    'dr_ready':False,'production':'BLOCKED','production_ready':False,
    'docker_called':False,'snapshot_modified':False,'deletion_performed':False,
    'notice':'Offline cryptographic readback; reported host/custody/timing facts are not independently verified.'}
 r['seal_sha256']=O.seal(r)
 if output is not None:P._atomic_new(C._new(output,[M._path(media)]),r)
 return r

def verify_report(saved,report,media,challenge,receipt,attestation,public_key,enrollment,registry_pin,
                  request,observation,observer_public_key,observer_fingerprint,
                  phase98_report=None,recovery_workspace=None):
 r=_load(saved,REPORT)
 fresh=assess(report,media,challenge,receipt,attestation,public_key,enrollment,registry_pin,
              request,observation,observer_public_key,observer_fingerprint,
              phase98_report=phase98_report,recovery_workspace=recovery_workspace)
 for k,v in fresh.items():
  if k in ('created_utc','seal_sha256'):continue
  if r.get(k)!=v:raise ValueError('phase100_report_evidence_mismatch_'+k)
 return {'status':'PHASE100_REPORT_REVERIFIED_EXTERNAL_DR_NOT_PROVEN','dr_ready':False,'production':'BLOCKED'}

def policy():
 return {'phase':100,'status':'OFFLINE_POLICY_VALIDATED_NO_DOCKER','independent_host':'NOT_PROVEN',
         'storage_independence':'NOT_PROVEN','dr_ready':False,'production':'BLOCKED'}
