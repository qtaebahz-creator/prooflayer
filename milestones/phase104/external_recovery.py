"""Phase104: signed evidence from a fresh recovery drill, portable across hosts.

Cryptographic provenance of a recovery report is NOT hardware identity or
fault-domain independence. No Docker operations or snapshot transport here.
Never promotes DR, production, RTO/RPO, encryption, or independent host.
"""
from __future__ import annotations
import datetime as dt
import pathlib
import secrets
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from milestones.phase92 import restore as P
from milestones.phase95 import offhost as O
from milestones.phase97 import custody as C
from milestones.phase98 import attestation as A
from milestones.phase102 import drill as D
from milestones.phase103 import host_attestation as H

CHALLENGE='prooflayer-phase104-external-drill-challenge-v1'
ATTEST='prooflayer-phase104-signed-second-recovery-v1'
REPORT='prooflayer-phase104-second-recovery-verification-v1'

def utc():return dt.datetime.now(dt.timezone.utc).isoformat()
def policy():
 return {'independent_host':'NOT_PROVEN','independent_witness_identity':'NOT_PROVEN',
         'fault_domain_independence':'NOT_PROVEN','encryption_at_rest':'NOT_PROVEN',
         'physical_host_loss_recovery':'NOT_PROVEN','production_rto':'NOT_PROVEN',
         'production_rpo':'NOT_PROVEN','external_fencing_ha':'NOT_PROVEN',
         'dr_ready':False,'production':'BLOCKED','docker_called':False,
         'snapshot_uploaded':False,'automatic_cleanup':False}

def _pin(file,pin):
 if not isinstance(pin,str) or not A.HEX.fullmatch(pin):raise ValueError('out_of_band_sha256_required')
 if P.digest(C._file(file))!=pin:raise ValueError('pinned_file_digest_mismatch')

def _challenge(path):
 c=P.load(C._file(path))
 if (c.get('schema')!=CHALLENGE or c.get('status')!='SECOND_RECOVERY_CHALLENGE_CREATED' or
     c.get('seal_sha256')!=O.seal(c) or not isinstance(c.get('nonce'),str) or
     len(c['nonce'])!=64 or not all(t in '0123456789abcdef' for t in c['nonce']) or
     c.get('production')!='BLOCKED' or c.get('independent_host')!='NOT_PROVEN'):
  raise ValueError('challenge_invalid')
 return c

def prepare(original_workspace,plan,request,request_pin,original_attestation,original_public,original_fingerprint,original_report,output,media=None):
 _pin(request,request_pin)
 H.verify_report(original_report,original_workspace,plan,request,request_pin,original_attestation,original_public,original_fingerprint,media)
 original=P.load(C._file(original_workspace/'phase102-host-drill-evidence.json' if isinstance(original_workspace,pathlib.Path) else pathlib.Path(original_workspace)/'phase102-host-drill-evidence.json'))
 destination=C._new(output,[original_workspace]+([media] if media is not None else []))
 challenge={'schema':CHALLENGE,'status':'SECOND_RECOVERY_CHALLENGE_CREATED','created_utc':utc(),
            'nonce':secrets.token_hex(32),'phase100_request_sha256':request_pin,
            'phase102_plan_sha256':P.digest(C._file(plan)),
            'phase103_original_verification_sha256':P.digest(C._file(original_report)),
            'phase103_original_signed_receipt_sha256':P.digest(C._file(original_attestation)),
            'original_witness_fingerprint_sha256':original_fingerprint,
            'original_phase102_recovery_sha256':P.digest(C._file(pathlib.Path(original_workspace)/'phase102-host-drill-evidence.json')),
            'snapshot_sha256':original['snapshot_sha256'],
            'source_cluster_id':original['source_cluster_id'],
            'original_restored_cluster_id':original['restored_cluster_id'],
            'notice':'Carry challenge over a trusted channel. A new physical host is NOT established by a name or signature.',
            **policy()}
 challenge['seal_sha256']=O.seal(challenge)
 P._atomic_new(destination,challenge)
 return challenge

def inspect(challenge,request,request_pin,plan):
 _pin(request,request_pin)
 c=_challenge(challenge)
 p=D.plan_verify(plan,request,request_pin)
 expected={'phase100_request_sha256':request_pin,'phase102_plan_sha256':P.digest(C._file(plan)),
           'snapshot_sha256':p['snapshot_sha256']}
 if any(c.get(k)!=v for k,v in expected.items()):raise ValueError('challenge_context_mismatch')
 return c

def _second_report(workspace,plan,request,request_pin,media=None):
 D.verify_report(workspace,plan,request,request_pin,media)
 file=C._file(pathlib.Path(workspace)/'phase102-host-drill-evidence.json')
 r=P.load(file)
 return file,r

def _context(challenge,plan,request,request_pin,workspace,media=None):
 c=inspect(challenge,request,request_pin,plan)
 report,r=_second_report(workspace,plan,request,request_pin,media)
 if (r['snapshot_sha256']!=c['snapshot_sha256'] or
     r['source_cluster_id']!=c['source_cluster_id'] or
     r['restored_cluster_id'] in (c['source_cluster_id'],c['original_restored_cluster_id'])):
  raise ValueError('second_recovery_context_mismatch')
 return c,report,r

def sign(challenge,plan,request,request_pin,workspace,private_key,password,output,observer_label,observation,media=None):
 c,rp,r=_context(challenge,plan,request,request_pin,workspace,media)
 if not isinstance(observer_label,str) or not 3<=len(observer_label.strip())<=120:raise ValueError('observer_label_required')
 if not isinstance(observation,str) or not 8<=len(observation.strip())<=400:raise ValueError('observer_observation_required')
 dest=C._new(output,[workspace]+([media] if media is not None else []))
 if not isinstance(password,str):raise ValueError('private_key_passphrase_required')
 key=serialization.load_pem_private_key(C._file(private_key).read_bytes(),password=password.encode())
 if not isinstance(key,Ed25519PrivateKey):raise ValueError('ed25519_private_key_required')
 public=key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
 fp=A.public_fingerprint(public)
 if fp==c['original_witness_fingerprint_sha256']:raise ValueError('distinct_witness_key_required')
 body={'schema':ATTEST,'created_utc':utc(),'challenge_sha256':P.digest(C._file(challenge)),
       'challenge_nonce':c['nonce'],'phase100_request_sha256':request_pin,
       'phase102_plan_sha256':P.digest(C._file(plan)),
       'original_phase103_verification_sha256':c['phase103_original_verification_sha256'],
       'second_phase102_report_sha256':P.digest(rp),'snapshot_sha256':r['snapshot_sha256'],
       'source_cluster_id':r['source_cluster_id'],'second_restored_cluster_id':r['restored_cluster_id'],
       'second_restored_test_sha256':r['restored_test_value_sha256'],
       'second_restore_seconds':r['restore_to_verified_key_seconds'],
       'public_key_fingerprint_sha256':fp,'observer_label_operator_supplied':observer_label.strip(),
       'observer_observation_operator_supplied':observation.strip(),
       'notice':'Signature verifies possession of distinct key, not physical host attestation.',**policy()}
 obj={'signed_payload':body,'signature_ed25519_hex':key.sign(A.canonical(body)).hex()}
 P._atomic_new(dest,obj)
 return obj

def verify(challenge,plan,request,request_pin,workspace,attestation,public_key,fingerprint,media=None,output=None):
 c,rp,r=_context(challenge,plan,request,request_pin,workspace,media)
 if not isinstance(fingerprint,str) or not A.HEX.fullmatch(fingerprint):raise ValueError('out_of_band_fingerprint_required')
 public=C._file(public_key).read_bytes()
 actual=A.public_fingerprint(public)
 if actual!=fingerprint:raise ValueError('untrusted_second_witness_key')
 if actual==c['original_witness_fingerprint_sha256']:raise ValueError('distinct_witness_key_required')
 key=serialization.load_pem_public_key(public)
 if not isinstance(key,Ed25519PublicKey):raise ValueError('ed25519_public_key_required')
 obj=P.load(C._file(attestation))
 if not isinstance(obj,dict) or set(obj)!={'signed_payload','signature_ed25519_hex'}:raise ValueError('signature_shape_invalid')
 body=obj['signed_payload'];sig=obj['signature_ed25519_hex']
 if not isinstance(body,dict) or body.get('schema')!=ATTEST or not isinstance(sig,str) or len(sig)!=128:
  raise ValueError('attestation_format_invalid')
 try:key.verify(bytes.fromhex(sig),A.canonical(body))
 except (ValueError,InvalidSignature):raise ValueError('second_signature_invalid')
 expected={'challenge_sha256':P.digest(C._file(challenge)),'challenge_nonce':c['nonce'],
           'phase100_request_sha256':request_pin,'phase102_plan_sha256':P.digest(C._file(plan)),
           'original_phase103_verification_sha256':c['phase103_original_verification_sha256'],
           'second_phase102_report_sha256':P.digest(rp),'snapshot_sha256':r['snapshot_sha256'],
           'source_cluster_id':r['source_cluster_id'],'second_restored_cluster_id':r['restored_cluster_id'],
           'second_restored_test_sha256':r['restored_test_value_sha256'],
           'second_restore_seconds':r['restore_to_verified_key_seconds'],
           'public_key_fingerprint_sha256':actual,**policy()}
 if any(body.get(k)!=v for k,v in expected.items()):raise ValueError('signed_second_context_invalid')
 if (not isinstance(body.get('observer_label_operator_supplied'),str) or len(body['observer_label_operator_supplied'])<3 or
     not isinstance(body.get('observer_observation_operator_supplied'),str) or len(body['observer_observation_operator_supplied'])<8):
  raise ValueError('observer_claims_invalid')
 report={'schema':REPORT,'status':'SECOND_RECOVERY_SIGNATURE_AND_CONTEXT_VERIFIED_HOST_NOT_ATTESTED',
         'created_utc':utc(),'signature_validated':True,'distinct_public_key_from_source':True,
         'second_witness_fingerprint_sha256':actual,'challenge_sha256':expected['challenge_sha256'],
         'original_phase103_verification_sha256':c['phase103_original_verification_sha256'],
         'second_phase102_report_sha256':P.digest(rp),'second_signed_receipt_sha256':P.digest(C._file(attestation)),
         'snapshot_sha256':r['snapshot_sha256'],'source_cluster_id':r['source_cluster_id'],
         'original_restored_cluster_id':c['original_restored_cluster_id'],
         'second_restored_cluster_id':r['restored_cluster_id'],
         'second_restore_seconds':r['restore_to_verified_key_seconds'],
         'gates':{'fresh_challenge_bound':'PASS','second_recovery_report_reverified':'PASS',
                  'distinct_ed25519_key_signature':'PASS','snapshot_integrity':'PASS',
                  'host_identity_independently_attested':'NOT_PROVEN',
                  'separate_physical_fault_domain':'NOT_PROVEN','physical_host_loss_recovery':'NOT_PROVEN',
                  'encryption_at_rest':'NOT_PROVEN','production_rto_rpo':'NOT_PROVEN'},
         'notice':'Self-reported host and distinct key cannot prove physical device separation.',**policy()}
 report['seal_sha256']=O.seal(report)
 if output is not None:
  dest=C._new(output,[workspace]+([media] if media is not None else []))
  P._atomic_new(dest,report)
 return report

def verify_report(report,challenge,plan,request,request_pin,workspace,attestation,public_key,fingerprint,media=None):
 saved=P.load(C._file(report))
 fresh=verify(challenge,plan,request,request_pin,workspace,attestation,public_key,fingerprint,media)
 if saved.get('seal_sha256')!=O.seal(saved) or {k:v for k,v in saved.items() if k not in ('created_utc','seal_sha256')}!={k:v for k,v in fresh.items() if k not in ('created_utc','seal_sha256')}:
  raise ValueError('phase104_report_changed')
 return {'status':'PHASE104_OFFLINE_REPORT_REVERIFIED_INDEPENDENCE_NOT_PROVEN',**policy()}
