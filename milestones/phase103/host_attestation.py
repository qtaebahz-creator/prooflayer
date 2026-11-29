"""Phase103: signed recovery evidence handoff without inventing independent-host proof.

All operations are offline and do not call Docker, move snapshots, or delete data.
Signatures bind a previously verified Phase102 drill report to its challenge/plan,
while observer host names and physical independence remain untrusted assertions.
"""
from __future__ import annotations
import datetime as dt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from milestones.phase92 import restore as P
from milestones.phase95 import offhost as O
from milestones.phase97 import custody as C
from milestones.phase98 import attestation as A
from milestones.phase102 import drill as D

SCHEMA='prooflayer-phase103-signed-host-recovery-v1'
REPORT='prooflayer-phase103-host-recovery-verification-v1'

def policy():
 return dict(phase=103,independent_host='NOT_PROVEN',host_identity='NOT_PROVEN',
             independent_witness='NOT_PROVEN',storage_independence='NOT_PROVEN',
             encryption_at_rest='NOT_PROVEN',physical_host_loss_recovery='NOT_PROVEN',
             production_rto='NOT_PROVEN',production_rpo='NOT_PROVEN',
             external_fencing='NOT_PROVEN',dr_ready=False,production='BLOCKED',
             docker_called=False,automatic_cleanup=False)

def _timestamp():return dt.datetime.now(dt.timezone.utc).isoformat()
def _pin(request,pin):
 if not isinstance(pin,str) or not A.HEX.fullmatch(pin):raise ValueError('trusted_request_digest_required')
 if P.digest(C._file(request))!=pin:raise ValueError('request_digest_mismatch')

def _prior(workspace,plan,request,pin,media=None):
 _pin(request,pin)
 D.verify_report(workspace,plan,request,pin,media)
 w=C._file(__import__('pathlib').Path(workspace)/'phase102-host-drill-evidence.json')
 r=P.load(w)
 if (r.get('schema')!=D.SCHEMA or r.get('status')!=D.STATUS or r.get('production')!='BLOCKED' or
     r.get('second_host_independently_attested') is not False):
  raise ValueError('phase102_not_verified')
 return w,r

def attest(workspace,plan,request,pin,private_key,password,output,host_label,observation,media=None):
 w,r=_prior(workspace,plan,request,pin,media)
 if not isinstance(host_label,str) or not 3<=len(host_label.strip())<=120:raise ValueError('host_label_required')
 if not isinstance(observation,str) or not 3<=len(observation.strip())<=400:raise ValueError('observation_required')
 if not isinstance(password,str):raise ValueError('password_required')
 protected=[workspace, __import__('pathlib').Path(workspace).resolve()]
 if media is not None:protected.append(media)
 target=C._new(output,protected)
 key=serialization.load_pem_private_key(C._file(private_key).read_bytes(),password=password.encode())
 if not isinstance(key,Ed25519PrivateKey):raise ValueError('ed25519_private_required')
 public=key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
 payload={'schema':SCHEMA,'created_utc':_timestamp(),
          'phase102_report_sha256':P.digest(w),'phase102_plan_sha256':P.digest(C._file(plan)),
          'phase100_request_sha256':pin,'source_snapshot_sha256':r['snapshot_sha256'],
          'restored_cluster_id':r['restored_cluster_id'],
          'restored_value_sha256':r['restored_test_value_sha256'],
          'restore_to_verified_key_seconds':r['restore_to_verified_key_seconds'],
          'local_scoped_seconds':r['local_preflight_plus_restore_and_verification_seconds'],
          'host_label_operator_supplied':host_label.strip(),
          'host_observation_operator_supplied':observation.strip(),
          'public_key_fingerprint_sha256':A.public_fingerprint(public),
          'note':'Signature proves key control, NOT independent hardware or physical loss recovery.',
          **policy()}
 signed={'signed_payload':payload,'signature_ed25519_hex':key.sign(A.canonical(payload)).hex()}
 P._atomic_new(target,signed)
 return signed

def verify(workspace,plan,request,pin,attestation,public_key,trusted_fingerprint,media=None,output=None):
 w,r=_prior(workspace,plan,request,pin,media)
 if not isinstance(trusted_fingerprint,str) or not A.HEX.fullmatch(trusted_fingerprint):
  raise ValueError('out_of_band_fingerprint_required')
 public_bytes=C._file(public_key).read_bytes()
 fingerprint=A.public_fingerprint(public_bytes)
 if fingerprint!=trusted_fingerprint:raise ValueError('untrusted_witness_key')
 pub=serialization.load_pem_public_key(public_bytes)
 if not isinstance(pub,Ed25519PublicKey):raise ValueError('ed25519_public_required')
 data=P.load(C._file(attestation))
 if set(data)!={'signed_payload','signature_ed25519_hex'}:raise ValueError('signed_receipt_shape_invalid')
 payload=data['signed_payload'];signature=data['signature_ed25519_hex']
 if not isinstance(payload,dict) or payload.get('schema')!=SCHEMA or not isinstance(signature,str) or len(signature)!=128:
  raise ValueError('signed_receipt_invalid')
 try:pub.verify(bytes.fromhex(signature),A.canonical(payload))
 except (ValueError,InvalidSignature):raise ValueError('signature_invalid')
 expected={'phase102_report_sha256':P.digest(w),'phase102_plan_sha256':P.digest(C._file(plan)),
           'phase100_request_sha256':pin,'source_snapshot_sha256':r['snapshot_sha256'],
           'restored_cluster_id':r['restored_cluster_id'],
           'restored_value_sha256':r['restored_test_value_sha256'],
           'restore_to_verified_key_seconds':r['restore_to_verified_key_seconds'],
           'local_scoped_seconds':r['local_preflight_plus_restore_and_verification_seconds'],
           'public_key_fingerprint_sha256':fingerprint,**policy()}
 if any(payload.get(k)!=v for k,v in expected.items()):raise ValueError('signed_context_mismatch')
 for field in ('host_label_operator_supplied','host_observation_operator_supplied'):
  if not isinstance(payload.get(field),str) or len(payload[field].strip())<3:raise ValueError('host_claim_invalid')
 result={'schema':REPORT,'status':'SIGNED_PHASE102_RECOVERY_LINK_VERIFIED_HOST_INDEPENDENCE_NOT_PROVEN',
         'created_utc':_timestamp(),'signature_validated':True,
         'trusted_key_fingerprint_matched':True,
         'witness_public_key_fingerprint_sha256':fingerprint,
         'phase102_report_sha256':P.digest(w),'signed_receipt_sha256':P.digest(C._file(attestation)),
         'request_sha256':pin,'snapshot_sha256':r['snapshot_sha256'],
         'restored_cluster_id':r['restored_cluster_id'],
         'local_scoped_seconds':r['local_preflight_plus_restore_and_verification_seconds'],
         'restore_to_verified_key_seconds':r['restore_to_verified_key_seconds'],
         'host_claim_operator_supplied':payload['host_label_operator_supplied'],
         'gates':{'phase102_recovery_verified':'PASS','ed25519_signature':'PASS',
                  'trusted_witness_key_pin':'PASS','independent_host_identity':'NOT_PROVEN',
                  'independent_second_host_recovery':'NOT_PROVEN','independent_witness_identity':'NOT_PROVEN',
                  'encryption_at_rest':'NOT_PROVEN','physical_host_loss_recovery':'NOT_PROVEN',
                  'production_rto_rpo':'NOT_PROVEN','external_fencing_and_ha':'NOT_PROVEN'},
         'warning':'Local signed evidence does not establish hardware provenance or disaster recovery.',**policy()}
 result['seal_sha256']=O.seal(result)
 if output is not None:
  target=C._new(output,[workspace]+([media] if media is not None else []))
  P._atomic_new(target,result)
 return result

def verify_report(report,workspace,plan,request,pin,attestation,public_key,fingerprint,media=None):
 saved=P.load(C._file(report))
 fresh=verify(workspace,plan,request,pin,attestation,public_key,fingerprint,media)
 if (saved.get('seal_sha256')!=O.seal(saved) or
     {k:v for k,v in saved.items() if k not in ('created_utc','seal_sha256')}!={k:v for k,v in fresh.items() if k not in ('created_utc','seal_sha256')}):
  raise ValueError('phase103_report_changed')
 return {'status':'PHASE103_SIGNED_REPORT_REVERIFIED_INDEPENDENCE_NOT_PROVEN',**policy()}
