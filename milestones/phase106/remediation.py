"""Phase106: read-only evidence remediation inventory; never proves DR readiness.

All submitted files are SHA256 inventoried, but are not independently validated.
The prior Phase105 evidence chain is reverified against its original inputs.
"""
from __future__ import annotations
import datetime as dt
import hashlib
import pathlib
import re
from milestones.phase105 import consolidation as A
from milestones.phase92 import restore as P
from milestones.phase95 import offhost as O
from milestones.phase97 import custody as C

SCHEMA='prooflayer-phase106-remediation-register-v1'
STATUS='LOCAL_READINESS_REMEDIATION_REGISTERED_DR_BLOCKED'
REVERIFY='PHASE106_REGISTER_AND_PHASE105_CHAIN_REVERIFIED_DR_BLOCKED'
REQUIREMENTS={
 'independent_physical_host_identity':'Device identity independently validated by an authorized custodian and signed attestation; host-supplied names are insufficient.',
 'independent_physical_fault_domain':'Independent inventory and site/fault-domain evidence corroborated outside the original host.',
 'independent_witness_identity':'Witness identity, authority, independent public-key enrollment and revocation evidence.',
 'encrypted_snapshot_storage':'Encryption-at-rest configuration and protected-key custody attested independently; avoid plaintext snapshots.',
 'physical_source_host_loss_recovery':'Witnessed cold-source/isolated-source loss drill on a distinct host, with restored application verification.',
 'production_rto_target_met':'Approved RTO objective and bounded end-to-end outage timing from detection to restored service.',
 'production_rpo_target_met':'Approved RPO objective and trustworthy write/commit timestamps vs last recovered commit.',
 'external_fencing_and_multi_host_ha':'Independent failure-domain topology, quorum, fencing and partition test attestations.'
}
SHA_RE=re.compile(r'^[0-9a-f]{64}$')

def policy():
 return dict(independent_host='NOT_PROVEN',independent_fault_domain='NOT_PROVEN',
             independent_witness_identity='NOT_PROVEN',encryption_at_rest='NOT_PROVEN',
             physical_host_loss_recovery='NOT_PROVEN',production_rto='NOT_PROVEN',
             production_rpo='NOT_PROVEN',external_fencing_ha='NOT_PROVEN',
             dr_ready=False,production_ready=False,production='BLOCKED',
             docker_called=False,source_snapshot_modified=False,automatic_cleanup=False)

def _safe_file(path):
 p=pathlib.Path(path)
 if p.is_symlink() or not p.is_file() or p.stat().st_size>8*1024*1024 or p.stat().st_size==0:
  raise ValueError('evidence_file_missing_symlink_empty_or_oversize')
 return p

def _file_sha(path):
 p=_safe_file(path)
 h=hashlib.sha256()
 with p.open('rb') as f:
  for chunk in iter(lambda:f.read(1024*1024),b''):h.update(chunk)
 return h.hexdigest()

def _verify_baseline(report,pin,source_args):
 if not SHA_RE.fullmatch(pin or ''):raise ValueError('trusted_phase105_digest_required')
 if _file_sha(report)!=pin:raise ValueError('phase105_digest_mismatch')
 saved=P.load(C._file(report))
 if saved.get('schema')!=A.SCHEMA or saved.get('status')!=A.STATUS or saved.get('seal_sha256')!=O.seal(saved):
  raise ValueError('phase105_baseline_invalid')
 A.verify_report(report,**source_args)
 if saved.get('gates_pass')!=6 or saved.get('gates_not_proven')!=8:
  raise ValueError('phase105_unexpected_gates')
 return saved

def _validate_evidence(evidence):
 if not isinstance(evidence,dict):raise ValueError('evidence_map_required')
 if set(evidence)-set(REQUIREMENTS):raise ValueError('unknown_evidence_gate')
 found={}
 for gate,path in sorted(evidence.items()):
  if not isinstance(path,(str,pathlib.Path)):raise ValueError('invalid_evidence_path')
  file=_safe_file(path)
  # A source file digest is not a verification of the truth of its content.
  found[gate]={'sha256':_file_sha(file),'bytes':file.stat().st_size,
               'status':'SUBMITTED_UNVERIFIED','independent_validation':'NOT_PROVEN'}
 return found

def _core(report,baseline,evidence):
 return {'schema':SCHEMA,'status':STATUS,
  'source_phase105_sha256':_file_sha(report),
  'source_phase105_seal_sha256':baseline['seal_sha256'],
  'source_phase105_snapshot_sha256':baseline['snapshot_sha256'],
  'source_phase105_gates_pass':baseline['gates_pass'],
  'source_phase105_gates_not_proven':baseline['gates_not_proven'],
  'remediation':{k:{'requirement':description,
       'submission':('SUBMITTED_UNVERIFIED' if k in evidence else 'MISSING'),
       'validation':'NOT_PROVEN'} for k,description in REQUIREMENTS.items()},
  'submitted_evidence':evidence,
  'files_submitted':len(evidence),
  'gates_externally_proven':0,
  'outstanding_gates':list(REQUIREMENTS),
  'notice':'Evidence hashes prove byte consistency only; operator-supplied documents do not establish independent attestations. Production remains BLOCKED.',
  **policy()}

def assess(*,phase105_report,trusted_audit_sha256,evidence=None,output=None,**phase105_inputs):
 baseline=_verify_baseline(phase105_report,trusted_audit_sha256,phase105_inputs)
 checked=_validate_evidence(evidence or {})
 result={**_core(phase105_report,baseline,checked),
  'created_utc':dt.datetime.now(dt.timezone.utc).isoformat()}
 result['seal_sha256']=O.seal(result)
 if output is not None:
  protected=[phase105_inputs['original_workspace'],phase105_inputs['second_workspace']]
  if phase105_inputs.get('media_directory'):protected.append(phase105_inputs['media_directory'])
  target=C._new(output,protected)
  # Do not overwrite input, or place output inside a submitted evidence file.
  if pathlib.Path(target).resolve() in {pathlib.Path(x).resolve() for x in (evidence or {}).values()}:
   raise ValueError('output_is_evidence_input')
  P._atomic_new(target,result)
 return result

def verify_report(report,**kwargs):
 saved=P.load(C._file(report)); fresh=assess(**kwargs)
 if saved.get('schema')!=SCHEMA or saved.get('seal_sha256')!=O.seal(saved):
  raise ValueError('phase106_report_seal_invalid')
 volatile={'created_utc','seal_sha256'}
 if {k:v for k,v in saved.items() if k not in volatile}!={k:v for k,v in fresh.items() if k not in volatile}:
  raise ValueError('phase106_report_or_source_changed')
 return {'status':REVERIFY,**policy()}
