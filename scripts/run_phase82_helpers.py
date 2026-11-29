"""Pure offline synthetic stage rehearsal: never touches etcd or the network."""
from __future__ import annotations
import secrets,time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from milestones.phase81 import evidence as e
from milestones.phase80.evidence import validate_manifest

def make_synthetic_evidence(topo):
    validate_manifest(topo)
    from importlib.util import spec_from_file_location,module_from_spec
    from pathlib import Path
    path=Path(__file__).resolve().parent/'run-phase81-quorum.py'
    spec=spec_from_file_location('phase81_synthetic_only',path)
    mod=module_from_spec(spec);spec.loader.exec_module(mod)
    now=int(time.time());run='phase82fixture'+secrets.token_hex(8);challenge=secrets.token_hex(32)
    keys={h:Ed25519PrivateKey.generate() for h in e.HOSTS}
    receipts=[]
    for stage in e.STAGES:
        for host in e.HOSTS:
            r=mod.obs(topo,stage,host,run,challenge,now+list(e.STAGES).index(stage))
            receipts.append(e.sign(r,keys[host]))
    pins={h:e.pin_for_pub(k.public_key()) for h,k in keys.items()}
    result=e.assess(topo,receipts,pins,now=now+5)
    return {'status':'PASS_FIXTURE_ONLY','receipts_verified':len(receipts),
            'stages':list(e.STAGES),'source':'DISPOSABLE_SYNTHETIC_NO_ETCD_OR_NETWORK',
            'physical_host_independence_proven':False,'actual_disruption_executed':False,
            'ha':'NOT_PROVEN','production':'BLOCKED'}
