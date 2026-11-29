"""Phase56 laboratory contract. Strictly synthetic / disposable; NOT multi-host HA."""
from __future__ import annotations
import re

ETCD_IMAGE = 'prooflayer-etcd:patched-v2'
ETCD_EXPECTED_IMAGE_ID = 'sha256:cc114d435d1909a5c17503345718b023031fd6bd8c876d6d3b4f3ca7cfcfb55d'
PG_IMAGE = 'prooflayer-patroni:patched-v2'

def validate_acks(disposable: bool, scan: bool, failover: bool, wipe: bool) -> None:
    if not all((disposable, scan, failover, wipe)):
        raise ValueError('Phase56 requires four explicit lab acknowledgements')

def project_name(token: str) -> str:
    if not re.fullmatch(r'[0-9a-f]{16}', token):
        raise ValueError('invalid ephemeral token')
    return 'prooflayer-p56-' + token

def validate_roles(states: dict[str,str]) -> tuple[str,str]:
    if set(states) != {'pg1','pg2'}:
        raise ValueError('both Patroni members required')
    leaders = [k for k,v in states.items() if v in ('leader','primary','master')]
    replicas = [k for k,v in states.items() if v in ('replica','standby')]
    if len(leaders)!=1 or len(replicas)!=1:
        raise RuntimeError('single-primary and one replica invariant violated')
    return leaders[0],replicas[0]

def ensure_tenant_rows(rows: str, tenant: str) -> None:
    expected={'A':'contract-a', 'B':'contract-b'}[tenant]
    if rows.strip() != expected:
        raise RuntimeError('tenant RLS violation or missing data for '+tenant)
