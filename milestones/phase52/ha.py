"""Phase52 disposable, manual PostgreSQL failover guardrails.

This is not automated HA or consensus/fencing across separate hosts.
"""
from __future__ import annotations
import re

PINNED_POSTGRES_IMAGE_ID = 'sha256:7c77a996c6d13987121df9627e4da443097f7a09e67ab1b73d30f1e46e41789d'
IMAGE = 'prooflayer-phase32-postgres:patched'


def validate_image_identity(found: str) -> None:
    if not re.fullmatch(r'sha256:[a-f0-9]{64}',found):
        raise ValueError('invalid Docker image identity')
    if found != PINNED_POSTGRES_IMAGE_ID:
        raise ValueError('patched PostgreSQL image identity changed; refusing HA drill')


def validate_acknowledgements(disposable: bool, local_scan: bool, fence: bool) -> None:
    if not (disposable and local_scan and fence):
        raise ValueError('all three acknowledgements are required for destructive disposable HA drill')


def require_fenced_primary(inspect: dict, expected_name: str) -> None:
    if inspect.get('Name') != '/' + expected_name:
        raise RuntimeError('primary identity mismatch; promotion refused')
    state=inspect.get('State')
    if not isinstance(state,dict) or state.get('Running') is not False:
        raise RuntimeError('unfenced primary still running; promotion refused to prevent split-brain')
    if state.get('Restarting') is True:
        raise RuntimeError('primary is restarting; promotion refused')
    policy=inspect.get('HostConfig',{}).get('RestartPolicy',{}).get('Name','')
    if policy not in ('no',''):
        raise RuntimeError('primary has a restart policy; cannot prove fencing')


def validate_recovery_state(primary: str, standby: str) -> None:
    if primary!='f' or standby!='t':
        raise RuntimeError('expected one primary and one standby before fencing')


def validate_promoted_state(value: str) -> None:
    if value!='f':
        raise RuntimeError('promotion did not produce a writable primary')


def observed_rpo(last_acknowledged_marker: str, observed_marker: str) -> str:
    if last_acknowledged_marker!=observed_marker:
        raise RuntimeError('acknowledged marker missing on standby; failover blocked')
    return 'no_loss_for_preverified_marker_only'
