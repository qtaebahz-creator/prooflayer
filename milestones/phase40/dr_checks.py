"""Phase40 validation helpers, no production assumptions."""
from __future__ import annotations
import hashlib
from pathlib import Path
import re


def verify_archive(path):
    path=Path(path)
    if not path.is_file() or path.stat().st_size<200:
        raise ValueError('missing/short external archive')
    with path.open('rb') as f:
        if f.read(5)!=b'PGDMP':
            raise ValueError('not a PostgreSQL custom-format archive')
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_integrity(content,expected_digest):
    return (isinstance(content,bytes) and isinstance(expected_digest,str)
            and re.fullmatch(r'[0-9a-f]{64}',expected_digest) is not None
            and hashlib.sha256(content).hexdigest()==expected_digest)


def evaluate_rpo_rto(container_seconds,restore_seconds,archive_digest):
    """Record observations; DO NOT assert a production RPO/RTO SLO.

    A snapshot equality check supports zero loss relative to the *snapshot*,
    not zero RPO for any later writes or a real disaster.
    """
    if not isinstance(container_seconds,(int,float)) or container_seconds<0:
        raise ValueError('invalid recovery measurement')
    if not isinstance(restore_seconds,(int,float)) or restore_seconds<0:
        raise ValueError('invalid restore measurement')
    if re.fullmatch(r'[0-9a-f]{64}',archive_digest) is None:
        raise ValueError('invalid archive checksum')
    return {'container_recovery_seconds':round(container_seconds,3),
            'scratch_restore_seconds':round(restore_seconds,3),
            'snapshot_integrity':'PASS','production_rpo_rto':'NOT_ESTABLISHED'}
