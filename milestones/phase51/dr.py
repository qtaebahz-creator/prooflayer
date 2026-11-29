"""ProofLayer Phase51: fail-closed local encrypted archive recovery helpers.

This is a single-host disposable recovery rehearsal, *not* HA or off-site DR.
"""
from __future__ import annotations
import hashlib, os, re, secrets
from pathlib import Path
from milestones.phase50.crypto import verify_archive

SHA256 = re.compile(r"[0-9a-f]{64}\Z")
PREFIX = 'prooflayer-phase50-disposable-'
SUFFIX = '.p50enc'

def external_file(value: str, project_root: Path, *, archive: bool = False) -> Path:
    path=Path(value).absolute()
    if path.is_symlink() or not path.is_file():
        raise ValueError('missing or linked external file')
    resolved=path.resolve(strict=True)
    if resolved.is_relative_to(project_root.resolve()):
        raise ValueError('external file cannot be inside project')
    if archive and not (path.name.startswith(PREFIX) and path.name.endswith(SUFFIX)):
        raise ValueError('archive must use Phase50 disposable fixture naming')
    return resolved

def external_dir(value: str, project_root: Path) -> Path:
    path=Path(value).absolute()
    if path.is_symlink() or not path.is_dir():
        raise ValueError('existing external recovery directory required')
    resolved=path.resolve(strict=True)
    if resolved.is_relative_to(project_root.resolve()):
        raise ValueError('recovery directory cannot be within project')
    return resolved

def sha256_file(path: Path) -> str:
    h=hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda:stream.read(1024*1024), b''):
            h.update(block)
    return h.hexdigest()

def verify_expected(path: Path, expected: str, key: bytes) -> dict:
    if not SHA256.fullmatch(expected):
        raise ValueError('expected SHA256 must be 64 lowercase hexadecimal digits')
    actual=sha256_file(path)
    if not secrets.compare_digest(actual,expected):
        raise ValueError('backup SHA256 does not match independent Phase50 evidence')
    meta=verify_archive(path,key)
    if meta['context'] != 'prooflayer-phase50-disposable-pg-dump':
        raise ValueError('archive context is not Phase50 disposable PostgreSQL fixture')
    if meta['plaintext_bytes'] < 64:
        raise ValueError('archive has implausibly short plaintext')
    return meta

def verified_recovery_copy(source: Path, destination: Path, key:bytes, expected:str) -> tuple[Path,dict]:
    if source.parent.resolve()==destination.resolve():
        raise ValueError('recovery directory must differ from original backup directory')
    meta=verify_expected(source,expected,key)
    name='prooflayer-phase51-recovery-'+secrets.token_hex(10)+'.p50enc'
    target=destination/name
    tmp=destination/('.'+name+'.partial')
    # Exclusive write and fsync; pre-existing destination will never be overwritten.
    try:
        with source.open('rb') as incoming, tmp.open('xb') as outgoing:
            for block in iter(lambda:incoming.read(1024*1024),b''):
                outgoing.write(block)
            outgoing.flush();os.fsync(outgoing.fileno())
        if sha256_file(tmp)!=expected:raise ValueError('recovery copy changed during transfer')
        if verify_archive(tmp,key)['plaintext_sha256']!=meta['plaintext_sha256']:
            raise ValueError('recovery copy authentication failed')
        tmp.rename(target)
        return target,meta
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
