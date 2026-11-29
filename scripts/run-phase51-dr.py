#!/usr/bin/env python3
"""Phase51 local, disposable PostgreSQL disaster-recovery drill.

Requires an independently recorded SHA256 of the Phase50 *synthetic* archive.
Never touches a source Docker volume or an existing user PostgreSQL instance.
No ports, no networking, no destructive operations outside containers/volumes
created and named randomly by this run. The encrypted recovery copy is retained.
"""
from __future__ import annotations
import argparse, datetime as dt, hashlib, io, json, os, re, secrets, subprocess, sys, time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from milestones.phase50.crypto import read_key, verify_archive, decrypted_stream, InvalidArchive
from milestones.phase51.dr import external_file, external_dir, sha256_file, verify_expected, verified_recovery_copy
from milestones.phase47.sbom import validate_vulnerabilities
from importlib.util import spec_from_file_location, module_from_spec

# Phase50 runner is imported by file because its CLI filename contains hyphens.
spec=spec_from_file_location('phase50_backup_runner',ROOT/'scripts/run-phase50-backup.py')
p50=module_from_spec(spec);spec.loader.exec_module(p50)
REPORT=ROOT/'milestones/phase51/local-reports/phase51-decision.json'
IMAGE=p50.IMAGE

def log(message):print(message,flush=True)

def wait_final_postgres(container: str, timeout_seconds: float = 90.0) -> None:
    """Wait for the *final* PostgreSQL TCP server, not initdb's temporary socket.

    The official postgres entrypoint starts a socket-only bootstrap server which
    answers pg_isready briefly and then shuts down before launching the real
    server.  Phase50's socket readiness is insufficient on a fresh volume.
    Since this disposable container uses --network none, TCP loopback stays
    local to the container and does not expose the database on the host.
    """
    deadline = time.monotonic() + timeout_seconds
    command = ['docker', 'exec', container, 'pg_isready',
               '-h', '127.0.0.1', '-p', '5432',
               '-U', 'phase50_admin', '-d', 'phase50_disposable']
    while time.monotonic() < deadline:
        probe = subprocess.run(command, capture_output=True, check=False)
        if probe.returncode == 0:
            # TCP is not available on the temporary, socket-only server.
            log('PASS PHASE51_FINAL_POSTGRES_TCP_READY')
            return
        time.sleep(0.5)
    raise RuntimeError('final PostgreSQL TCP readiness timed out after bootstrap; '
                       'temporary initdb socket readiness is not sufficient')


def prepare_target(container,volume):
    p50.start(container,volume,secrets.token_urlsafe(28))
    # Phase50's socket-based wait can match PostgreSQL's temporary bootstrap
    # server, which then shuts down. Wait for the final network server here.
    wait_final_postgres(container)
    p50.check_volume(container)
    # pg_dump excludes cluster-global roles; provision the fixture reader explicitly.
    p50.pg(container,'psql','-X','-v','ON_ERROR_STOP=1','-U','phase50_admin',
           '-d','phase50_disposable','-c','CREATE ROLE phase50_reader NOLOGIN NOBYPASSRLS')

def check_restoration(container):
    if p50.sql(container,"SELECT string_agg(contract_id,',' ORDER BY contract_id) FROM tenant_records")!='contract-a,contract-b':
        raise RuntimeError('recovery data mismatch')
    if p50.sql(container,"SELECT relrowsecurity::text||','||relforcerowsecurity::text FROM pg_class WHERE relname='tenant_records'")!='true,true':
        raise RuntimeError('recovery missing forced RLS')
    if p50.sql(container,"SELECT count(*) FROM pg_policies WHERE tablename='tenant_records' AND policyname='tenant_guard'")!='1':
        raise RuntimeError('recovery policy missing')
    p50.sql(container,'GRANT SELECT ON tenant_records TO phase50_reader')
    for tenant, own in (('A','contract-a'),('B','contract-b')):
        q=("SET ROLE phase50_reader; SELECT set_config('app.tenant_id','"+tenant+"',false); "
           "SELECT string_agg(contract_id,',' ORDER BY contract_id) FROM tenant_records;")
        if p50.sql(container,q).splitlines()[-1]!=own:raise RuntimeError('cross-tenant data visible after recovery')

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=('rehearse','verify-copy'))
    parser.add_argument('--key-file',required=True)
    parser.add_argument('--archive',required=True,help='Original Phase50 disposable archive (rehearse) or recovery copy (verify-copy)')
    parser.add_argument('--expected-sha256',required=True,help='Independent SHA256 from Phase50 decision JSON')
    parser.add_argument('--recovery-dir',help='Existing separate external directory; rehearse only')
    parser.add_argument('--ack-disposable',action='store_true')
    parser.add_argument('--ack-recovery-copy',action='store_true')
    parser.add_argument('--rto-budget-seconds',type=float)
    parser.add_argument('--max-archive-age-seconds',type=float)
    args=parser.parse_args(argv)
    result={'phase':51,'utc':dt.datetime.now(dt.timezone.utc).isoformat(),'action':args.action,
            'recovery':'BLOCKED','ha':'NOT_TESTED','production':'BLOCKED','production_ready':False,
            'host_scope':'single-host-disposable-docker', 'errors':[],'rpo_seconds':None,
            'rpo_note':'True RPO cannot be measured from a single synthetic backup; archive age is not RPO',
            'rto_seconds':None,'rto_note':'Local drill timer only; excludes host replacement, provisioning and off-site transfer'}
    names=[];recovery_copy=None
    try:
        archive=external_file(args.archive,ROOT,archive=args.action=='rehearse') if args.action=='rehearse' else external_file(args.archive,ROOT)
        key_file=external_file(args.key_file,ROOT)
        if archive.parent==key_file.parent:raise ValueError('key and backup must be in separate directories')
        key=read_key(key_file)
        meta=verify_expected(archive,args.expected_sha256,key)
        log('PASS PHASE51_INDEPENDENT_SHA256_AND_AEAD_ARCHIVE')
        result['archive_sha256']=args.expected_sha256
        result['plaintext_bytes']=meta['plaintext_bytes']
        age=max(0.0,time.time()-archive.stat().st_mtime)
        result['archive_file_age_seconds']=round(age,3)
        result['archive_age_note']='local filesystem mtime is only a freshness observation; not a verified recovery point'
        if args.max_archive_age_seconds is not None:
            if args.max_archive_age_seconds<=0:raise ValueError('archive age budget must be positive')
            if age>args.max_archive_age_seconds:raise ValueError('archive older than local drill age budget')
            log('PASS PHASE51_ARCHIVE_AGE_OBSERVATION_WITHIN_BUDGET')
        if args.action=='verify-copy':
            result['recovery']='COPY_VERIFIED'
            log('PASS PHASE51_ENCRYPTED_RECOVERY_COPY_VERIFIED')
        else:
            if not(args.ack_disposable and args.ack_recovery_copy):raise ValueError('both explicit recovery acknowledgments required')
            if not args.recovery_dir:raise ValueError('--recovery-dir is required')
            dest=external_dir(args.recovery_dir,ROOT)
            if dest==key_file.parent:raise ValueError('recovery copy and key directories must differ')
            recovery_copy,_=verified_recovery_copy(archive,dest,key,args.expected_sha256)
            result['recovery_copy_path']=str(recovery_copy)
            result['recovery_copy_sha256']=sha256_file(recovery_copy)
            log('PASS PHASE51_INDEPENDENT_ENCRYPTED_RECOVERY_COPY')
            # Confirm wrong-key and corrupted payload are rejected *before* touching Docker.
            try:verify_archive(recovery_copy,secrets.token_bytes(32))
            except InvalidArchive:pass
            else:raise RuntimeError('wrong key unexpectedly accepted')
            modified=bytearray(recovery_copy.read_bytes());modified[len(modified)//2]^=1
            try:decrypted_stream(io.BytesIO(modified),key,io.BytesIO())
            except InvalidArchive:pass
            else:raise RuntimeError('tampered recovery archive unexpectedly accepted')
            log('PASS PHASE51_WRONG_KEY_AND_CORRUPTION_FAIL_CLOSED')
            img=p50.docker('image','inspect',IMAGE,'--format','{{.Id}}').decode().strip()
            if not re.fullmatch('sha256:[0-9a-f]{64}',img):raise ValueError('invalid PostgreSQL identity')
            scan=p50.run(['trivy','image','--scanners','vuln','--format','json',IMAGE])
            validate_vulnerabilities(json.loads(scan))
            result['postgres_image_id']=img
            log('PASS PHASE51_PATCHED_POSTGRES_SECURITY_GATE')
            identity=secrets.token_hex(8)
            container='prooflayer-p51-dr-'+identity
            volume='prooflayer-p51-dr-'+identity
            # No existing source fixture is started or inspected during recovery.
            p50.docker('volume','create',volume)
            names.append(('volume',volume))
            names.append(('container',container))
            t0=time.monotonic()
            prepare_target(container,volume)
            p50.restore(container,recovery_copy,key)
            check_restoration(container)
            rto=time.monotonic()-t0
            result['rto_seconds']=round(rto,3)
            if args.rto_budget_seconds is not None:
                if args.rto_budget_seconds<=0:raise ValueError('RTO budget must be positive')
                if rto>args.rto_budget_seconds:raise RuntimeError('drill recovery exceeds RTO budget')
                log('PASS PHASE51_DRILL_RTO_WITHIN_OPERATOR_BUDGET')
            log('PASS PHASE51_FRESH_VOLUME_RESTORED_TENANTS_AND_FORCED_RLS')
            if p50.docker('image','inspect',IMAGE,'--format','{{.Id}}').decode().strip()!=img:
                raise RuntimeError('patched PostgreSQL identity changed during recovery')
            log('PASS PHASE51_POSTGRES_IMAGE_IDENTITY_UNCHANGED')
            result['recovery']='PASS'
            log('PASS PHASE51_DISPOSABLE_DRILL_WITHOUT_SOURCE_DATABASE')
    except (OSError,ValueError,RuntimeError,AssertionError,InvalidArchive,subprocess.SubprocessError) as exc:
        result['errors'].append(str(exc))
    finally:
        for typ,name in reversed(names):
            command=['docker','rm','-f',name] if typ=='container' else ['docker','volume','rm',name]
            try:
                p=subprocess.run(command,capture_output=True)
                if p.returncode:result['errors'].append(typ+' cleanup failed for disposable '+name)
            except OSError as exc:result['errors'].append('Docker cleanup unavailable: '+str(exc))
        if result['errors']:result['recovery']='BLOCKED'
        REPORT.parent.mkdir(parents=True,exist_ok=True)
        REPORT.write_bytes((json.dumps(result,ensure_ascii=False,indent=2)+'\n').encode('utf-8'))
    log('PHASE51_RECOVERY: '+result['recovery'])
    log('PHASE51_HA: NOT_TESTED')
    log('PRODUCTION: BLOCKED')
    log('REPORT: '+str(REPORT))
    if result['errors']:
        print('ERROR: '+result['errors'][0],file=sys.stderr);return 2
    return 0

if __name__=='__main__':sys.exit(main())
