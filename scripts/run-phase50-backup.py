#!/usr/bin/env python3
"""ProofLayer Phase50: *disposable only* durable-volume encrypted backup/restore rehearsal.

--backup-dir must be an external existing directory. This program NEVER touches
existing user databases; it creates random Docker volumes/containers with NO ports.
The encrypted archive is deliberately retained for operator export/testing.
"""
from __future__ import annotations
import argparse,datetime as dt,hashlib,io,json,os,re,secrets,struct,subprocess,sys,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from milestones.phase50.crypto import create_key,read_key,encrypted_stream,decrypted_stream,verify_archive,InvalidArchive
REPORT=ROOT/'milestones/phase50/local-reports/phase50-decision.json'
IMAGE='prooflayer-phase32-postgres:patched'

def run(cmd,stdin=None,capture=True):
    p=subprocess.run(cmd,input=stdin,capture_output=capture,check=False)
    if p.returncode:
        msg=(p.stderr or b'')[-1500:].decode('utf-8','replace')
        raise RuntimeError('Docker command failed ('+str(p.returncode)+'): '+str(cmd[:4])+' '+msg)
    return p.stdout

def docker(*args,stdin=None):return run(['docker',*args],stdin)

def pg(container,*args,stdin=None):
    return docker('exec',*(['-i'] if stdin is not None else []),container,*args,stdin=stdin)

def wait_pg(container,seconds=60):
    for _ in range(seconds):
        p=subprocess.run(['docker','exec',container,'pg_isready','-U','phase50_admin','-d','phase50_disposable'],capture_output=True)
        if p.returncode==0:return
        time.sleep(1)
    raise RuntimeError('disposable PostgreSQL readiness timed out')

def start(container,volume,password):
    docker('run','-d','--name',container,'--network','none','--security-opt','no-new-privileges',
           '-e','POSTGRES_USER=phase50_admin','-e','POSTGRES_PASSWORD='+password,
           '-e','POSTGRES_DB=phase50_disposable',
           '-v',volume+':/var/lib/postgresql/data',IMAGE)
    wait_pg(container)

def check_volume(container):
    # Confirm actual PGDATA is a Docker volume, not the original phase32 tmpfs.
    rows=json.loads(docker('inspect',container,'--format','{{json .Mounts}}').decode())
    assert any(r.get('Type')=='volume' and r.get('Destination')=='/var/lib/postgresql/data' for r in rows), 'persistent volume missing'

def sql(container,statement):
    return pg(container,'psql','-X','-v','ON_ERROR_STOP=1','-U','phase50_admin','-d','phase50_disposable',
              '-At','-c',statement).decode().strip()

def seed(container):
    pg(container,'psql','-X','-v','ON_ERROR_STOP=1','-U','phase50_admin','-d','phase50_disposable',stdin=b'''
CREATE TABLE tenant_records(tenant_id text NOT NULL,contract_id text PRIMARY KEY);
INSERT INTO tenant_records VALUES ('A','contract-a'),('B','contract-b');
ALTER TABLE tenant_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_records FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_guard ON tenant_records USING (tenant_id=current_setting('app.tenant_id',true));
CREATE ROLE phase50_reader NOLOGIN NOBYPASSRLS;
GRANT USAGE ON SCHEMA public TO phase50_reader;
GRANT SELECT ON tenant_records TO phase50_reader;
''')
    if sql(container,"SELECT count(*) FROM tenant_records")!='2':raise RuntimeError('disposable seed invalid')
    print('PASS PHASE50_PERSISTENT_DISPOSABLE_VOLUME_SEEDED',flush=True)

def backup(container,path,key):
    # pg_dump is piped directly into streaming AEAD. Plaintext archive never hits disk.
    args=['docker','exec',container,'pg_dump','-Fc','-U','phase50_admin','-d','phase50_disposable']
    proc=subprocess.Popen(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    try:
        with path.open('xb') as output:
            meta=encrypted_stream(proc.stdout,output,key)
            output.flush();os.fsync(output.fileno())
        proc.stdout.close()
        stderr=proc.stderr.read();code=proc.wait()
        if code:raise RuntimeError('pg_dump failed: '+stderr[-1000:].decode('utf-8','replace'))
        if meta['plaintext_bytes']<64:raise RuntimeError('suspicious empty pg_dump')
    except BaseException:
        proc.kill() if proc.poll() is None else None
        proc.wait();path.unlink(missing_ok=True);raise
    print('PASS PHASE50_ENCRYPTED_PGDUMP_NO_PLAINTEXT_FILE',flush=True)
    return meta

def restore(container,path,key):
    # First authenticate complete archive; only then pass plaintext into pg_restore.
    meta=verify_archive(path,key)
    proc=subprocess.Popen(['docker','exec','-i',container,'pg_restore','--exit-on-error','--no-owner',
                           '--no-privileges','-U','phase50_admin','-d','phase50_disposable'],
                          stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
    try:
        with path.open('rb') as source:decrypted_stream(source,key,proc.stdin)
        proc.stdin.close()
        stderr=proc.stderr.read();code=proc.wait()
        if code:raise RuntimeError('disposable restore failed: '+stderr[-1000:].decode('utf-8','replace'))
    except BaseException:
        if proc.poll() is None:proc.kill()
        proc.wait();raise
    return meta

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('action',choices=('keygen','rehearse','verify'))
    ap.add_argument('--key-file',required=True,help='External standalone 32-byte key file')
    ap.add_argument('--backup-dir',help='Existing external backup destination, only for rehearse')
    ap.add_argument('--archive',help='Path to encrypted archive, only for verify')
    ap.add_argument('--ack-disposable',action='store_true')
    ap.add_argument('--ack-encrypted-backup',action='store_true')
    args=ap.parse_args()
    outcome={'phase':50,'utc':dt.datetime.now(dt.timezone.utc).isoformat(),'action':args.action,
             'backup':'NOT_RUN','restore':'NOT_RUN','production':'BLOCKED','production_ready':False,'errors':[]}
    volumes=[];containers=[];archive=None
    try:
        key_file=Path(args.key_file).resolve(strict=False)
        if key_file.is_relative_to(ROOT):raise ValueError('external key must be outside project')
        if args.action=='keygen':
            create_key(key_file);outcome['backup']='KEY_GENERATED'
            print('PASS PHASE50_EXTERNAL_BACKUP_KEY_GENERATED',flush=True)
        elif args.action=='verify':
            if not args.archive:raise ValueError('--archive required')
            archive=Path(args.archive).resolve(strict=True)
            if archive.is_relative_to(ROOT):raise ValueError('archive must be outside project')
            meta=verify_archive(archive,read_key(key_file))
            outcome['backup']='VERIFIED';outcome['plaintext_bytes']=meta['plaintext_bytes']
            print('PASS PHASE50_AUTHENTICATED_ARCHIVE_VERIFIED',flush=True)
        else:
            if not(args.ack_disposable and args.ack_encrypted_backup):raise ValueError('both acknowledgments required')
            if not args.backup_dir:raise ValueError('--backup-dir required')
            backup_dir=Path(args.backup_dir).resolve(strict=True)
            if not backup_dir.is_dir() or backup_dir.is_relative_to(ROOT):raise ValueError('external backup directory required')
            if backup_dir==key_file.parent:raise ValueError('backup directory and key directory must be separate')
            key=read_key(key_file)
            img=docker('image','inspect',IMAGE,'--format','{{.Id}}').decode().strip()
            if not re.fullmatch('sha256:[0-9a-f]{64}',img):raise ValueError('invalid patched image identity')
            outcome['postgres_image_id']=img
            from milestones.phase47.sbom import validate_vulnerabilities
            scan=run(['trivy','image','--scanners','vuln','--format','json',IMAGE])
            validate_vulnerabilities(json.loads(scan))
            print('PASS PHASE50_PATCHED_POSTGRES_TRIVY_GATE',flush=True)
            name=secrets.token_hex(7);volumes=['prooflayer-p50-src-'+name,'prooflayer-p50-restore-'+name]
            containers=['prooflayer-p50-src-'+name,'prooflayer-p50-restore-'+name]
            for v in volumes:docker('volume','create',v)
            source_password=secrets.token_urlsafe(28)
            start(containers[0],volumes[0],source_password);check_volume(containers[0]);seed(containers[0])
            # Prove the fixture remains durable across a full container replacement.
            docker('rm','-f',containers[0])
            start(containers[0],volumes[0],source_password);check_volume(containers[0])
            if sql(containers[0],"SELECT count(*) FROM tenant_records")!='2':
                raise RuntimeError('durable volume lost its tenant records')
            print('PASS PHASE50_DATABASE_SURVIVES_CONTAINER_REPLACEMENT',flush=True)
            archive=backup_dir/('prooflayer-phase50-disposable-'+name+'.p50enc')
            meta=backup(containers[0],archive,key)
            if verify_archive(archive,key)['plaintext_sha256']!=meta['plaintext_sha256']:
                raise RuntimeError('encrypted backup verification failed')
            print('PASS PHASE50_ENCRYPTED_BACKUP_AUTHENTICATION',flush=True)
            # Negative checks: mutated ciphertext and an unrelated key both fail closed.
            with archive.open('rb') as f:payload=bytearray(f.read())
            payload[len(payload)//2]^=1
            try:decrypted_stream(io.BytesIO(payload),key,io.BytesIO())
            except InvalidArchive:pass
            else:raise RuntimeError('tampered encrypted archive accepted')
            try:verify_archive(archive,secrets.token_bytes(32))
            except InvalidArchive:pass
            else:raise RuntimeError('wrong encryption key accepted')
            print('PASS PHASE50_TAMPER_AND_WRONG_KEY_REJECTED',flush=True)
            outcome['backup']='PASS'
            # Deliberately destroy source container/volume before starting independent restore.
            docker('rm','-f',containers[0]);containers[0]=None
            docker('volume','rm',volumes[0]);volumes[0]=None
            start(containers[1],volumes[1],secrets.token_urlsafe(28));check_volume(containers[1])
            # Cluster-global roles are intentionally not included by pg_dump -Fc.
            # Recreate exactly this disposable reader role before importing policies.
            pg(containers[1],'psql','-X','-v','ON_ERROR_STOP=1','-U','phase50_admin',
               '-d','phase50_disposable','-c','CREATE ROLE phase50_reader NOLOGIN NOBYPASSRLS')
            restore(containers[1],archive,key)
            # --no-privileges deliberately skips source grants; provision the
            # fixture reader's SELECT privilege using the target's role policy.
            sql(containers[1],'GRANT SELECT ON tenant_records TO phase50_reader')
            if sql(containers[1],"SELECT string_agg(contract_id,',' ORDER BY contract_id) FROM tenant_records")!='contract-a,contract-b':
                raise RuntimeError('restored contracts do not match original')
            if sql(containers[1],"SELECT relrowsecurity::text||','||relforcerowsecurity::text FROM pg_class WHERE relname='tenant_records'")!='true,true':
                raise RuntimeError('forced RLS not restored')
            if sql(containers[1],"SELECT count(*) FROM pg_policies WHERE tablename='tenant_records' AND policyname='tenant_guard'")!='1':
                raise RuntimeError('tenant isolation policy not restored')
            for tenant,own in (('A','contract-a'),('B','contract-b')):
                # An unprivileged role must be unable to see another tenant's row.
                statement=("SET ROLE phase50_reader; SELECT set_config('app.tenant_id','"+tenant+"',false); "
                           "SELECT string_agg(contract_id,',' ORDER BY contract_id) FROM tenant_records;")
                if sql(containers[1],statement).splitlines()[-1]!=own:
                    raise RuntimeError('tenant RLS isolation not enforced after restore')
            print('PASS PHASE50_RESTORED_TENANT_A_B_RLS_ISOLATION',flush=True)
            print('PASS PHASE50_FRESH_VOLUME_RESTORE_DATA_AND_FORCED_RLS',flush=True)
            final_image=docker('image','inspect',IMAGE,'--format','{{.Id}}').decode().strip()
            if final_image!=img:raise RuntimeError('patched PostgreSQL image changed during rehearsal')
            print('PASS PHASE50_PATCHED_POSTGRES_IMAGE_UNCHANGED',flush=True)
            outcome['restore']='PASS'
            outcome['archive_path']=str(archive)
            outcome['archive_sha256']=hashlib.sha256(archive.read_bytes()).hexdigest()
            outcome['archive_bytes']=archive.stat().st_size
            outcome['plaintext_bytes']=meta['plaintext_bytes']
            outcome['rto_rehearsal_only']='not measured against a production target'
            print('PASS PHASE50_EXTERNAL_ENCRYPTED_ARCHIVE_RETAINED',flush=True)
    except (OSError,ValueError,RuntimeError,AssertionError,InvalidArchive,subprocess.SubprocessError) as exc:
        outcome['errors'].append(str(exc))
    finally:
        cleanup_errors=[]
        for c in containers:
            if c:
                p=subprocess.run(['docker','rm','-f',c],capture_output=True)
                if p.returncode:cleanup_errors.append('container cleanup failed: '+c)
        for v in volumes:
            if v:
                p=subprocess.run(['docker','volume','rm',v],capture_output=True)
                if p.returncode:cleanup_errors.append('volume cleanup failed: '+v)
        outcome['errors'].extend(cleanup_errors)
        if cleanup_errors:outcome['restore']='BLOCKED'
        REPORT.parent.mkdir(parents=True,exist_ok=True)
        REPORT.write_text(json.dumps(outcome,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
    print('PHASE50_BACKUP:',outcome['backup'])
    print('PHASE50_RESTORE:',outcome['restore'])
    print('PRODUCTION: BLOCKED')
    print('REPORT:',REPORT)
    if outcome['errors']:
        print('ERROR:',outcome['errors'][0],file=sys.stderr)
        return 2
    return 0

if __name__=='__main__':sys.exit(main())
