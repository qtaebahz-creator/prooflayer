"""Phase 87 disposable Docker Desktop 3-node etcd lab: NO physical-host HA claims.

Only operator-authorized docker compose up starts anything. No published ports,
no fencing, no failover, no fault injection, no production support.
"""
from __future__ import annotations
import hashlib, ipaddress, json, os, pathlib, re, secrets, subprocess, datetime
from cryptography import x509
from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

NODES=('etcd-a','etcd-b','etcd-c')
SCHEMA='prooflayer-phase87-single-docker-host-disposable-v1'
PROJECT='prooflayer-phase87-disposable'
IMAGE_RE=re.compile(r'^(?:gcr\.io/etcd-development/etcd|quay\.io/coreos/etcd)@sha256:[0-9a-f]{64}$')


def jsonbytes(obj):return (json.dumps(obj,indent=2,sort_keys=True)+'\n').encode()
def checksum(blob):return hashlib.sha256(blob).hexdigest()

def safety():
    return dict(phase=87,scope='three_docker_containers_on_one_host_mtls_baseline',
       independent_physical_hosts_proven=False,independent_fault_domains_proven=False,
       real_three_independent_host_quorum_proven=False,external_fencing_executed=False,
       failure_injection_executed=False,promotion_authorized=False,
       ha='NOT_PROVEN',rto='NOT_PROVEN',rpo='NOT_PROVEN',production='BLOCKED',production_ready=False)

def image_check(image):
    if not IMAGE_RE.fullmatch(image) or image.endswith('0'*64):raise ValueError('vetted_sha256_pinned_etcd_image_required')
    return image

def make_cert(ca_key,ca_subject,subject,hostnames,server=False,client=False,ca=False):
    key=ed25519.Ed25519PrivateKey.generate()
    now=datetime.datetime.now(datetime.timezone.utc)
    obj=x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,subject)]))
    obj=obj.issuer_name(ca_subject if not ca else x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,subject)]))
    obj=obj.public_key(key.public_key()).serial_number(x509.random_serial_number())
    obj=obj.not_valid_before(now-datetime.timedelta(minutes=5)).not_valid_after(now+datetime.timedelta(days=14 if not ca else 15))
    obj=obj.add_extension(x509.BasicConstraints(ca=ca,path_length=0 if ca else None),critical=True)
    if not ca:
        obj=obj.add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in hostnames]),critical=False)
        usages=[]
        if server: usages.append(ExtendedKeyUsageOID.SERVER_AUTH)
        if client: usages.append(ExtendedKeyUsageOID.CLIENT_AUTH)
        obj=obj.add_extension(x509.ExtendedKeyUsage(usages),critical=False)
    certificate=obj.sign(ca_key if not ca else key,algorithm=None)
    cert=certificate.public_bytes(serialization.Encoding.PEM)
    keypem=key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
    return key,certificate,cert,keypem

def compose_template(image, *, legacy=False):
    cluster=','.join(f'{n}=https://{n}:2380' for n in NODES)
    services={}
    for n in NODES:
        flags=[f'--name={n}','--data-dir=/etcd-data',
          '--listen-client-urls=https://0.0.0.0:2379',f'--advertise-client-urls=https://{n}:2379',
          '--listen-peer-urls=https://0.0.0.0:2380',f'--initial-advertise-peer-urls=https://{n}:2380',
          f'--initial-cluster={cluster}','--initial-cluster-state=new',
          '--initial-cluster-token=phase87-disposable-only',
          '--client-cert-auth=true','--trusted-ca-file=/tls/ca.crt',
          f'--cert-file=/tls/{n}.crt',f'--key-file=/tls/{n}.key',
          '--peer-client-cert-auth=true','--peer-trusted-ca-file=/tls/ca.crt',
          f'--peer-cert-file=/tls/{n}.crt',f'--peer-key-file=/tls/{n}.key',
          '--auto-tls=false','--peer-auto-tls=false','--logger=zap','--log-level=warn']
        services[n]={'image':image,'command':flags,'networks':['p87-internal'],
           'volumes':['./tls:/tls:ro',f'./data/{n}:/etcd-data:rw'],
           'restart':'no','read_only':True,'cap_drop':['ALL'],
           'security_opt':['no-new-privileges:true'],
           'labels':{'prooflayer.scope':'disposable-phase87','prooflayer.production':'blocked'}}
        if not legacy: services[n]['entrypoint']=['/usr/local/bin/etcd']
    return {'name':PROJECT,'services':services,
            'networks':{'p87-internal':{'internal':True}}}

def validate_compose(comp,image,*,legacy=False):
    if comp != compose_template(image,legacy=legacy):raise ValueError('compose_tampered')
    if set(comp['services'])!=set(NODES):raise ValueError('invalid_services')
    for v in comp['services'].values():
        if 'ports' in v or 'network_mode' in v or 'privileged' in v:raise ValueError('unsafe_network')
    if not comp['networks']['p87-internal']['internal']:raise ValueError('must_be_internal_network')
    return True

def prepare(folder,image):
    image_check(image)
    path=pathlib.Path(folder)
    if path.exists() or path.is_symlink():raise ValueError('refuse_existing_lab_dir')
    path.mkdir(parents=True)
    (path/'tls').mkdir()
    for n in NODES:(path/'data'/n).mkdir(parents=True)
    cakey,cacert,cacertpem,cakeypem=make_cert(None,None,'Phase87 Disposable Root CA',[],ca=True)
    (path/'tls'/'ca.crt').write_bytes(cacertpem)
    (path/'tls'/'ca.key').write_bytes(cakeypem)
    ca_subject=cacert.subject
    for n in (*NODES,'observer'):
        _,cert,certpem,keypem=make_cert(cakey,ca_subject,n,[n] if n!='observer' else ['observer'],server=n!='observer',client=True)
        (path/'tls'/f'{n}.crt').write_bytes(certpem)
        (path/'tls'/f'{n}.key').write_bytes(keypem)
    for f in (path/'tls').glob('*.key'):
        try:os.chmod(f,0o600)
        except OSError:pass
    comp=compose_template(image)
    (path/'compose.phase87.json').write_bytes(jsonbytes(comp))
    manifest={'schema':SCHEMA,'image':image,'project':PROJECT,
       'compose_sha256':checksum(jsonbytes(comp)),
       'ca_cert_sha256':checksum(cacertpem),'nodes':list(NODES),
       'warning':'LAB SECRETS: DO NOT SHARE CA PRIVATE KEY OR TLS KEYS. WINDOWS ACL NOT ATTESTED',
       'safety':safety()}
    (path/'manifest.json').write_bytes(jsonbytes(manifest))
    (path/'.gitignore').write_text('tls/\ndata/\n')
    return manifest

def verify(folder,require_empty=False,*,legacy=False,allow_mismatch_from_legacy=False):
    p=pathlib.Path(folder)
    if not p.is_dir() or p.is_symlink():raise ValueError('lab_dir_missing_or_symlink')
    m=json.loads((p/'manifest.json').read_text())
    if set(m)!={'schema','image','project','compose_sha256','ca_cert_sha256','nodes','warning','safety'}:raise ValueError('bad_manifest')
    if m['schema']!=SCHEMA or m['project']!=PROJECT or m['nodes']!=list(NODES) or m['safety']!=safety():raise ValueError('unsafe_manifest')
    image_check(m['image'])
    comp=json.loads((p/'compose.phase87.json').read_text())
    validate_compose(comp,m['image'],legacy=legacy)
    if checksum(jsonbytes(comp))!=m['compose_sha256']:
        if not allow_mismatch_from_legacy or m['compose_sha256']!=checksum(jsonbytes(compose_template(m['image'],legacy=True))):
            raise ValueError('compose_digest_mismatch')
    ca=(p/'tls/ca.crt').read_bytes()
    if checksum(ca)!=m['ca_cert_sha256']:raise ValueError('ca_changed')
    ca_obj=x509.load_pem_x509_certificate(ca)
    now=datetime.datetime.now(datetime.timezone.utc)
    if not ca_obj.not_valid_before_utc<=now<ca_obj.not_valid_after_utc:raise ValueError('ca_expired')
    for name in (*NODES,'observer'):
        cp=p/'tls'/f'{name}.crt';kp=p/'tls'/f'{name}.key'
        if cp.is_symlink() or kp.is_symlink():raise ValueError('symlink_tls_refused')
        cert=x509.load_pem_x509_certificate(cp.read_bytes())
        key=serialization.load_pem_private_key(kp.read_bytes(),password=None)
        if key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)!=cert.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw):raise ValueError('key_mismatch')
        if cert.issuer!=ca_obj.subject:raise ValueError('ca_mismatch')
        ca_obj.public_key().verify(cert.signature,cert.tbs_certificate_bytes)
        if not cert.not_valid_before_utc<=now<cert.not_valid_after_utc:raise ValueError('cert_expired')
        san=cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        if name not in san.get_values_for_type(x509.DNSName):raise ValueError('hostname_san_mismatch')
        eku=cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        if ExtendedKeyUsageOID.CLIENT_AUTH not in eku:raise ValueError('client_eku_missing')
        if name in NODES and ExtendedKeyUsageOID.SERVER_AUTH not in eku:raise ValueError('server_eku_missing')
    for n in NODES:
        d=p/'data'/n
        if not d.is_dir() or d.is_symlink():raise ValueError('data_dir_invalid')
        if require_empty and any(d.iterdir()):raise ValueError('existing_cluster_data_refused_for_bootstrap')
    return {'status':'PASS','members':3,'tls_files_checked':True,'data_empty_required':require_empty,
        'real_etcd_started_by_verify':False,**safety()}

def repair_existing(folder, *, apply=False):
    """Repair ONLY legacy Phase87 Compose and its digest; never touch TLS, data, Docker.

    Permits the generated legacy manifest with either original legacy Compose or
    the precisely equivalent manually patched Compose used in the Windows fix.
    """
    p=pathlib.Path(folder)
    if not p.is_dir() or p.is_symlink():raise ValueError('lab_dir_missing_or_symlink')
    mp=p/'manifest.json';cp=p/'compose.phase87.json'
    if mp.is_symlink() or cp.is_symlink():raise ValueError('symlink_plan_refused')
    m=json.loads(mp.read_text());image_check(m['image'])
    original=compose_template(m['image'],legacy=True)
    repaired=compose_template(m['image'])
    comp=json.loads(cp.read_text())
    if comp not in (original,repaired):raise ValueError('unexpected_compose_changes_refused')
    legacy_digest=checksum(jsonbytes(original))
    fixed_digest=checksum(jsonbytes(repaired))
    if m['compose_sha256'] not in (legacy_digest,fixed_digest):raise ValueError('unexpected_manifest_digest_refused')
    # Independently ensure the manifest safety policy and the actual CA, leaf certs,
    # private-key matches and SANs are valid. Does NOT require empty data folders.
    if comp==original:
        verify(p,legacy=True)
    else:
        verify(p,allow_mismatch_from_legacy=True)
    if not apply:
        return {'status':'REPAIR_AVAILABLE_NO_CHANGES', 'compose_matches_fixed_template':comp==repaired,
                'manifest_matches_fixed_digest':m['compose_sha256']==fixed_digest,
                'no_docker_executed':True,'data_preserved':True,**safety()}
    if comp==repaired and m['compose_sha256']==fixed_digest:
        verify(p)
        return {'status':'ALREADY_FIXED_NO_CHANGES','no_docker_executed':True,'data_preserved':True,**safety()}
    # Backups preserve exact original bytes for operator review and rollback.
    import shutil
    backup_cp=p/'compose.phase87.pre-fix1.backup'
    backup_mp=p/'manifest.pre-fix1.backup'
    if backup_cp.exists() or backup_mp.exists():raise ValueError('backup_exists_manual_review_required')
    shutil.copyfile(cp,backup_cp)
    shutil.copyfile(mp,backup_mp)
    new_m=dict(m);new_m['compose_sha256']=fixed_digest
    temp_cp=p/'compose.phase87.fix1.tmp'
    temp_mp=p/'manifest.fix1.tmp'
    try:
        temp_cp.write_bytes(jsonbytes(repaired))
        temp_mp.write_bytes(jsonbytes(new_m))
        temp_cp.replace(cp)
        temp_mp.replace(mp)
        verify(p)
    except BaseException:
        # Restore original files on any failure; do not alter TLS or data.
        shutil.copyfile(backup_cp,cp)
        shutil.copyfile(backup_mp,mp)
        raise
    return {'status':'EXISTING_LAB_PLAN_REPAIRED','no_docker_executed':True,
            'data_preserved':True,'tls_preserved':True,'containers_not_restarted':True,**safety()}

def compose_argv(lab,command):
    return ['docker','compose','-p',PROJECT,'-f',str(pathlib.Path(lab)/'compose.phase87.json'),*command]

class DockerCommandError(ValueError):
    def __init__(self, action, returncode, detail):
        self.action=action
        self.returncode=returncode
        self.detail=detail
        super().__init__(f'docker_{action}_failed_exit_{returncode}: {detail}')

def _safe_docker_error(message):
    # Do not reflect secrets or arbitrary outputs in diagnostic strings.
    # Only Docker Compose failures include short sanitized stderr excerpts.
    excerpt=' '.join(str(message).split())[:800]
    excerpt=re.sub(r'-----BEGIN [A-Z ]+-----.*?-----END [A-Z ]+-----','[PEM REDACTED]',excerpt,flags=re.S)
    excerpt=re.sub(r'(?i)(password|token|secret|authorization|private.key)\s*[:=]\s*[^ ]+',r'\1=[REDACTED]',excerpt)
    return excerpt or 'no_stderr_from_docker'

def checked_run(argv,timeout=30):
    result=subprocess.run(argv,text=True,capture_output=True,timeout=timeout,check=False)
    if result.returncode!=0:
        if argv[:2]==['docker','compose']:
            action='config' if 'config' in argv else 'start' if 'up' in argv else 'compose'
            raise DockerCommandError(action,result.returncode,_safe_docker_error(result.stderr))
        raise ValueError('docker_or_etcdctl_command_failed')
    return result.stdout

def start(lab):
    verify(lab,require_empty=True)
    checked_run(compose_argv(lab,['config','-q']),timeout=20)
    checked_run(compose_argv(lab,['up','-d','--no-build']),timeout=180)
    return {'status':'DOCKER_COMPOSE_UP_RETURNED','lab_is_single_docker_host':True,**safety()}

def observe(lab):
    verify(lab,require_empty=False)
    base=['docker','exec',f'{PROJECT}-{NODES[0]}-1','/usr/local/bin/etcdctl',
          '--cacert=/tls/ca.crt','--cert=/tls/observer.crt','--key=/tls/observer.key',
          '--dial-timeout=3s','--command-timeout=8s','-w','json']
    evidence=[]
    for n in NODES:
        endpoint=f'https://{n}:2379'
        raw=checked_run([*base,f'--endpoints={endpoint}','endpoint','status'],timeout=15)
        parsed=json.loads(raw)
        if not isinstance(parsed,list) or len(parsed)!=1:raise ValueError('bad_status_count')
        item=parsed[0]
        status=item.get('Status') or item.get('status')
        if not isinstance(status,dict):raise ValueError('bad_status')
        header=status.get('header') or status.get('Header') or {}
        if not isinstance(header,dict):raise ValueError('bad_header')
        cluster=str(header.get('cluster_id') or header.get('clusterId') or header.get('clusterID') or '')
        member=str(header.get('member_id') or header.get('memberId') or header.get('memberID') or '')
        leader=str(status.get('leader') or '')
        if not cluster or not member or not leader:raise ValueError('incomplete_live_status')
        # A get with keys-only must not expose values; require successful linearizable response.
        read=checked_run([*base,f'--endpoints={endpoint}','get','/prooflayer/phase87/never-written',
                        '--consistency=l','--keys-only'],timeout=15)
        robj=json.loads(read)
        rh=robj.get('header') or robj.get('Header')
        if not isinstance(rh,dict):raise ValueError('linearizable_read_not_verified')
        evidence.append({'endpoint':endpoint,'cluster_id':cluster,'member_id':member,
                         'leader_id':leader,'linearizable_read_header_present':True})
    raw=checked_run([*base,'--endpoints=https://etcd-a:2379','member','list'],timeout=15)
    mem=json.loads(raw)
    members=mem.get('members') or mem.get('Members') or []
    if len(members)!=3:raise ValueError('not_three_members')
    if len({r['cluster_id'] for r in evidence})!=1 or len({r['leader_id'] for r in evidence})!=1 or len({r['member_id'] for r in evidence})!=3:raise ValueError('live_cluster_disagreement')
    return {'status':'LIVE_SINGLE_DOCKER_HOST_ETCD_BASELINE_OBSERVED',
      'member_count_observed':len(members),'three_linearizable_read_headers':True,
      'evidence':evidence,'observer_inside_single_docker_host':True,
      'real_single_host_container_network_executed':True,**safety()}
