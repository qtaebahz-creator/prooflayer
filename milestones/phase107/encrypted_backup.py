"""Phase107 authenticated at-rest snapshot package. No Docker; fail closed.

An AES-256-GCM ciphertext per source file, with scrypt-derived master key,
random 96-bit nonces and canonical contextual AAD. The SHA-256 manifest pin
MUST be checked against an independently retained value. Never place the
original private keys or secret passphrase into a package or report.
"""
from __future__ import annotations
import datetime as dt
import hashlib
import json
import os
import pathlib
import re
import secrets
import shutil
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from milestones.phase96 import offhost_evidence as PH96
from milestones.phase92 import restore as P
from milestones.phase95 import offhost as O

SCHEMA='prooflayer-phase107-encrypted-backup-v1'
STATUS='AUTHENTICATED_ENCRYPTED_SNAPSHOT_PACKAGE_VERIFIED_LOCAL'
FILES=('snapshot.db','snapshot-evidence.json','phase96-media-manifest.json')
SALT_BYTES=16
KDF_N=2**15
KDF_R=8
KDF_P=1
CHUNK=1024*1024
SHA=re.compile(r'^[a-f0-9]{64}$')

def policy():
    return {'phase':107,'encryption_algorithm':'AES-256-GCM','kdf':'scrypt',
        'key_custody':'OPERATOR_MANAGED_NOT_INDEPENDENTLY_ATTESTED',
        'plaintext_original_encrypted':False,'encrypted_portable_copy':True,
        'original_media_modified':False,'docker_called':False,
        'independent_physical_host':'NOT_PROVEN','encryption_at_rest_independently_attested':'NOT_PROVEN',
        'production_rto':'NOT_PROVEN','production_rpo':'NOT_PROVEN',
        'dr_ready':False,'production':'BLOCKED'}

def _safe_file(path):
    p=pathlib.Path(path)
    if p.is_symlink() or not p.is_file():raise ValueError('missing_or_symlink_file')
    return p

def _dir(path):
    p=pathlib.Path(path)
    if p.is_symlink() or not p.is_dir():raise ValueError('directory_missing_or_symlink')
    return p.resolve(strict=True)

def _new_dir(path,protected):
    p=pathlib.Path(path)
    if p.exists() or p.is_symlink():raise ValueError('output_must_be_fresh')
    if not p.parent.is_dir() or p.parent.is_symlink():raise ValueError('parent_must_exist')
    real=p.resolve(strict=False)
    for root in protected:
        r=_dir(root)
        if r==real or r in real.parents or real in r.parents:
            raise ValueError('output_overlaps_protected_directory')
    if any(x.lower() in ('restore-data','restore-root','phase87-disposable-lab') for x in real.parts):
        raise ValueError('unsafe_target_path')
    return real

def _passphrase(value):
    if not isinstance(value,str) or len(value)<16 or len(value)>1024 or '\x00' in value:
        raise ValueError('passphrase_must_be_16_to_1024_characters')
    return value.encode('utf-8')

def _derive(passphrase,salt):
    return Scrypt(salt=salt,length=32,n=KDF_N,r=KDF_R,p=KDF_P).derive(_passphrase(passphrase))

def _aad(package_id,name,source_hash,source_size,media_manifest_hash):
    return json.dumps({'schema':SCHEMA,'package_id':package_id,'filename':name,
         'sha256':source_hash,'bytes':source_size,'media_manifest_sha256':media_manifest_hash},
         sort_keys=True,separators=(',',':')).encode('utf-8')

def _file_hash(file):
    return P.digest(_safe_file(file))

def _open_new(path):
    flags=os.O_CREAT|os.O_EXCL|os.O_WRONLY|getattr(os,'O_NOFOLLOW',0)
    return os.fdopen(os.open(path,flags,0o600),'wb')

def _encrypt_file(source,dest,key,nonce,aad):
    enc=Cipher(algorithms.AES(key),modes.GCM(nonce)).encryptor()
    enc.authenticate_additional_data(aad)
    with _safe_file(source).open('rb') as inp, _open_new(dest) as out:
        for chunk in iter(lambda:inp.read(CHUNK),b''):
            out.write(enc.update(chunk))
        out.write(enc.finalize())
    return enc.tag

def _decrypt_stream(cipherfile,key,nonce,tag,aad,output=None):
    dec=Cipher(algorithms.AES(key),modes.GCM(nonce,tag)).decryptor()
    dec.authenticate_additional_data(aad)
    hasher=hashlib.sha256()
    length=0
    if output is None:
        with _safe_file(cipherfile).open('rb') as inp:
            for blob in iter(lambda:inp.read(CHUNK),b''):
                plain=dec.update(blob);hasher.update(plain);length+=len(plain)
            dec.finalize()
    else:
        with _safe_file(cipherfile).open('rb') as inp, _open_new(output) as out:
            for blob in iter(lambda:inp.read(CHUNK),b''):
                plain=dec.update(blob);out.write(plain);hasher.update(plain);length+=len(plain)
            out.write(dec.finalize())
    return hasher.hexdigest(),length

def _manifest(package,pin):
    root=_dir(package)
    if not SHA.fullmatch(pin or ''):raise ValueError('independently_pinned_manifest_sha256_required')
    path=_safe_file(root/'phase107-encrypted-manifest.json')
    if P.digest(path)!=pin:raise ValueError('manifest_pin_mismatch')
    m=P.load(path)
    if m.get('schema')!=SCHEMA or m.get('status')!=STATUS or m.get('production')!='BLOCKED' or m.get('dr_ready') is not False:
        raise ValueError('invalid_encrypted_manifest')
    if m.get('encryption_algorithm')!='AES-256-GCM' or m.get('kdf')!='scrypt' or m.get('kdf_parameters')!={'n':KDF_N,'r':KDF_R,'p':KDF_P}:
        raise ValueError('unsupported_crypto_settings')
    if not isinstance(m.get('package_id'),str) or not re.fullmatch(r'[a-f0-9]{32}',m['package_id']):raise ValueError('invalid_package_identifier')
    if not isinstance(m.get('source_media_snapshot_sha256'),str) or not SHA.fullmatch(m['source_media_snapshot_sha256']):raise ValueError('invalid_snapshot_digest')
    if set(m.get('files',{}))!=set(FILES):raise ValueError('missing_encrypted_file_records')
    if len(m.get('kdf_salt_hex',''))!=32:raise ValueError('invalid_kdf_salt')
    try:salt=bytes.fromhex(m['kdf_salt_hex'])
    except ValueError:raise ValueError('invalid_kdf_salt')
    if len(salt)!=SALT_BYTES:raise ValueError('invalid_kdf_salt')
    for name,entry in m['files'].items():
        if not isinstance(entry,dict) or entry.get('ciphertext_file')!=name+'.aesgcm' or not SHA.fullmatch(entry.get('source_sha256','')) or not SHA.fullmatch(entry.get('ciphertext_sha256','')):
            raise ValueError('invalid_file_record')
        if type(entry.get('bytes')) is not int or entry['bytes']<1:raise ValueError('invalid_file_length')
        for field,ln in (('nonce_hex',12),('tag_hex',16)):
            try:blob=bytes.fromhex(entry[field])
            except (ValueError,KeyError,TypeError):raise ValueError('invalid_nonce_or_tag')
            if len(blob)!=ln:raise ValueError('invalid_nonce_or_tag')
        crypt=_safe_file(root/entry['ciphertext_file'])
        if P.digest(crypt)!=entry['ciphertext_sha256'] or crypt.stat().st_size!=entry['bytes']:
            raise ValueError('ciphertext_changed_or_wrong_length')
    if m['files']['snapshot.db']['source_sha256']!=m['source_media_snapshot_sha256'] or m['files']['phase96-media-manifest.json']['source_sha256']!=m['source_media_manifest_sha256']:
        raise ValueError('source_digest_context_mismatch')
    return root,m,salt

def create(media_directory,output,passphrase):
    media=_dir(media_directory)
    source=PH96.verify_media(media)
    output=_new_dir(output,[media])
    key_salt=secrets.token_bytes(SALT_BYTES)
    key=_derive(passphrase,key_salt)
    ident=secrets.token_hex(16)
    digest_before={name:_file_hash(media/name) for name in FILES}
    sizes={name:(media/name).stat().st_size for name in FILES}
    m={'schema':SCHEMA,'status':STATUS,'created_utc':dt.datetime.now(dt.timezone.utc).isoformat(),
       'package_id':ident,'kdf_salt_hex':key_salt.hex(),'kdf_parameters':{'n':KDF_N,'r':KDF_R,'p':KDF_P},
       'source_media_manifest_sha256':digest_before['phase96-media-manifest.json'],
       'source_media_snapshot_sha256':source['snapshot_sha256'],'source_media_snapshot_bytes':sizes['snapshot.db'],
       'files':{},**policy()}
    output.mkdir(mode=0o700)
    for name in FILES:
        nonce=secrets.token_bytes(12)
        dest=output/(name+'.aesgcm')
        tag=_encrypt_file(media/name,dest,key,nonce,
            _aad(ident,name,digest_before[name],sizes[name],m['source_media_manifest_sha256']))
        m['files'][name]={'ciphertext_file':name+'.aesgcm','nonce_hex':nonce.hex(),'tag_hex':tag.hex(),
                        'source_sha256':digest_before[name],'ciphertext_sha256':P.digest(dest),'bytes':sizes[name]}
    for name in FILES:
        if _file_hash(media/name)!=digest_before[name]:raise ValueError('source_media_changed_during_encryption')
    P._atomic_new(output/'phase107-encrypted-manifest.json',m)
    return P.digest(output/'phase107-encrypted-manifest.json'),m

def verify(package,pin,passphrase):
    root,m,salt=_manifest(package,pin)
    key=_derive(passphrase,salt)
    for name in FILES:
        entry=m['files'][name]
        aad=_aad(m['package_id'],name,entry['source_sha256'],entry['bytes'],m['source_media_manifest_sha256'])
        try:sha,size=_decrypt_stream(root/entry['ciphertext_file'],key,bytes.fromhex(entry['nonce_hex']),bytes.fromhex(entry['tag_hex']),aad)
        except InvalidTag:raise ValueError('authentication_failed_wrong_passphrase_or_tampering')
        if sha!=entry['source_sha256'] or size!=entry['bytes']:
            raise ValueError('plaintext_digest_mismatch')
    return {'status':STATUS,'snapshot_sha256':m['source_media_snapshot_sha256'],
            'package_manifest_sha256':pin,'authenticated_file_count':len(FILES),**policy()}

def recover(package,pin,passphrase,workspace):
    root,m,salt=_manifest(package,pin)
    dest=_new_dir(workspace,[root])
    # Complete all authentication before ANY plaintext is written to disk.
    verify(root,pin,passphrase)
    key=_derive(passphrase,salt)
    dest.mkdir(mode=0o700)
    try:
        for name in FILES:
            entry=m['files'][name]
            aad=_aad(m['package_id'],name,entry['source_sha256'],entry['bytes'],m['source_media_manifest_sha256'])
            try:sha,size=_decrypt_stream(root/entry['ciphertext_file'],key,bytes.fromhex(entry['nonce_hex']),bytes.fromhex(entry['tag_hex']),aad,dest/name)
            except InvalidTag:raise ValueError('authentication_failed_during_recover')
            if sha!=entry['source_sha256'] or size!=entry['bytes']:raise ValueError('recover_digest_mismatch')
        # The recovered manifest has the original drive's media_path; Phase96
        # verifier cannot validate it at a new path without re-attestation.
        # DO NOT silently rewrite that original manifest or claim independent DR.
        receipt={'schema':'prooflayer-phase107-decryption-receipt-v1',
                 'status':'AUTHENTICATED_PLAINTEXT_RECOVERED_IN_DISPOSABLE_WORKSPACE',
                 'created_utc':dt.datetime.now(dt.timezone.utc).isoformat(),
                 'encrypted_package_manifest_sha256':pin,
                 'snapshot_sha256':m['source_media_snapshot_sha256'],
                 'plaintext_workspace_sensitive':True,
                 'media_manifest_path_original_not_rewritten':True,**policy()}
        P._atomic_new(dest/'phase107-decryption-receipt.json',receipt)
        return receipt
    except BaseException:
        # On failure, retain workspace for manual secure cleanup; never hide a partial result.
        raise
