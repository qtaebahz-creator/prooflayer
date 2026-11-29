"""Local disposable encrypted PostgreSQL archive, v1.

AES-256-GCM authenticated 1 MiB frames, per-frame nonce + authenticated terminal.
Not a cloud KMS, remote backup, or continuously monitored production scheme.
"""
from __future__ import annotations
import hashlib, hmac, io, json, os, struct
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC=b'PROOFLAYER-P50-ENC1\x00'
CHUNK=1024*1024
MAX_CHUNK=CHUNK+16
FRAME_END=0xffffffff

class InvalidArchive(ValueError): pass

def write_exact(out,data):
    out.write(data)

def read_exact(stream,count):
    if count<0 or count>CHUNK+64: raise InvalidArchive('invalid frame length')
    data=stream.read(count)
    if len(data)!=count: raise InvalidArchive('truncated encrypted archive')
    return data

def encrypted_stream(source,output,key:bytes,context:bytes=b'prooflayer-phase50-disposable-pg-dump'):
    if len(key)!=32: raise ValueError('AES-256 key must be exactly 32 bytes')
    if not (1<=len(context)<=2048):raise ValueError('invalid context')
    salt=os.urandom(8)
    header=MAGIC+struct.pack('>H',len(context))+context+salt
    output.write(header)
    aad_root=hashlib.sha256(header).digest()
    cipher=AESGCM(key)
    digest=hashlib.sha256(); size=0; frames=0
    while True:
        plain=source.read(CHUNK)
        if not plain: break
        if frames>=FRAME_END-1:raise ValueError('archive frame capacity exceeded')
        digest.update(plain);size+=len(plain)
        seq=struct.pack('>I',frames)
        c=cipher.encrypt(salt+seq,plain,aad_root+seq+b'D')
        output.write(seq+struct.pack('>I',len(c))+c)
        frames+=1
    seq=struct.pack('>I',FRAME_END)
    final=struct.pack('>QI',size,frames)+digest.digest()
    c=cipher.encrypt(salt+seq,final,aad_root+seq+b'F')
    output.write(seq+struct.pack('>I',len(c))+c)
    return {'plaintext_bytes':size,'chunks':frames,'plaintext_sha256':digest.hexdigest()}

def decrypted_stream(source,key:bytes,output):
    if len(key)!=32:raise InvalidArchive('invalid key size')
    magic=read_exact(source,len(MAGIC))
    if magic!=MAGIC:raise InvalidArchive('unsupported encrypted archive format')
    context_size=struct.unpack('>H',read_exact(source,2))[0]
    if not (1<=context_size<=2048):raise InvalidArchive('invalid archive context')
    context=read_exact(source,context_size);salt=read_exact(source,8)
    header=magic+struct.pack('>H',context_size)+context+salt
    aad_root=hashlib.sha256(header).digest()
    cipher=AESGCM(key); digest=hashlib.sha256(); frames=0;size=0
    while True:
        seq=read_exact(source,4); length=struct.unpack('>I',read_exact(source,4))[0]
        if length<16 or length>MAX_CHUNK:raise InvalidArchive('invalid ciphertext frame size')
        ciphertext=read_exact(source,length)
        frame_no=struct.unpack('>I',seq)[0]
        if frame_no!=FRAME_END and frame_no!=frames:raise InvalidArchive('out-of-order encrypted frame')
        try:plaintext=cipher.decrypt(salt+seq,ciphertext,aad_root+seq+(b'F' if frame_no==FRAME_END else b'D'))
        except Exception as exc:raise InvalidArchive('archive authentication failed') from exc
        if frame_no==FRAME_END:
            if len(plaintext)!=44:raise InvalidArchive('invalid final archive frame')
            expected_size,expected_frames=struct.unpack('>QI',plaintext[:12]); expected_digest=plaintext[12:]
            if expected_size!=size or expected_frames!=frames or not hmac.compare_digest(expected_digest,digest.digest()):
                raise InvalidArchive('archive completion hash mismatch')
            if source.read(1):raise InvalidArchive('trailing data after final archive frame')
            return {'plaintext_bytes':size,'chunks':frames,'plaintext_sha256':digest.hexdigest(),'context':context.decode('utf-8',errors='replace')}
        if not plaintext or len(plaintext)>CHUNK:raise InvalidArchive('invalid plaintext frame size')
        output.write(plaintext)
        digest.update(plaintext);size+=len(plaintext);frames+=1


def verify_archive(path:Path,key:bytes):
    # Authenticate entire archive without storing plaintext or sending it to a restore process.
    class Discard:
        def write(self,chunk):return len(chunk)
    with path.open('rb') as source:return decrypted_stream(source,key,Discard())

def create_key(path:Path):
    path=Path(path)
    if path.is_symlink() or path.exists():raise FileExistsError('key file already exists; refusing overwrite')
    if not path.parent.is_dir():raise FileNotFoundError('create external key directory first')
    descriptor=os.open(str(path),os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    try:
        with os.fdopen(descriptor,'wb') as out:
            out.write(os.urandom(32));out.flush();os.fsync(out.fileno())
    except BaseException:
        try:path.unlink(missing_ok=True)
        finally:raise

def read_key(path:Path):
    path=Path(path)
    if path.is_symlink() or not path.is_file():raise ValueError('missing or linked external key')
    key=path.read_bytes()
    if len(key)!=32:raise ValueError('invalid external key length')
    return key
