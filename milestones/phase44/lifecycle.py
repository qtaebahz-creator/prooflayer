"""Pure Phase44 checks. Never output the certificate private key."""
import hashlib,re
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec,rsa

VOLUME_RE=re.compile(r'prooflayer-phase43-tls-[a-f0-9]{16}\Z')

def check_stage_args(volume):
    return isinstance(volume,str) and VOLUME_RE.fullmatch(volume) is not None

def fingerprint_der(cert):
    return hashlib.sha256(x509.load_pem_x509_certificate(cert).public_bytes(serialization.Encoding.DER)).hexdigest()

def validate_pair(cert,key):
    try:
        c=x509.load_pem_x509_certificate(cert)
        k=serialization.load_pem_private_key(key,password=None)
        public=c.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
        local=k.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
    except (ValueError,TypeError,OverflowError) as exc:
        raise ValueError('invalid disposable certificate/key encoding') from exc
    if public!=local:raise ValueError('certificate/private key mismatch')
    return fingerprint_der(cert)
