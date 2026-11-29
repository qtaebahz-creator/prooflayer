"""Generate short-lived, disposable Phase72 lab-only CA/server/client PEM files.

Never use generated material for production. Caller must remove temporary folder.
"""
from __future__ import annotations
import datetime as dt
from pathlib import Path
import secrets
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID


def generate(directory):
    directory=Path(directory);directory.mkdir(parents=True,exist_ok=True)
    now=dt.datetime.now(dt.timezone.utc)
    key=ec.generate_private_key(ec.SECP256R1())
    subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'ProofLayer-Phase72-DISPOSABLE-CA')])
    ca=(x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now-dt.timedelta(minutes=5)).not_valid_after(now+dt.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),critical=False)
        .add_extension(x509.KeyUsage(digital_signature=True,key_encipherment=False,content_commitment=False,
            data_encipherment=False,key_agreement=False,key_cert_sign=True,crl_sign=True,
            encipher_only=False,decipher_only=False),critical=True)
        .sign(key,hashes.SHA256()))
    def save(path,data):
        path=directory/path
        path.write_bytes(data)
        try:path.chmod(0o600)
        except OSError:pass
        return path
    ca_file=save('ca.crt',ca.public_bytes(serialization.Encoding.PEM))
    def entity(name,server):
        private=ec.generate_private_key(ec.SECP256R1())
        # etcd's HTTP gRPC-Gateway cannot use TLS Common Name authentication.
        # etcd's embedded gateway also dials its own gRPC listener as a TLS
        # client using the server certificate, so SERVER cert needs both EKUs.
        # This is a lab-specific leaf; never reuse it in production.
        # Keep X.509 mutual TLS identity in SAN/organization and require a
        # separate etcd RBAC password/token for application authorization.
        subj=x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME,'ProofLayer-Phase72-Disposable')])
        cert=(x509.CertificateBuilder().subject_name(subj).issuer_name(subject)
         .public_key(private.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now-dt.timedelta(minutes=5)).not_valid_after(now+dt.timedelta(hours=12))
         .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(private.public_key()),critical=False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()),critical=False)
         .add_extension(x509.ExtendedKeyUsage(
             [ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]
             if server else [ExtendedKeyUsageOID.CLIENT_AUTH]),critical=False)
         .add_extension(x509.SubjectAlternativeName([x509.DNSName(h) for h in ('etcd1','etcd2','etcd3','p74-proxy','p75-pre','p75-post','p75-delay')] if server else [x509.DNSName('phase72-probe')]),critical=False)
         .sign(key,hashes.SHA256()))
        save(name+'.crt',cert.public_bytes(serialization.Encoding.PEM))
        save(name+'.key',private.private_bytes(serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
    entity('server',True)
    entity('phase72-writer',False)
    (directory/'probe.crt').write_bytes((directory/'phase72-writer.crt').read_bytes())
    (directory/'probe.key').write_bytes((directory/'phase72-writer.key').read_bytes())
    # Peers use a separate client-auth leaf and distinct server-auth leaf would be ideal;
    # for this lab issue a combined-usage peer/server cert with SANs for the three peers.
    peerkey=ec.generate_private_key(ec.SECP256R1())
    peersubj=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'Phase72-lab-peer')])
    peercert=(x509.CertificateBuilder().subject_name(peersubj).issuer_name(subject)
     .public_key(peerkey.public_key()).serial_number(x509.random_serial_number())
     .not_valid_before(now-dt.timedelta(minutes=5)).not_valid_after(now+dt.timedelta(hours=12))
     .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(peerkey.public_key()),critical=False)
     .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()),critical=False)
     .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH,ExtendedKeyUsageOID.CLIENT_AUTH]),critical=False)
     .add_extension(x509.SubjectAlternativeName([x509.DNSName(h) for h in ('etcd1','etcd2','etcd3')]),critical=False)
     .sign(key,hashes.SHA256()))
    save('peer.crt',peercert.public_bytes(serialization.Encoding.PEM))
    save('peer.key',peerkey.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
    return {'ca':str(ca_file),'root_password':secrets.token_urlsafe(24),
            'writer_password':secrets.token_urlsafe(24)}
