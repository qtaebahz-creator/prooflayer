"""Disposably generate local-only test PKI; NOT for an actual host deployment."""
from datetime import datetime,timedelta,timezone
from pathlib import Path
import ipaddress,os
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID

def build_lab_fixture(dest,topology,node):
    dest=Path(dest);dest.mkdir()
    ip=ipaddress.ip_address(next(x for x in topology['members'] if x['id']==node)['advertise_ip'])
    san=next(x for x in topology['members'] if x['id']==node)['peer_dns_san']
    t=datetime.now(timezone.utc)
    cak=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    can=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'Phase83-Disposable-CA')])
    ca=x509.CertificateBuilder().subject_name(can).issuer_name(can).public_key(cak.public_key()).serial_number(x509.random_serial_number()).not_valid_before(t-timedelta(hours=1)).not_valid_after(t+timedelta(days=1)).add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True).sign(cak,hashes.SHA256())
    (dest/'ca.crt').write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    for prefix in ('server','peer'):
        k=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        name=x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME,'Disposable-'+prefix)])
        cert=x509.CertificateBuilder().subject_name(name).issuer_name(can).public_key(k.public_key()).serial_number(x509.random_serial_number()).not_valid_before(t-timedelta(hours=1)).not_valid_after(t+timedelta(hours=6)).add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True).add_extension(x509.SubjectAlternativeName([x509.IPAddress(ip),x509.DNSName(san)]),critical=False).add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH,ExtendedKeyUsageOID.CLIENT_AUTH]),critical=False).sign(cak,hashes.SHA256())
        (dest/(prefix+'.crt')).write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        f=dest/(prefix+'.key');f.write_bytes(k.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        if os.name=='posix':f.chmod(0o600)
