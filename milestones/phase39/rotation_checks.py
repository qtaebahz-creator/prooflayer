"""Strict Phase39 certificate identity/issuer and failure checks (disposable only)."""
from __future__ import annotations
import hashlib
import ssl
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import ExtensionOID, NameOID

def certificate_fingerprint(cert_pem: bytes) -> str:
    cert=x509.load_pem_x509_certificate(cert_pem)
    return cert.fingerprint(hashes.SHA256()).hex()

def validate_disposable_certificate(cert_pem: bytes, *, expected_name: str='localhost') -> str:
    cert=x509.load_pem_x509_certificate(cert_pem)
    san=cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
    dns=san.get_values_for_type(x509.DNSName)
    if dns!=[expected_name]:
        raise ValueError('unexpected SAN; only localhost accepted')
    # Production trust and revocation are expressly not assessed here.
    return cert.fingerprint(hashes.SHA256()).hex()

def assert_changed(original: str, rotated: str) -> None:
    if len(original)!=64 or len(rotated)!=64 or original==rotated:
        raise ValueError('rotation did not issue a distinct certificate')

def assert_restored(original: str, restored: str) -> None:
    if original!=restored:
        raise ValueError('rollback did not restore original certificate')
