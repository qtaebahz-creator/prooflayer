import copy, importlib.util, json, tempfile, unittest
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('phase46mod',ROOT/'milestones/phase46/signing.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class Phase46SigningTests(unittest.TestCase):
    def setUp(self):
        self.k=Ed25519PrivateKey.generate()
        self.priv=self.k.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
        self.pub=self.k.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
        self.d={'schema':'prooflayer.phase46.attestation.v1','scope':'DISPOSABLE_ONLY',
                'source_sha256':'a'*64,'phase45_evidence_sha256':'b'*64,'image_id':'sha256:'+'c'*64,
                'base_ref':'nginx:stable-alpine@sha256:'+'d'*64}
        self.s=m.sign_attestation(self.d,self.priv)
    def test_canonical_order_independent(self):
        self.assertEqual(m.canonical(self.d),m.canonical(dict(reversed(list(self.d.items())))))
    def test_signature_valid(self):
        self.k.public_key().verify(__import__('base64').b64decode(self.s['signature_b64']),m.canonical(self.d))
    def test_tampered_source_rejected(self):
        d=copy.deepcopy(self.s);d['attestation']['source_sha256']='e'*64
        with self.assertRaises(ValueError):m.verify_bundle(d,self.pub,ROOT,{}, {})
    def test_tampered_image_rejected(self):
        d=copy.deepcopy(self.s);d['attestation']['image_id']='sha256:'+'e'*64
        with self.assertRaises(ValueError):m.verify_bundle(d,self.pub,ROOT,{}, {})
    def test_tampered_evidence_rejected(self):
        d=copy.deepcopy(self.s);d['attestation']['phase45_evidence_sha256']='e'*64
        with self.assertRaises(ValueError):m.verify_bundle(d,self.pub,ROOT,{}, {})
    def test_wrong_public_key_rejected(self):
        other=Ed25519PrivateKey.generate().public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
        with self.assertRaises(ValueError):m.verify_bundle(self.s,other,ROOT,{}, {})
    def test_truncated_signature_rejected(self):
        d=copy.deepcopy(self.s);d['signature_b64']='YQ=='
        with self.assertRaises(ValueError):m.verify_bundle(d,self.pub,ROOT,{}, {})
    def test_no_unapproved_fields(self):
        d=dict(self.d);d['production_ready']=True
        with self.assertRaises(ValueError):m.sign_attestation(d,self.priv)
    def test_wrong_scope_rejected(self):
        d=dict(self.d);d['scope']='PRODUCTION'
        with self.assertRaises(ValueError):m.sign_attestation(d,self.priv)
    def test_bad_image_rejected(self):
        d=dict(self.d);d['image_id']='latest'
        with self.assertRaises(ValueError):m.sign_attestation(d,self.priv)
    def test_private_key_not_in_project(self):
        with self.assertRaises(ValueError):m.create_keys(ROOT/'milestones/phase46'/'dangerous-keydir')
    def test_existing_key_directory_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ValueError):m.create_keys(Path(d))
    def test_key_generation(self):
        with tempfile.TemporaryDirectory() as d:
            target=Path(d)/'trust'
            fingerprint=m.create_keys(target)
            self.assertEqual(fingerprint,m.public_fingerprint(serialization.load_pem_public_key((target/'trusted-public.pem').read_bytes())))
            self.assertTrue((target/'signing-private.pem').is_file())
    def test_stale_or_failed_phase45_evidence_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ValueError):m.build_attestation(Path(d),{'id':self.d['image_id'],'base':self.d['base_ref']}, {'phase':45,'evidence':'BLOCKED'})
    def test_signature_deterministic(self):
        self.assertEqual(m.sign_attestation(self.d,self.priv)['signature_b64'],self.s['signature_b64'])
    def test_no_embedded_private_key_material(self):
        source=(ROOT/'milestones/phase46/signing.py').read_text()+(ROOT/'milestones/phase46/phase46_gate.py').read_text()
        self.assertNotIn('BEGIN PRIVATE KEY',source)
    def test_gate_has_hard_production_block(self):
        source=(ROOT/'milestones/phase46/phase46_gate.py').read_text()
        self.assertIn("'production':'BLOCKED'",source)
        self.assertIn("'production_ready':False",source)
