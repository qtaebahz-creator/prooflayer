"""Phase49 trust root tests: fail-closed scoped authorization and lifecycle."""
import copy,datetime as dt,json,tempfile,unittest
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from milestones.phase49.trust import (SCHEMA,SCOPE,ALLOWED,UTC,authorize,fingerprint,initial_registry,
                            sign_registry,verify_registry,rotate,revoke,validate_registry,
                            verify_signed_release_attestations, key_row,utc_string)
ROOT=Path(__file__).resolve().parents[1]

def keys():
    k=Ed25519PrivateKey.generate()
    return (k.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption()),
            k.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo))

class Phase49TrustTests(unittest.TestCase):
    def setUp(self):
        self.rpriv,self.rpub=keys();self.apriv,self.apub=keys();self.bpriv,self.bpub=keys()
        self.now=dt.datetime(2026,11,11,12,tzinfo=UTC)
        self.start='2026-11-10T00:00:00Z';self.end='2027-11-11T00:00:00Z'
        self.reg=initial_registry(self.rpub,self.apub,self.start,self.end)
        self.signed=sign_registry(self.reg,self.rpriv,self.rpub)
    def test_01_registry_verifies(self):self.assertEqual(verify_registry(self.signed,self.rpub),self.reg)
    def test_02_scope_authorizes(self):
        for scope in ALLOWED:self.assertTrue(authorize(self.reg,self.apub,scope,self.now))
    def test_03_no_private_key_embedded(self):
        serialized=json.dumps(self.signed)
        self.assertNotIn('PRIVATE KEY',serialized)
        self.assertNotIn('signing-private.pem',serialized)
    def test_04_reject_wrong_root(self):
        with self.assertRaisesRegex(ValueError,'untrusted root'):verify_registry(self.signed,self.bpub)
    def test_05_signature_tamper(self):
        s=copy.deepcopy(self.signed);s['registry']['sequence']=9
        with self.assertRaisesRegex(ValueError,'signature'):verify_registry(s,self.rpub)
    def test_06_forged_signature(self):
        s=copy.deepcopy(self.signed);s['root_signature_b64']='AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=='
        with self.assertRaises(ValueError):verify_registry(s,self.rpub)
    def test_07_root_key_pair_must_match(self):
        with self.assertRaisesRegex(ValueError,'trust anchor'):sign_registry(self.reg,self.bpriv,self.rpub)
    def test_08_release_and_root_distinct(self):
        with self.assertRaisesRegex(ValueError,'must differ'):initial_registry(self.rpub,self.rpub,self.start,self.end)
    def test_09_revoke_fails_closed(self):
        reg=revoke(self.reg,self.apub)
        verify_registry(sign_registry(reg,self.rpriv,self.rpub),self.rpub)
        with self.assertRaisesRegex(ValueError,'revoked'):authorize(reg,self.apub,'phase46.release',self.now)
    def test_10_rotation_revokes_old(self):
        reg=rotate(self.reg,self.apub,self.bpub,self.start,self.end)
        self.assertEqual(reg['sequence'],2)
        self.assertTrue(authorize(reg,self.bpub,'milestones.phase48.provenance',self.now))
        with self.assertRaisesRegex(ValueError,'revoked'):authorize(reg,self.apub,'milestones.phase48.provenance',self.now)
    def test_11_double_rotation_rejected(self):
        reg=rotate(self.reg,self.apub,self.bpub,self.start,self.end)
        with self.assertRaisesRegex(ValueError,'not active'):rotate(reg,self.apub,self.rpub,self.start,self.end)
    def test_12_same_key_rotation_rejected(self):
        with self.assertRaisesRegex(ValueError,'distinct'):rotate(self.reg,self.apub,self.apub,self.start,self.end)
    def test_13_expired_key(self):
        with self.assertRaisesRegex(ValueError,'validity'):authorize(self.reg,self.apub,'phase46.release',dt.datetime(2028,1,1,tzinfo=UTC))
    def test_14_key_not_yet_valid(self):
        with self.assertRaisesRegex(ValueError,'validity'):authorize(self.reg,self.apub,'milestones.phase47.sbom',dt.datetime(2020,1,1,tzinfo=UTC))
    def test_15_reject_scope_escalation(self):
        r=copy.deepcopy(self.reg);r['keys'][0]['scopes']=['phase46.release','production.admin']
        with self.assertRaisesRegex(ValueError,'scope'):validate_registry(r)
    def test_16_reject_scope_denied(self):
        r=copy.deepcopy(self.reg);r['keys'][0]['scopes']=['phase46.release']
        with self.assertRaisesRegex(ValueError,'scope'):authorize(r,self.apub,'milestones.phase47.sbom',self.now)
    def test_17_reject_unknown_signer(self):
        with self.assertRaisesRegex(ValueError,'not in trusted'):authorize(self.reg,self.bpub,'phase46.release',self.now)
    def test_18_key_identity_matches_all_artifacts(self):
        att={'signer_public_key_fingerprint':fingerprint(self.apub)}
        self.assertTrue(verify_signed_release_attestations(self.reg,self.apub,att,att,att,self.now))
    def test_19_upstream_signer_mismatch(self):
        a={'signer_public_key_fingerprint':fingerprint(self.apub)}
        b={'signer_public_key_fingerprint':fingerprint(self.bpub)}
        with self.assertRaisesRegex(ValueError,'identity mismatch'):
            verify_signed_release_attestations(self.reg,self.apub,a,a,b,self.now)
    def test_20_unauthorized_root_cannot_sign_rotation(self):
        rot=rotate(self.reg,self.apub,self.bpub,self.start,self.end)
        with self.assertRaises(ValueError):sign_registry(rot,self.bpriv,self.rpub)
    def test_21_reject_duplicate_registry_keys(self):
        r=copy.deepcopy(self.reg);r['keys'].append(r['keys'][0])
        with self.assertRaisesRegex(ValueError,'duplicate'):validate_registry(r)
    def test_22_unsupported_timestamp(self):
        with self.assertRaisesRegex(ValueError,'timestamp'):key_row(self.apub,['phase46.release'],'yesterday',self.end)
    def test_23_no_production_claim(self):
        r=copy.deepcopy(self.reg);r['production_ready']=True
        with self.assertRaisesRegex(ValueError,'scope'):validate_registry(r)
    def test_24_signed_revoke_verified(self):
        r=revoke(self.reg,self.apub)
        self.assertEqual(verify_registry(sign_registry(r,self.rpriv,self.rpub),self.rpub),r)
    def test_25_missing_phase49_artifact_not_claimed(self):
        self.assertTrue((ROOT/'scripts/run-phase49-trust.py').is_file())
        self.assertTrue((ROOT/'milestones/phase49/phase49_gate.py').is_file())
    def test_26_independent_root_mandatory(self):
        self.assertNotEqual(fingerprint(self.rpub),fingerprint(self.apub))
    def test_27_trust_registry_requires_exact_fields(self):
        r=copy.deepcopy(self.reg);r['backdoor']=True
        with self.assertRaisesRegex(ValueError,'malformed registry'):validate_registry(r)
    def test_28_clock_time_zone_required(self):
        with self.assertRaisesRegex(ValueError,'timezone'):authorize(self.reg,self.apub,'milestones.phase47.sbom',dt.datetime(2026,11,11))
    def test_29_rotation_does_not_grant_new_scopes(self):
        r=copy.deepcopy(self.reg);r['keys'][0]['scopes']=['phase46.release']
        rr=rotate(r,self.apub,self.bpub,self.start,self.end)
        self.assertEqual(next(k for k in rr['keys'] if k['fingerprint']==fingerprint(self.bpub))['scopes'],['phase46.release'])
    def test_30_rollback_limitation_documented(self):
        doc=(ROOT/'milestones/phase49/README.md').read_text(encoding='utf-8').lower()
        self.assertIn('rollback',doc)
        self.assertIn('production remains blocked',doc)

if __name__=='__main__':unittest.main()
