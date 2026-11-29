"""Phase48 deterministic local material provenance / signature unit tests."""
import copy, json, tempfile, unittest
from unittest.mock import patch
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from milestones.phase48.provenance import (SCHEMA,SCOPE,OPEN_BLOCKERS,MATERIALS,EVIDENCE,
    material_hashes,evidence_hashes,inspect_identity,build_observation,
    validate_observation,sign_observation,verify_observation,verify_upstream)

ROOT=Path(__file__).resolve().parents[1]
ZERO='0'*64

class Phase48ProvenanceTests(unittest.TestCase):
    def setUp(self):
        self.key=Ed25519PrivateKey.generate()
        self.priv=self.key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
        self.pub=self.key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
        self.images={role:{'tag':tag,'image_id':'sha256:'+ZERO,'user':('101:101' if role=='proxy' else ''),'config_digest':ZERO}
                     for role,tag in __import__('milestones.phase47.sbom',fromlist=['IMAGES']).IMAGES.items()}
        self.docker={'Client':{'Version':'29.9.2'},'Server':{'Version':'29.9.2'}}
        self.trivy='Version: 0.76.2'
    def obs(self):return build_observation(ROOT,self.images,self.docker,self.trivy)
    def test_01_all_materials_exist(self):self.assertEqual(set(material_hashes(ROOT)),set(MATERIALS))
    def test_02_source_list_includes_docker_builds(self):
        self.assertIn('milestones/phase47/Dockerfile.postgres-gosu-patched',MATERIALS)
        self.assertIn('milestones/phase32/Dockerfile.backend',MATERIALS)
        self.assertIn('milestones/phase43/Dockerfile.nginx-rootless-https',MATERIALS)
    def test_03_attestation_shape(self):
        with patch('milestones.phase48.provenance.evidence_hashes',return_value={p:ZERO for p in EVIDENCE}):
            obs=self.obs()
        self.assertEqual(obs['schema'],SCHEMA)
        self.assertEqual(obs['scope'],SCOPE)
        self.assertFalse(obs['production_ready'])
        self.assertEqual(set(obs['evidence']),set(EVIDENCE))
    def test_04_explicit_blockers(self):
        self.assertTrue(any('git tag' in s for s in OPEN_BLOCKERS))
        self.assertTrue(any('digest-pinned' in s for s in OPEN_BLOCKERS))
    def test_05_missing_local_evidence_rejected(self):
        with self.assertRaises(ValueError):self.obs()
    def test_06_mutated_file_detected_without_local_evidence(self):
        first=material_hashes(ROOT)
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            # Cannot use source directory symlink as safe_file rejects symlinks.
            target=root/'milestones/phase47';target.mkdir(parents=True)
            (target/'sbom.py').write_bytes(b'corrupt')
            with self.assertRaises(ValueError):material_hashes(root)
        self.assertEqual(first,material_hashes(ROOT))
    def test_07_wrong_image_set_rejected(self):
        with self.assertRaisesRegex(ValueError,'image set'):build_observation(ROOT,{},self.docker,self.trivy)
    def test_08_invalid_image_id_rejected(self):
        images=copy.deepcopy(self.images);images['postgres']['image_id']='latest'
        with self.assertRaisesRegex(ValueError,'identity'):build_observation(ROOT,images,self.docker,self.trivy)
    def test_09_nginx_must_be_rootless(self):
        images=copy.deepcopy(self.images);images['proxy']['user']='0:0'
        with self.assertRaisesRegex(ValueError,'rootless'):build_observation(ROOT,images,self.docker,self.trivy)
    def test_10_wrong_trivy_version_rejected(self):
        with self.assertRaisesRegex(ValueError,'Trivy'):build_observation(ROOT,self.images,self.docker,'garbage')
    def test_11_docker_version_missing_rejected(self):
        with self.assertRaisesRegex(ValueError,'Docker'):build_observation(ROOT,self.images,{'Client':{}},self.trivy)
    def test_12_inspect_identity_ok(self):
        row=inspect_identity([{'Id':'sha256:'+ZERO,'Config':{'User':'101:101','Labels':{},'Cmd':['nginx']}}])
        self.assertEqual(row['image_id'],'sha256:'+ZERO)
        self.assertEqual(row['user'],'101:101')
    def test_13_inspect_identity_no_config(self):
        with self.assertRaisesRegex(ValueError,'configuration'):inspect_identity([{'Id':'sha256:'+ZERO}])
    def test_14_inspect_identity_malformed(self):
        with self.assertRaises(ValueError):inspect_identity([{'Id':'latest','Config':{}}])
    def test_15_signature_valid_format(self):
        signed=sign_observation({'schema':SCHEMA,'scope':SCOPE,'production_ready':False},self.priv)
        self.assertIn('signature_b64',signed)
        self.assertEqual(len(__import__('base64').b64decode(signed['signature_b64'])),64)
    def test_16_signing_production_claim_rejected(self):
        with self.assertRaisesRegex(ValueError,'invalid observation'):sign_observation({'schema':SCHEMA,'scope':SCOPE,'production_ready':True},self.priv)
    def test_17_untrusted_signer_rejected(self):
        signed=sign_observation({'schema':SCHEMA,'scope':SCOPE,'production_ready':False},self.priv)
        other=Ed25519PrivateKey.generate().public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
        with self.assertRaisesRegex(ValueError,'untrusted signer'):verify_observation(signed,other,ROOT,self.images,self.docker,self.trivy)
    def test_18_tampered_signature_rejected(self):
        signed=sign_observation({'schema':SCHEMA,'scope':SCOPE,'production_ready':False},self.priv)
        signed['attestation']['tampered']=1
        with self.assertRaisesRegex(ValueError,'signature invalid'):verify_observation(signed,self.pub,ROOT,self.images,self.docker,self.trivy)
    def test_19_upstream_missing_signature_rejected(self):
        with self.assertRaises(ValueError):verify_upstream(ROOT,self.pub,self.images)
    def test_20_no_private_keys_shipped(self):
        self.assertNotIn('BEGIN PRIVATE KEY',(ROOT/'milestones/phase48/provenance.py').read_text())
    def test_21_runner_exists(self):
        self.assertTrue((ROOT/'scripts/run-phase48-provenance.py').is_file())
    def test_22_schema_not_claiming_independent_builder(self):
        self.assertIn('LOCAL_OBSERVATION_NOT_INDEPENDENT_BUILD_PROOF',(ROOT/'milestones/phase48/provenance.py').read_text())
    def test_23_successful_signature_with_matching_materials(self):
        fake={p:ZERO for p in EVIDENCE}
        with patch('milestones.phase48.provenance.evidence_hashes',return_value=fake):
            report=self.obs()
            signed=sign_observation(report,self.priv)
            self.assertTrue(verify_observation(signed,self.pub,ROOT,self.images,self.docker,self.trivy))
    def test_24_image_drift_rejected_after_signature(self):
        fake={p:ZERO for p in EVIDENCE}
        with patch('milestones.phase48.provenance.evidence_hashes',return_value=fake):
            report=self.obs(); signed=sign_observation(report,self.priv)
            changed=copy.deepcopy(self.images);changed['postgres']['image_id']='sha256:'+('1'*64)
            with self.assertRaisesRegex(ValueError,'provenance drift'):
                verify_observation(signed,self.pub,ROOT,changed,self.docker,self.trivy)
    def test_25_tool_version_drift_rejected(self):
        fake={p:ZERO for p in EVIDENCE}
        with patch('milestones.phase48.provenance.evidence_hashes',return_value=fake):
            report=self.obs(); signed=sign_observation(report,self.priv)
            with self.assertRaisesRegex(ValueError,'provenance drift'):
                verify_observation(signed,self.pub,ROOT,self.images,self.docker,'Version: 0.76.3')
    def test_26_explicit_test_source_hash(self):
        self.assertIn('tests/test_phase48_provenance.py',MATERIALS)
