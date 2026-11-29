"""Phase47 pure-unit regressions; Docker integration remains operator-verified."""
import copy, json, tempfile, unittest
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from milestones.phase47.sbom import (IMAGES, image_identity, json_evidence_bytes, locked_wheels, python_sbom,
    validate_python_sbom, validate_image_sbom, validate_vulnerabilities, signed_index,
    verify_index, read_manifest, sha)

ROOT=Path(__file__).resolve().parents[1]

class Phase47SBOMTests(unittest.TestCase):
    def setUp(self):
        self.w=locked_wheels(ROOT)
    def test_01_all_six_wheels_present(self):self.assertEqual(len(self.w),6)
    def test_02_wheels_match_lock(self):self.assertTrue(validate_python_sbom(python_sbom(self.w),self.w))
    def test_03_locked_hash_protected(self):
        doc=python_sbom(self.w);doc['components'][0]['hashes'][0]['content']='0'*64
        with self.assertRaises(ValueError):validate_python_sbom(doc,self.w)
    def test_04_unpinned_lock_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            tmp=Path(folder);(tmp/'milestones/phase28/alpine-wheelhouse').mkdir(parents=True)
            (tmp/'milestones/phase28/requirements-alpine-py312.lock').write_text('example==1.0\n')
            with self.assertRaises(ValueError):locked_wheels(tmp)
    def test_05_unexpected_wheel_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            tmp=Path(folder);(tmp/'milestones/phase28/alpine-wheelhouse').mkdir(parents=True)
            (tmp/'milestones/phase28/requirements-alpine-py312.lock').write_text('a==1.0 --hash=sha256:'+('0'*64)+'\n')
            (tmp/'milestones/phase28/alpine-wheelhouse/other-1.0-py3-none-any.whl').write_bytes(b'x')
            with self.assertRaises(ValueError):locked_wheels(tmp)
    def test_06_missing_image_components_rejected(self):
        with self.assertRaises(ValueError):validate_image_sbom({'bomFormat':'CycloneDX','specVersion':'1.5','components':[]})
    def test_07_malformed_sbom_rejected(self):
        with self.assertRaises(ValueError):validate_image_sbom({'bomFormat':'SPDX','components':[{'name':'a'}]})
    def test_08_duplicate_bom_refs_rejected(self):
        doc={'bomFormat':'CycloneDX','specVersion':'1.5','components':[{'type':'library','name':'a','bom-ref':'X'},{'type':'library','name':'b','bom-ref':'X'}]}
        with self.assertRaises(ValueError):validate_image_sbom(doc)
    def test_09_valid_image_sbom(self):
        doc={'bomFormat':'CycloneDX','specVersion':'1.6','components':[{'type':'library','name':'alpine','version':'3.24'}]}
        self.assertEqual(validate_image_sbom(doc),1)
    def test_10_high_finding_rejected(self):
        with self.assertRaises(ValueError):validate_vulnerabilities({'Results':[{'Vulnerabilities':[{'VulnerabilityID':'CVE-TEST','Severity':'HIGH'}]}]})
    def test_11_unknown_finding_rejected(self):
        with self.assertRaises(ValueError):validate_vulnerabilities({'Results':[{'Vulnerabilities':[{'VulnerabilityID':'CVE-TEST'}]}]})
    def test_12_medium_finding_inventory(self):
        self.assertEqual(validate_vulnerabilities({'Results':[{'Vulnerabilities':[{'VulnerabilityID':'CVE-TEST','Severity':'MEDIUM'}]}]}),[{'id':'CVE-TEST','severity':'MEDIUM'}])
    def test_13_missing_vuln_scan_rejected(self):
        with self.assertRaises(ValueError):validate_vulnerabilities({'Results':[]})
    def test_14_malformed_image_identity_rejected(self):
        with self.assertRaises(ValueError):image_identity([{'Id':'latest'}])
    def test_15_signed_index_is_ed25519(self):
        private=Ed25519PrivateKey.generate()
        pem=private.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
        doc={'schema':'test','role':'sbom'}
        signed=signed_index(doc,pem)
        self.assertEqual(signed['attestation'],doc)
        self.assertEqual(len(__import__('base64').b64decode(signed['signature_b64'])),64)
    def test_16_reject_production_scope(self):
        with self.assertRaises(ValueError):read_manifest(ROOT,{'schema':'wrong'}, {})
    def test_17_reject_untrusted_pubkey(self):
        from milestones.phase47.sbom import verify_index
        private=Ed25519PrivateKey.generate()
        pem=private.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
        signed=signed_index({'schema':'test'},pem)
        other=Ed25519PrivateKey.generate().public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
        with self.assertRaises(ValueError):verify_index(signed,other,ROOT,{})
    def test_18_reject_changed_signature(self):
        from milestones.phase47.sbom import verify_index
        private=Ed25519PrivateKey.generate()
        pem=private.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
        signed=signed_index({'schema':'test'},pem);signed['attestation']['schema']='changed'
        pub=private.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
        with self.assertRaises(ValueError):verify_index(signed,pub,ROOT,{})
    def test_19_index_includes_three_expected_images(self):self.assertEqual(set(IMAGES),{'backend','postgres','proxy'})
    def test_20_no_private_key_in_phase47_source(self):
        self.assertNotIn('BEGIN PRIVATE KEY', (ROOT/'milestones/phase47/sbom.py').read_text())

class Phase47CycloneDX17CompatTests(unittest.TestCase):
    def test_21_trivy_cyclonedx_17_supported(self):
        doc={'bomFormat':'CycloneDX','specVersion':'1.7',
             'components':[{'type':'library','name':'openssl','version':'3.5.0',
                             'bom-ref':'pkg:apk/alpine/openssl@3.5.0'}]}
        self.assertEqual(validate_image_sbom(doc),1)

    def test_22_future_unreviewed_spec_rejected(self):
        doc={'bomFormat':'CycloneDX','specVersion':'1.8',
             'components':[{'type':'library','name':'openssl'}]}
        with self.assertRaisesRegex(ValueError,'invalid CycloneDX'):
            validate_image_sbom(doc)

    def test_23_non_cyclonedx_format_rejected_even_with_17(self):
        doc={'bomFormat':'SPDX','specVersion':'1.7',
             'components':[{'type':'library','name':'openssl'}]}
        with self.assertRaisesRegex(ValueError,'invalid CycloneDX'):
            validate_image_sbom(doc)

class Phase47WindowsEvidenceBytesTests(unittest.TestCase):
    def test_24_utf8_lf_hash_matches_exact_disk_content(self):
        document={'bomFormat':'CycloneDX','specVersion':'1.7','components':[{'type':'library','name':'مكتبة'}]}
        payload=json_evidence_bytes(document)
        with tempfile.TemporaryDirectory() as folder:
            target=Path(folder)/'test.cdx.json'
            target.write_bytes(payload)
            self.assertEqual(sha(target.read_bytes()),sha(payload))
            self.assertIn('مكتبة'.encode('utf-8'),payload)
            self.assertNotIn(b'\r\n',payload)
            self.assertTrue(payload.endswith(b'\n'))

    def test_25_generator_uses_binary_writes_to_avoid_windows_crlf_drift(self):
        generator=(ROOT/'milestones/phase47/phase47_gate.py').read_text(encoding='utf-8')
        self.assertIn('path.write_bytes(json_evidence_bytes(obj))',generator)
        self.assertIn('sb_bytes=json_evidence_bytes(sb)',generator)
        self.assertIn('scan_bytes=json_evidence_bytes(scan)',generator)
        self.assertNotIn('path.write_text(json.dumps(obj',generator)
