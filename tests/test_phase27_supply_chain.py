"""Offline, harmless tests of Phase27 wheel locks. No Docker or internet."""
from __future__ import annotations
import importlib.util
from pathlib import Path
from unittest.mock import patch
import tempfile
import unittest
import zipfile

SCRIPT=Path(__file__).resolve().parents[1]/'scripts'/'phase27_supply_chain.py'
spec=importlib.util.spec_from_file_location('phase27_supply_chain',SCRIPT)
module=importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def fake_wheel(path:Path, name:str, version:str):
    with zipfile.ZipFile(path,'w') as z:
        z.writestr(f'{name}-{version}.dist-info/METADATA',
                   f'Metadata-Version: 2.1\nName: {name.replace("_", "-")}\nVersion: {version}\n')

class Phase27SupplyChainTests(unittest.TestCase):
    def test_package_canonical_names(self):
        self.assertEqual(module.canonical('Psycopg_Binary'), 'psycopg-binary')

    def test_direct_pin_baseline(self):
        pins=module.direct_requirements(module.DIRECT)
        self.assertEqual(pins['cryptography'], '50.0.2')
        self.assertEqual(pins['psycopg-binary'], '3.3.8')

    def test_direct_pin_rejects_unpinned(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'requirements.txt'
            p.write_text('cryptography>=42\n')
            with self.assertRaises(ValueError):module.direct_requirements(p)

    def test_direct_pin_rejects_duplicates(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'requirements.txt'
            p.write_text('A_B==1.0\na-b==1.0\n')
            with self.assertRaises(ValueError):module.direct_requirements(p)

    def test_wheel_sha256_content(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'sample-1.0-py3-none-any.whl'
            fake_wheel(p,'sample','1.0')
            w=module.read_wheel(p)
            self.assertEqual(w['sha256'],module.sha256(p))
            self.assertEqual(w['name'],'sample')

    def test_reject_wheel_metadata_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'sample-1.0-py3-none-any.whl'
            fake_wheel(p,'another','1.0')
            with self.assertRaises(ValueError):module.read_wheel(p)

    def test_reject_nonwheel_in_wheelhouse(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)
            fake_wheel(p/'sample-1.0-py3-none-any.whl','sample','1.0')
            (p/'readme.txt').write_text('not allowed')
            with self.assertRaises(ValueError):module.collect(p)

    def test_reject_duplicate_package_wheels(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)
            fake_wheel(p/'sample-1.0-py3-none-any.whl','sample','1.0')
            fake_wheel(p/'sample-2.0-py3-none-any.whl','sample','2.0')
            with self.assertRaises(ValueError):module.collect(p)

    def test_generate_documents_hash_lock_and_sbom(self):
        wheels=[{'name':'sample','version':'1.0','filename':'sample-1.0-py3-none-any.whl', 'sha256':'a'*64}]
        lock,sbom,manifest=module.generate_documents(wheels,{'sample':'1.0'})
        self.assertIn('--hash=sha256:'+('a'*64),lock)
        self.assertEqual(sbom['bomFormat'],'CycloneDX')
        self.assertFalse(manifest['production_ready'])

    def test_reject_missing_direct_pin(self):
        with self.assertRaises(ValueError):
            module.generate_documents([],{'cryptography':'50.0.2'})

    def test_verify_detects_mutated_wheel(self):
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)
            wheels_dir=out/'wheelhouse'; wheels_dir.mkdir()
            p=wheels_dir/'sample-1.0-py3-none-any.whl'
            fake_wheel(p,'sample','1.0')
            wheels=module.collect(wheels_dir)
            lock,sbom,manifest=module.generate_documents(wheels,{'sample':'1.0'})
            (out/module.LOCK).write_text(lock)
            import json
            (out/module.SBOM).write_text(json.dumps(sbom,indent=2,sort_keys=True)+'\n')
            (out/module.MANIFEST).write_text(json.dumps(manifest,indent=2,sort_keys=True)+'\n')
            module.compare_documents(out,wheels,{'sample':'1.0'})
            with p.open('ab') as f:f.write(b'tamper')
            with self.assertRaises(ValueError):
                module.compare_documents(out,module.collect(wheels_dir),{'sample':'1.0'})

    def test_reject_arbitrary_artifact_destination(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):module.validate_target(Path(tmp))

    def test_generation_requires_ack(self):
        self.assertEqual(module.main(['--generate']),2)

    def test_verification_missing_artifacts_fails_closed(self):
        # Explicitly isolate the absence scenario from real artifacts on the host.
        with tempfile.TemporaryDirectory() as tmp:
            missing=Path(tmp)/'missing'
            with patch.object(module,'DEFAULT_OUTPUT',missing):
                self.assertEqual(module.main(['--verify','--output',str(missing)]),2)

if __name__=='__main__':unittest.main()
