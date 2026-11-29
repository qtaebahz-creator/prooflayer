from pathlib import Path
import importlib.util,unittest
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from datetime import datetime,timedelta,timezone
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('p44',ROOT/'milestones/phase44/lifecycle.py')
p44=importlib.util.module_from_spec(spec);spec.loader.exec_module(p44)

class Phase44Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        other=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'localhost')])
        cert=(x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
              .public_key(key.public_key()).serial_number(x509.random_serial_number())
              .not_valid_before(datetime.now(timezone.utc)-timedelta(days=1))
              .not_valid_after(datetime.now(timezone.utc)+timedelta(days=1))
              .sign(key,hashes.SHA256()))
        cls.cert=cert.public_bytes(serialization.Encoding.PEM)
        cls.key=key.private_bytes(serialization.Encoding.PEM,
                                  serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
        cls.other=other.private_bytes(serialization.Encoding.PEM,
                                      serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
    def test_valid_pair(self):self.assertEqual(len(p44.validate_pair(self.cert,self.key)),64)
    def test_mismatch(self):
        with self.assertRaisesRegex(ValueError,'mismatch'):p44.validate_pair(self.cert,self.other)
    def test_bad_cert(self):
        with self.assertRaises(ValueError):p44.validate_pair(b'bad',self.key)
    def test_bad_key(self):
        with self.assertRaises(ValueError):p44.validate_pair(self.cert,b'bad')
    def test_fingerprint_consistent(self):self.assertEqual(p44.validate_pair(self.cert,self.key),p44.fingerprint_der(self.cert))
    def test_volume_valid(self):self.assertTrue(p44.check_stage_args('prooflayer-phase43-tls-'+'a'*16))
    def test_volume_reject_unexpected(self):
        for name in ('production','prooflayer-phase43-tls-other','prooflayer-phase43-tls-'+'g'*16,''):
            self.assertFalse(p44.check_stage_args(name))
    def test_runner_has_lifecycle(self):
        code=(ROOT/'scripts/run-phase44-rootless-regression.py').read_text()
        for marker in ('PASS PHASE44_ROOTLESS_TLS_ROTATION','PASS PHASE44_TLS_ROLLBACK',
                       'PASS PHASE44_SECRET_PERMISSIONS_AND_REDACTION','finally:'):
            self.assertIn(marker,code)
    def test_rotation_restricts_mode_before_chown(self):
        code=(ROOT/'scripts/run-phase44-rootless-regression.py').read_text()
        start=code.index('def copy_pair(cert_file,key_file):')
        stop=code.index('def reload():',start)
        command=code[start:stop]
        self.assertLess(command.index('chmod 0400 /staging/key.pem.next'),
                        command.index('chown 101:101 /staging/key.pem.next'))
        self.assertIn('test "$(stat -c %a /staging/key.pem.next)" = 400',command)
        self.assertIn('test "$(stat -c %u /staging/key.pem.next)" = 101',command)
    def test_rotated_session_uses_new_tls_trust_context(self):
        code=(ROOT/'scripts/run-phase44-rootless-regression.py').read_text()
        start=code.index('def rotated_me(cookie):')
        end=code.index("print('PASS PHASE44_ROOTLESS_TLS_ROTATION'", start)
        section=code[start:end]
        self.assertIn("helper.request('/v1/auth/me', new_context",section)
        self.assertIn('check(rotated_me(cookie_a),200',section)
        self.assertIn('check(rotated_me(cookie_b),401',section)
        self.assertNotIn("check(get('/v1/auth/me'",section)
    def test_rollback_uses_original_context(self):
        code=(ROOT/'scripts/run-phase44-rootless-regression.py').read_text()
        start=code.index('if stage_container and rotation_attempted:')
        end=code.index("print('PASS PHASE44_TLS_ROLLBACK'",start)
        section=code[start:end]
        self.assertIn('await_peer(original_fp,original_context)', section)
        self.assertIn("check(get('/v1/auth/me',cookie_a)[0],200", section)
    def test_gate_production_blocked(self):self.assertIn("'production':'BLOCKED'",(ROOT/'milestones/phase44/phase44_gate.py').read_text())
    def test_no_real_env_credentials(self):
        code=(ROOT/'scripts/run-phase44-rootless-regression.py').read_text()
        self.assertIn('secrets.token_urlsafe(24)',code)
        self.assertIn("'127.0.0.1:18443'",code)
    def test_rootless_config_unchanged(self):
        self.assertEqual((ROOT/'milestones/phase43/nginx.conf').read_bytes(),(ROOT/'milestones/phase42/nginx.conf').read_bytes())
