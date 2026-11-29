from __future__ import annotations

import json
import unittest

from prooflayer.foundation.auth import AuthService, InMemoryAuthStore
from prooflayer.foundation.auth_http import AuthHTTPAPI
from prooflayer.foundation.integrity_http import EventIntegrityHTTPAPI
from prooflayer.foundation.signed_report_verify import (
    FORMAT, ReportValidationError, parse_report, verify_signed_report,
)
from prooflayer.foundation.tenant import TenantContext
from prooflayer.ledger import ZERO_HASH
from prooflayer.signing import Ed25519Signer
from prooflayer.keyring import KEYRING_FORMAT

A = TenantContext('11111111-1111-4111-8111-111111111111')
B = TenantContext('22222222-2222-4222-8222-222222222222')


class Directory:
    def resolve_active_tenant(self, slug):
        return {'alpha': A, 'beta': B}.get(slug)


class NoDB:
    def fetch_chain(self, tenant, limit):
        raise AssertionError('signed report verification must not query DB')


def ring(signer):
    return {'format': KEYRING_FORMAT, 'activeKeyId': signer.key_id,
            'keys': [signer.public_record(status='active')], 'rotations': [], 'revocations': []}


def envelope(signer, tenant=A):
    payload = {'tenantId': tenant.tenant_id, 'checkedEvents': 0, 'rootHash': ZERO_HASH,
               'chainStatus': 'verified'}
    return {'format': FORMAT, 'payload': payload, 'signature': signer.sign(payload)}


class SignedReportTests(unittest.TestCase):
    def setUp(self):
        self.signer = Ed25519Signer.generate()
        self.trust = ring(self.signer)
        auth = AuthService(InMemoryAuthStore())
        self.http = AuthHTTPAPI(auth, Directory(), cookie_secure=False)
        auth.register_local_user(A, 'owner@example.test', 'long-password-for-tests', display_name='Owner')
        auth.register_local_user(B, 'owner@example.test', 'long-password-for-tests', display_name='Owner')
        response = self.http.dispatch('POST', '/v1/auth/login', {'Content-Type':'application/json'},
            json.dumps({'tenant_slug':'alpha','email':'owner@example.test','password':'long-password-for-tests'}).encode())
        self.cookie = {'Cookie': dict(response.headers)['Set-Cookie'].split(';')[0], 'Content-Type':'application/json'}
        self.endpoint = EventIntegrityHTTPAPI(self.http, NoDB(), pinned_keyring=self.trust)

    def send(self, data, *, headers=None):
        if not isinstance(data, bytes):
            data = json.dumps(data).encode()
        return self.endpoint.dispatch('POST','/v1/events/integrity/report/verify',headers or self.cookie,data)

    def test_valid_pinned_signature_reports_claim_only(self):
        result = self.send(envelope(self.signer))
        self.assertEqual(200, result.status)
        body=json.loads(result.body)
        self.assertEqual('signature_valid', body['status'])
        self.assertIs(body['liveChainRechecked'], False)
        self.assertEqual('operator-pinned-public-keyring',body['trust'])

    def test_modified_payload_rejected(self):
        signed=envelope(self.signer)
        signed['payload']['checkedEvents']=1
        self.assertEqual(422,self.send(signed).status)

    def test_untrusted_key_rejected(self):
        self.assertEqual(422,self.send(envelope(Ed25519Signer.generate())).status)

    def test_tenant_mismatch_rejected(self):
        self.assertEqual(422,self.send(envelope(self.signer,B)).status)

    def test_unsigned_rejected(self):
        doc=envelope(self.signer);doc['signature']=None
        self.assertEqual(422,self.send(doc).status)

    def test_false_claim_rejected(self):
        doc=envelope(self.signer); doc['payload']['chainStatus']='failed'
        doc['signature']=self.signer.sign(doc['payload'])
        self.assertEqual(422,self.send(doc).status)

    def test_no_pinned_keyring_fails_closed(self):
        api=EventIntegrityHTTPAPI(self.http,NoDB())
        r=api.dispatch('POST','/v1/events/integrity/report/verify',self.cookie,json.dumps(envelope(self.signer)).encode())
        self.assertEqual(503,r.status)

    def test_duplicate_json_keys_rejected(self):
        with self.assertRaises(ReportValidationError):
            parse_report(b'{"format":"a","format":"b","payload":{},"signature":{}}')

    def test_oversized_body_rejected(self):
        self.assertEqual(413, self.send(b' ' * 16385).status)

    def test_no_session_rejected(self):
        self.assertEqual(401,self.send(envelope(self.signer),headers={'Content-Type':'application/json'}).status)

    def test_wrong_content_type_rejected(self):
        h=dict(self.cookie);h['Content-Type']='text/plain'
        self.assertEqual(415,self.send(envelope(self.signer),headers=h).status)

    def test_revoked_keyring_fails_closed(self):
        altered=ring(self.signer)
        altered['keys'][0]['status']='revoked'
        api=EventIntegrityHTTPAPI(self.http,NoDB(),pinned_keyring=altered)
        r=api.dispatch('POST','/v1/events/integrity/report/verify',self.cookie,json.dumps(envelope(self.signer)).encode())
        self.assertEqual(422,r.status)

    def test_malformed_base64_rejected(self):
        doc=envelope(self.signer)
        doc['signature']['value']='***malformed***'
        self.assertEqual(422,self.send(doc).status)

    def test_unknown_legacy_format_rejected(self):
        doc=envelope(self.signer);doc['format']='prooflayer-event-integrity-report/0.1'
        self.assertEqual(422,self.send(doc).status)


if __name__ == '__main__':
    unittest.main()
