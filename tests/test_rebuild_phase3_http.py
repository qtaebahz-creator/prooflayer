from __future__ import annotations

import json
import unittest
from urllib.parse import quote
from prooflayer.foundation.auth import AuthService, InMemoryAuthStore
from prooflayer.foundation.auth_http import AuthHTTPAPI
from prooflayer.foundation.contracts_http import ContractsHTTPAPI
from prooflayer.foundation.integrity_http import EventIntegrityHTTPAPI, verify_chain
from prooflayer.foundation.tenant import TenantContext
from prooflayer.ledger import EventLedger

A = TenantContext('11111111-1111-4111-8111-111111111111')
B = TenantContext('22222222-2222-4222-8222-222222222222')

class Directory:
    def resolve_active_tenant(self, slug):
        return {'alpha': A, 'beta': B}.get(slug)

class Catalog:
    def __init__(self):
        self.docs = {A.tenant_id: {'a-one': {'description': 'alpha', 'status': 'active', 'issuer': {'type': 'human'}}},
                     B.tenant_id: {'b-one': {'description': 'beta', 'status': 'draft'}}}
        self.ledgers = {A.tenant_id: EventLedger(), B.tenant_id: EventLedger()}
        self.ledgers[A.tenant_id].append('a-one', 'created', {'ok': True})
        self.ledgers[B.tenant_id].append('b-one', 'created', {'ok': True})

    def list_contracts(self, tenant):
        from prooflayer.foundation.contracts_http import _summary
        return [_summary(i, snap) for i, snap in self.docs[tenant.tenant_id].items()]

    def get_contract(self, tenant, contract_id):
        from prooflayer.foundation.contracts_http import _detail
        s = self.docs[tenant.tenant_id].get(contract_id)
        return _detail(contract_id, s) if s is not None else None

    def get_events(self, tenant, contract_id):
        return self.ledgers[tenant.tenant_id].events_for(contract_id)

    def fetch_chain(self, tenant, limit):
        e = self.ledgers[tenant.tenant_id].export()
        return e[:limit], len(e) > limit

class ContractIntegrityTests(unittest.TestCase):
    def setUp(self):
        auth = AuthService(InMemoryAuthStore())
        self.api = AuthHTTPAPI(auth, Directory(), cookie_secure=False)
        self.catalog = Catalog()
        self.contracts = ContractsHTTPAPI(self.api, self.catalog)
        self.integrity = EventIntegrityHTTPAPI(self.api, self.catalog)
        self.headers = {}
        for tenant, slug in ((A, 'alpha'), (B, 'beta')):
            auth.register_local_user(tenant, 'owner@example.test', 'long-password-for-tests', display_name='Owner')
            response = self.api.dispatch('POST', '/v1/auth/login', {'Content-Type':'application/json'},
                                         json.dumps({'tenant_slug':slug,'email':'owner@example.test','password':'long-password-for-tests'}).encode())
            self.assertEqual(200,response.status)
            self.headers[slug] = {'Cookie': dict(response.headers)['Set-Cookie'].split(';')[0]}

    def test_unauthenticated_denied(self):
        self.assertEqual(401, self.contracts.dispatch('GET','/v1/contracts',{}).status)
        self.assertEqual(401, self.integrity.dispatch('GET','/v1/events/integrity',{}).status)

    def test_contract_list_is_tenant_scoped(self):
        response = self.contracts.dispatch('GET','/v1/contracts',self.headers['alpha'])
        self.assertEqual(200,response.status)
        self.assertEqual(['a-one'],[x['contractId'] for x in json.loads(response.body)['contracts']])
        self.assertNotIn('b-one', response.body.decode())

    def test_detail_cross_tenant_not_found(self):
        r=self.contracts.dispatch('GET','/v1/contracts/detail?contract_id=b-one',self.headers['alpha'])
        self.assertEqual(404,r.status)
        r=self.contracts.dispatch('GET','/v1/contracts/detail?contract_id=a-one',self.headers['alpha'])
        self.assertEqual(200,r.status)
        self.assertEqual(1,len(json.loads(r.body)['events']))

    def test_invalid_detail_identifier_rejected(self):
        for query in ('','?contract_id=','?contract_id=a&contract_id=b'):
            self.assertEqual(400,self.contracts.dispatch('GET','/v1/contracts/detail'+query,self.headers['alpha']).status)

    def test_methods_are_read_only(self):
        self.assertEqual(405,self.contracts.dispatch('POST','/v1/contracts',self.headers['alpha']).status)
        self.assertEqual(405,self.integrity.dispatch('POST','/v1/events/integrity',self.headers['alpha']).status)

    def test_full_chain_verified(self):
        r=self.integrity.dispatch('GET','/v1/events/integrity',self.headers['alpha'])
        self.assertEqual('verified',json.loads(r.body)['status'])
        self.assertEqual(1,json.loads(r.body)['checkedEvents'])

    def test_modified_payload_fails(self):
        ev=self.catalog.ledgers[A.tenant_id]._events[0]
        ev['payload']={'ok':False}
        r=self.integrity.dispatch('GET','/v1/events/integrity',self.headers['alpha'])
        self.assertEqual('failed',json.loads(r.body)['status'])

    def test_gapped_sequence_fails(self):
        ledger=self.catalog.ledgers[A.tenant_id]
        ledger._events[0]['sequence']=2
        result=verify_chain(ledger.export(),False)
        self.assertEqual('failed',result['status'])

    def test_bound_does_not_claim_verified(self):
        result=verify_chain([],True)
        self.assertEqual('not_checked',result['status'])

    def test_report_explicitly_unsigned_and_verify_disabled(self):
        r=self.integrity.dispatch('GET','/v1/events/integrity/report',self.headers['alpha'])
        data=json.loads(r.body)
        self.assertFalse(data['signed'])
        self.assertIsNone(data['signature'])
        verify=self.integrity.dispatch('POST','/v1/events/integrity/report/verify',self.headers['alpha'],b'{}')
        self.assertEqual(503,verify.status)

if __name__ == '__main__': unittest.main()
