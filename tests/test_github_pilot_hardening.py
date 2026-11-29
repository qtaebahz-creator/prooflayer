from __future__ import annotations

import json
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from prooflayer.gateway import ProofLayerGateway
from prooflayer.signing import HMACSigner
from prooflayer.mcp import MCPProxy, MCP_VERSION, HTTPMCPUpstream
from prooflayer.github_mcp import GitHubMCPService, GitHubMCPHTTPServer

ROOT = Path(__file__).resolve().parents[1]

class NoNetworkGitHub:
    def __init__(self): self.calls = []
    def get_issue(self, repository, number):
        self.calls.append((repository, number))
        return {'repository':repository,'number':number}

class FakeUpstream:
    def __init__(self): self.calls = []
    def call(self,payload,headers):
        self.calls.append(payload)
        return 200,{'jsonrpc':'2.0','id':payload['id'],'result':{'safe':True}}

class HardenedPilotTests(unittest.TestCase):
    def setUp(self):
        self.doc = json.loads((ROOT/'examples/github-pilot-contract.json').read_text())
        self.doc['goal']['input']['repository'] = 'example/pilot'
        self.doc['goal']['input']['issueNumber'] = 1
        self.gateway = ProofLayerGateway(HMACSigner(b'safe-test-only-secret'))
        self.gateway.register_contract(self.doc)
        self.gateway.approve_contract(self.doc['contractId'], self.doc['issuer']['id'])
        self.gateway.activate_contract(self.doc['contractId'])
        self.upstream = FakeUpstream()
        self.proxy = MCPProxy(self.gateway,self.upstream,pilot_scope=True)

    def call(self,name,args):
        result=self.proxy.process({'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':name,'arguments':args}},
                 {'mcp-protocol-version':MCP_VERSION,'mcp-method':'tools/call','mcp-name':name,
                  'prooflayer-contract-id':self.doc['contractId']})[1]
        return result

    def deny(self,name,args,reason):
        result=self.call(name,args)
        self.assertEqual(result['error']['code'],-32043)
        self.assertEqual(result['error']['data']['reason'],reason)
        self.assertEqual(self.upstream.calls,[])

    def test_wrong_repository_denied(self): self.deny('github.read_issue',{'repository':'example/other','number':1},'pilot_repository_mismatch')
    def test_wrong_issue_denied(self): self.deny('github.read_issue',{'repository':'example/pilot','number':2},'pilot_issue_mismatch')
    def test_write_main_denied(self): self.deny('github.write_file',{'repository':'example/pilot','path':'README.md','branch':'main'},'pilot_write_scope_denied')
    def test_write_other_file_denied(self): self.deny('github.write_file',{'repository':'example/pilot','path':'.github/workflows/ci.yml','branch':'prooflayer/issue-1-docs'},'pilot_write_scope_denied')
    def test_wrong_branch_from_denied(self): self.deny('github.create_branch',{'repository':'example/pilot','branch':'prooflayer/issue-1-docs','fromBranch':'dev'},'pilot_branch_not_permitted')
    def test_nondraft_pr_denied(self): self.deny('github.create_pull_request',{'repository':'example/pilot','head':'prooflayer/issue-1-docs','base':'main','draft':False},'pilot_pull_request_scope_denied')
    def test_pr_wrong_base_denied(self): self.deny('github.create_pull_request',{'repository':'example/pilot','head':'prooflayer/issue-1-docs','base':'develop','draft':True},'pilot_pull_request_scope_denied')
    def test_other_tool_denied(self): self.deny('github.delete_created_branch',{'repository':'example/pilot','branch':'prooflayer/issue-1-docs'},'pilot_tool_not_permitted')
    def test_allowed_read_forwarded(self):
        res=self.call('github.read_issue',{'repository':'example/pilot','number':1})
        self.assertEqual(res['result']['safe'],True)
        self.assertEqual(len(self.upstream.calls),1)
    def test_allowed_create_branch_forwarded(self):
        res=self.call('github.create_branch',{'repository':'example/pilot','branch':'prooflayer/issue-1-docs','fromBranch':'main'})
        self.assertEqual(res['result']['safe'],True)
    def test_direct_upstream_requires_secret(self):
        client=NoNetworkGitHub()
        server=GitHubMCPHTTPServer(('127.0.0.1',0),GitHubMCPService(client),upstream_secret='test-only-internal-key')
        thread=threading.Thread(target=server.serve_forever,daemon=True)
        thread.start()
        try:
            url=f'http://127.0.0.1:{server.server_address[1]}/mcp'
            body=json.dumps({'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'github.read_issue','arguments':{'repository':'example/pilot','number':1}}}).encode()
            hdr={'Content-Type':'application/json','MCP-Protocol-Version':MCP_VERSION,'Mcp-Method':'tools/call','Mcp-Name':'github.read_issue'}
            for secret in ('', 'invalid'):
                hh=hdr|({'X-ProofLayer-Upstream-Secret':secret} if secret else {})
                with self.assertRaises(urllib.error.HTTPError) as caught:
                    urllib.request.urlopen(urllib.request.Request(url,data=body,headers=hh,method='POST'),timeout=2)
                self.assertEqual(caught.exception.code,403)
            self.assertEqual(client.calls,[])
            upstream=HTTPMCPUpstream(url,upstream_secret='test-only-internal-key')
            status,result=upstream.call(json.loads(body),{'mcp-protocol-version':MCP_VERSION,'mcp-method':'tools/call','mcp-name':'github.read_issue'})
            self.assertEqual(status,200)
            self.assertEqual(result['result']['structuredContent']['number'],1)
            self.assertEqual(len(client.calls),1)
        finally:
            server.shutdown();server.server_close();thread.join(timeout=2)

if __name__=='__main__': unittest.main()
