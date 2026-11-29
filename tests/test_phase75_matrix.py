"""Phase75 policy/unit tests. Docker runtime outcome assessed on Windows separately."""
import hashlib,json,os,ssl,sys,tempfile,unittest
from pathlib import Path
from unittest import mock
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from milestones.phase75 import matrix
from milestones.phase73.recovery import scenario
from milestones.phase71.consensus_registry import ConsensusReplayRegistry,evidence69,b64
from milestones.phase72.security import SecureUnavailable,check_compose_policy
from milestones.phase74.certificates import generate

class MemoryEtcd:
    def __init__(self):self.kv={};self.transactions=0
    def call(self,path,body):
        if path=='/v3/kv/range':
            val=self.kv.get(body['key']);return {'kvs':[{'value':val}]} if val else {'count':'0'}
        if path=='/v3/kv/txn':
            self.transactions+=1
            keys=[x['key'] for x in body['compare']]
            if any(k in self.kv for k in keys):return {'header':{'revision':'2'}}
            for write in body['success']:
                v=write['request_put'];self.kv[v['key']]=v['value']
            return {'succeeded':True}
        raise AssertionError('unexpected call')
class Fault:
    def __init__(self,mode,db,e,expected,trust):
        self.mode=mode;self.db=db;self.dropped=0;self.forwarded=0;self.committed=False
        self.digest=matrix.expected_txn_hash(e,expected,trust,1000)
    def call(self,path,body):
        self.dropped=1
        if self.mode!='pre':
            result=self.db.call(path,body)
            assert result['succeeded'] is True
            self.forwarded=1;self.committed=True
        raise SecureUnavailable('TRANSPORT_UNAVAILABLE_OR_UNKNOWN')
    def status(self):return {'mode':self.mode,'dropped':self.dropped,'forwarded':self.forwarded,
        'upstream_commit_observed':self.committed,'request_digest':self.digest}
class Phase75Tests(unittest.TestCase):
    def setUp(self):self.e,self.exp,self.trust=scenario('PH75TEST')
    def pair(self,mode):
        db=MemoryEtcd();fault=Fault(mode,db,self.e,self.exp,self.trust)
        return db,fault
    def test_pre_commit_fails_closed(self):
        db,proxy=self.pair('pre');r=matrix.verify_fault('pre',self.e,self.exp,self.trust,proxy,db)
        self.assertFalse(r['commit_observed']);self.assertEqual(db.transactions,0)
    def test_post_commit_consumed(self):
        db,proxy=self.pair('post');r=matrix.verify_fault('post',self.e,self.exp,self.trust,proxy,db)
        self.assertTrue(r['replay_rejected']);self.assertEqual(db.transactions,2)
    def test_delayed_commit_consumed(self):
        db,proxy=self.pair('delay');r=matrix.verify_fault('delay',self.e,self.exp,self.trust,proxy,db)
        self.assertTrue(r['commit_observed'])
    def test_wrong_digest_rejected(self):
        db,proxy=self.pair('post');proxy.digest='f'*64
        with self.assertRaisesRegex(AssertionError,'fault_not_bound'):matrix.verify_fault('post',self.e,self.exp,self.trust,proxy,db)
    def test_wrong_mode_rejected(self):
        db,proxy=self.pair('post')
        with self.assertRaises(ValueError):matrix.verify_fault('invalid',self.e,self.exp,self.trust,proxy,db)
    def test_fake_pre_commit_marker_rejected(self):
        db,proxy=self.pair('pre');proxy.forwarded=1
        with self.assertRaises(AssertionError):matrix.verify_fault('pre',self.e,self.exp,self.trust,proxy,db)
    def test_false_commit_marker_rejected(self):
        db,proxy=self.pair('post');proxy.committed=False
        class Bad(Fault):
            def call(self,path,body):
                super().call(path,body)
        # fail if commit is not observed by upstream even if storage was mutated
        with self.assertRaises(AssertionError):
            matrix.verify_fault('post',self.e,self.exp,self.trust,Bad('pre',db,self.e,self.exp,self.trust),db)
    def test_no_status_rejected(self):
        db,proxy=self.pair('pre');proxy.status=lambda: {}
        with self.assertRaises(AssertionError):matrix.verify_fault('pre',self.e,self.exp,self.trust,proxy,db)
    def test_signed_evidence_tampered_rejected(self):
        altered=json.loads(json.dumps(self.e));altered['payload']['nonce']='tampered'
        with self.assertRaises(ValueError):matrix.expected_txn_hash(altered,self.exp,self.trust,1000)
    def test_hash_deterministic(self):
        self.assertEqual(matrix.expected_txn_hash(self.e,self.exp,self.trust,1000),matrix.expected_txn_hash(self.e,self.exp,self.trust,1000))
    def test_no_authorization_on_precommit(self):
        db,proxy=self.pair('pre');out=matrix.verify_fault('pre',self.e,self.exp,self.trust,proxy,db)
        self.assertFalse(out['promotion_authorized']);self.assertFalse(out['retry_attempted'])
    def test_no_authorization_on_postcommit(self):
        db,proxy=self.pair('post');out=matrix.verify_fault('post',self.e,self.exp,self.trust,proxy,db)
        self.assertFalse(out['promotion_authorized'])
    def test_transport_allowlist(self):
        with self.assertRaises(ValueError):matrix.MatrixTransport('.', 'tok','foreign')
    def test_transport_requires_token(self):
        with self.assertRaises(ValueError):matrix.MatrixTransport('.', '', 'pre')
    def test_proxy_paths_strict(self):
        s=(ROOT/'scripts/phase75-fault-proxy.py').read_text()
        self.assertIn("if self.path!='/v3/kv/txn'",s)
        self.assertIn('ssl.CERT_REQUIRED',s)
        self.assertIn('no-new-privileges', (ROOT/'milestones/phase75/compose.yml').read_text())
    def test_proxy_no_secret_log(self):
        s=(ROOT/'scripts/phase75-fault-proxy.py').read_text()
        self.assertIn('def log_message(self,*args):pass',s)
        self.assertNotIn('print(token)',s)
    def test_proxy_runs_after_commit_ack(self):
        s=(ROOT/'scripts/phase75-fault-proxy.py').read_text()
        self.assertLess(s.index("result.get('succeeded')"),s.index("STATE['upstream_commit_observed']=True"))
    def test_three_modes_are_discrete(self):
        self.assertEqual(set(matrix.MODES),{'pre','post','delay'})
    def test_compose_safe(self):
        text=(ROOT/'milestones/phase75/compose.yml').read_text()
        self.assertEqual(check_compose_policy(text),'COMPOSE_TLS_POLICY_PASS_NOT_RUNTIME_PROOF')
        self.assertNotIn('    ports:',text)
        for x in ('p75-pre:','p75-post:','p75-delay:','matrix-probe:'):self.assertIn(x,text)
    def test_tls_san_all_proxy_hosts(self):
        from cryptography import x509
        with tempfile.TemporaryDirectory() as t:
            generate(t)
            cert=x509.load_pem_x509_certificate((Path(t)/'server.crt').read_bytes())
            sans=cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
            for x in ('p75-pre','p75-post','p75-delay'):self.assertIn(x,sans)
    def test_decision_safely_blocked(self):
        d=matrix.decision();self.assertEqual(d['ha'],'NOT_PROVEN');self.assertEqual(d['production'],'BLOCKED')
        self.assertFalse(d['real_fencing_executed'])
    def test_runner_ack_required(self):
        s=(ROOT/'scripts/run-phase75-matrix.py').read_text()
        self.assertIn('all_disposable_lab_acknowledgements_required',s)
        self.assertIn("'down','--volumes','--remove-orphans'",s)
    def test_runner_stress_assertion(self):
        s=(ROOT/'scripts/phase75-container-probe.py').read_text()
        self.assertIn('wins!=1 or rejects!=7',s)
        self.assertIn('ProcessPoolExecutor',s)
    def test_phase74_retained(self):
        self.assertTrue((ROOT/'scripts/run-phase74-transport.py').exists())
    def test_offline_validation_no_docker(self):
        import importlib.util
        s=importlib.util.spec_from_file_location('run75',ROOT/'scripts/run-phase75-matrix.py');m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
        with mock.patch.object(m,'run',side_effect=AssertionError('no external commands')):
            self.assertEqual(m.main(['validate']),0)
        d=json.loads(m.REPORT.read_text())
        self.assertEqual(d['status'],'OFFLINE_PASS_RUNTIME_NOT_EXECUTED')
        self.assertEqual(d['production'],'BLOCKED')

if __name__=='__main__':unittest.main()
