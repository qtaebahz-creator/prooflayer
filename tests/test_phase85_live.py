"""Phase85 offline & mocked collector validation. No network or Docker."""
import copy,importlib.util,json,tempfile,time,unittest
from pathlib import Path
from unittest import mock
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from milestones.phase85 import baseline as b
from milestones.phase80 import evidence as e
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('p85cli',ROOT/'scripts/run-phase85-live.py')
cli=importlib.util.module_from_spec(spec);spec.loader.exec_module(cli)
class Phase85Tests(unittest.TestCase):
    def setUp(self):
        self.now=int(time.time());self.topo=json.loads(cli.EXAMPLE.read_text());self.challenge='f'*32
        self.rec=[];self.pins={};self.priv={};self.members=[]
        for i,n in enumerate(self.topo['members'],1):
            self.members.append({'ID':850+i,'name':n['id'],'clientURLs':[f"https://{n['advertise_ip']}:{n['client_port']}"],'peerURLs':[f"https://{n['peer_dns_san']}:{n['peer_port']}"],'isLearner':False})
        for i,n in enumerate(self.topo['members'],1):
            key=Ed25519PrivateKey.generate();self.priv[n['id']]=key;self.pins[n['id']]=e.key_pin(key.public_key())
            endpoint=self.members[i-1]['clientURLs'][0]
            status=[{'Endpoint':endpoint,'Status':{'header':{'cluster_id':777,'member_id':850+i,'raft_term':12},'leader':851}}]
            old=e.sign_claim(e.observation(deployment='phase85test',host=n['id'],endpoint=endpoint,status=status,member_list={'members':self.members},now=self.now),key)
            claim=b.witness_claim(old,self.challenge,{'header':{'cluster_id':777,'member_id':850+i}},now=self.now)
            self.rec.append(b.sign_witness(claim,key))
    def assess(self,rec=None,pins=None,challenge=None,now=None):
        return b.assess_live_baseline(self.topo,rec if rec is not None else self.rec,pins if pins is not None else self.pins,challenge=challenge if challenge is not None else self.challenge,now=now if now is not None else self.now)
    def reject(self,rec=None,pins=None,challenge=None,now=None):
        with self.assertRaises((ValueError,TypeError,KeyError)):self.assess(rec,pins,challenge,now)
    def resign(self,rec,index=0):
        host=rec[index]['claim']['host'];rec[index]=b.sign_witness(rec[index]['claim'],self.priv[host]);return rec
    def test_01_valid(self):self.assertEqual(self.assess()['status'],'SIGNED_LIVE_BASELINE_EVIDENCE_CONSISTENT')
    def test_02_three_reads(self):self.assertEqual(self.assess()['linearizable_reads_reported'],3)
    def test_03_not_ha(self):self.assertEqual(self.assess()['ha'],'NOT_PROVEN')
    def test_04_not_production(self):self.assertEqual(self.assess()['production'],'BLOCKED')
    def test_05_not_independent(self):self.assertFalse(self.assess()['independent_physical_hosts_proven'])
    def test_06_no_fencing(self):self.assertFalse(self.assess()['external_fencing_executed'])
    def test_07_no_promotion(self):self.assertFalse(self.assess()['promotion_authorized'])
    def test_08_no_pin_provenance(self):self.assertFalse(self.assess()['out_of_band_pin_provenance_verified'])
    def test_09_bad_challenge(self):self.reject(challenge='e'*32)
    def test_10_malformed_challenge(self):self.reject(challenge='not-a-nonce')
    def test_11_duplicate(self):self.reject([self.rec[0],self.rec[0],self.rec[2]])
    def test_12_missing(self):self.reject(self.rec[:2])
    def test_13_extra(self):self.reject(self.rec+[self.rec[0]])
    def test_14_pin(self):p=dict(self.pins);p['etcd-b']='0'*64;self.reject(pins=p)
    def test_15_bad_signature(self):r=copy.deepcopy(self.rec);r[0]['signature_hex']='0'*128;self.reject(r)
    def test_16_changed_host(self):r=copy.deepcopy(self.rec);r[0]['claim']['host']='etcd-b';self.reject(r)
    def test_17_changed_read_header(self):r=copy.deepcopy(self.rec);r[0]['claim']['linearizable_read_header']['member_id']=123;self.reject(self.resign(r))
    def test_18_changed_cluster(self):r=copy.deepcopy(self.rec);r[0]['claim']['linearizable_read_header']['cluster_id']=123;self.reject(self.resign(r))
    def test_19_changed_mode(self):r=copy.deepcopy(self.rec);r[0]['claim']['read_key']='/bad/key';self.reject(self.resign(r))
    def test_20_cannot_claim_failed_read(self):r=copy.deepcopy(self.rec);r[0]['claim']['linearizable_read_succeeded']=False;self.reject(self.resign(r))
    def test_21_stale(self):self.reject(now=self.now+301)
    def test_22_future(self):self.reject(now=self.now-31)
    def test_23_no_extra_claim_fields(self):r=copy.deepcopy(self.rec);r[0]['claim']['fake']='HA';self.reject(self.resign(r))
    def test_24_production_injection(self):r=copy.deepcopy(self.rec);r[0]['claim']['production']='READY';self.reject(self.resign(r))
    def test_25_read_missing_header(self):
        with self.assertRaises(ValueError):b.read_header({})
    def test_26_read_bool_header(self):
        with self.assertRaises(ValueError):b.read_header({'header':{'cluster_id':True,'member_id':1}})
    def test_27_read_header_strips_secret_kvs(self):
        self.assertEqual(b.read_header({'header':{'cluster_id':2,'member_id':3},'kvs':[{'value':'PRIVATE'}]}),{'cluster_id':2,'member_id':3})
    def test_28_read_cluster_mismatch(self):
        with self.assertRaises(ValueError):b.witness_claim(self.rec[0]['claim']['phase80_receipt'],self.challenge,{'header':{'cluster_id':999,'member_id':851}})
    def test_29_read_member_mismatch(self):
        with self.assertRaises(ValueError):b.witness_claim(self.rec[0]['claim']['phase80_receipt'],self.challenge,{'header':{'cluster_id':777,'member_id':999}})
    def test_30_only_read_commands(self):
        commands=cli.read_only_argv('etcdctl','https://10.78.0.11:2379','ca','cert','key')
        self.assertEqual([c[-2:] for c in commands[:2]],[['endpoint','status'],['member','list']])
        self.assertEqual(commands[2][-3:],['get','--consistency=l',b.READ_KEY])
        for cmd in commands:self.assertFalse(any(x in cmd for x in ('put','del','grant','auth','health','add','remove')))
    def test_31_http_refused(self):
        with self.assertRaises(ValueError):cli.read_only_argv('etcdctl','http://10.78.0.11:2379','ca','cert','key')
    def test_32_public_refused(self):
        with self.assertRaises(ValueError):cli.read_only_argv('etcdctl','https://8.8.8.8:2379','ca','cert','key')
    def test_33_validate(self):self.assertEqual(cli.main(['validate']),0)
    def test_34_rehearse(self):self.assertEqual(cli.main(['rehearse','--ack-disposable']),0)
    def test_35_requires_ack(self):self.assertEqual(cli.main(['rehearse']),1)
    def test_36_live_ack_required(self):
        with self.assertRaises(ValueError):cli.collect_live(type('A',(),{'ack_existing_disposable_etcd':False})())
    def test_37_live_assess_ack_required(self):
        with self.assertRaises(ValueError):cli.assess(type('A',(),{'ack_existing_disposable_etcd':False})())
    def test_38_no_old_phase_missing(self):self.assertTrue((ROOT/'milestones/phase84/baseline.py').exists())
    def test_39_no_etcd_bootstrap(self):self.assertNotIn('docker compose up',(ROOT/'scripts/run-phase85-live.py').read_text())
    def test_40_mocked_live_collector(self):
        node=self.topo['members'][0];host=node['id'];key=self.priv[host]
        with tempfile.TemporaryDirectory() as d:
            dir=Path(d)
            for name in ('ca','cert','key'): (dir/name).write_text('fixture only')
            (dir/'signing').write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
            topo=dir/'topology.json';topo.write_text(json.dumps(self.topo))
            status=[{'Endpoint':self.members[0]['clientURLs'][0],'Status':{'header':{'cluster_id':777,'member_id':851,'raft_term':12},'leader':851}}]
            data=[status,{'members':self.members},{'header':{'cluster_id':777,'member_id':851},'kvs':[{'value':'NEVER_WRITE_THIS'}]}]
            procs=[mock.Mock(returncode=0,stdout=json.dumps(v).encode(),stderr=b'') for v in data]
            args=type('Args',(),dict(ack_existing_disposable_etcd=True,topology=str(topo),host=host,endpoint=self.members[0]['clientURLs'][0],deployment='phase85test',ca=str(dir/'ca'),cert=str(dir/'cert'),key=str(dir/'key'),signing_key=str(dir/'signing'),challenge=self.challenge,output=str(dir/'out.json'),etcdctl='etcdctl'))()
            with mock.patch.object(cli.subprocess,'run',side_effect=procs) as call:
                self.assertEqual(cli.collect_live(args),0);self.assertEqual(call.call_count,3)
            result=(dir/'out.json').read_text();self.assertNotIn('NEVER_WRITE_THIS',result)
            self.assertEqual(json.loads(result)['claim']['linearizable_read_header']['cluster_id'],777)
            with self.assertRaises(ValueError):cli.collect_live(args)
    def test_41_read_failure_no_output(self):
        with tempfile.TemporaryDirectory() as d:
            dir=Path(d);topo=dir/'topo.json';topo.write_text(json.dumps(self.topo))
            for name in ('ca','cert','key','signing'): (dir/name).write_text('present')
            args=type('Args',(),dict(ack_existing_disposable_etcd=True,topology=str(topo),host='etcd-a',endpoint=self.members[0]['clientURLs'][0],deployment='phase85test',ca=str(dir/'ca'),cert=str(dir/'cert'),key=str(dir/'key'),signing_key=str(dir/'signing'),challenge=self.challenge,output=str(dir/'out.json'),etcdctl='etcdctl'))()
            with self.assertRaises(Exception):cli.collect_live(args)
            self.assertFalse((dir/'out.json').exists())
if __name__=='__main__':unittest.main()
