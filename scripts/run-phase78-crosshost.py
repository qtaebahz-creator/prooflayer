#!/usr/bin/env python3
"""Phase 78 read-only mTLS readiness; no etcd deployment, fencing, promotion."""
from __future__ import annotations
import argparse
import datetime as dt
import json
import ipaddress
from pathlib import Path
import socket
import sys
import tempfile
import threading
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from milestones.phase78 import network as n
REPORT=ROOT/'milestones/phase78'/'local-reports'/'phase78-decision.json'


def demo_certs(folder):
    now=dt.datetime.now(dt.timezone.utc)
    ca_key=ec.generate_private_key(ec.SECP256R1())
    subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'phase78-disposable-ca')])
    ca=(x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now-dt.timedelta(minutes=1))
        .not_valid_after(now+dt.timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),critical=False)
        .add_extension(x509.KeyUsage(digital_signature=True,key_cert_sign=True,crl_sign=True,
            key_encipherment=False,content_commitment=False,data_encipherment=False,key_agreement=False,
            encipher_only=False,decipher_only=False),critical=True)
        .sign(ca_key,hashes.SHA256()))
    (folder/'ca.crt').write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    for host,usage in [('server',ExtendedKeyUsageOID.SERVER_AUTH),('client',ExtendedKeyUsageOID.CLIENT_AUTH)]:
        key=ec.generate_private_key(ec.SECP256R1())
        leaf=(x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME,host)]))
           .issuer_name(subject).public_key(key.public_key()).serial_number(x509.random_serial_number())
           .not_valid_before(now-dt.timedelta(minutes=1)).not_valid_after(now+dt.timedelta(minutes=30))
           .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
           .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),critical=False)
           .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),critical=False)
           .add_extension(x509.SubjectAlternativeName([x509.DNSName('server.phase78.lab' if host=='server' else 'client.phase78.lab')]),critical=False)
           .add_extension(x509.ExtendedKeyUsage([usage]),critical=False).sign(ca_key,hashes.SHA256()))
        (folder/(host+'.crt')).write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
        (folder/(host+'.key')).write_bytes(key.private_bytes(serialization.Encoding.PEM,
               serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
    return n.pem_cert_sha256(folder/'server.crt'),n.pem_cert_sha256(folder/'client.crt')


def lab_trial():
    with tempfile.TemporaryDirectory(prefix='prooflayer-phase78-') as tmp:
        root=Path(tmp);server_pin,client_pin=demo_certs(root)
        context=n.server_context(root/'ca.crt',root/'server.crt',root/'server.key')
        with socket.socket() as listener:
            listener.bind(('127.0.0.1',0));listener.listen(1)
            port=listener.getsockname()[1]
            result={};errors=[]
            def worker():
                try:result.update(n.receive_once(listener,context=context,expected_client_sha256=client_pin,deployment='lab78'))
                except Exception as exc:errors.append(type(exc).__name__+':'+str(exc))
            th=threading.Thread(target=worker,daemon=True);th.start()
            observed=n.probe(address='127.0.0.1',port=port,dns_name='server.phase78.lab',
                 ca=root/'ca.crt',cert=root/'client.crt',key=root/'client.key',
                 expected_server_sha256=server_pin,deployment='lab78')
            th.join(timeout=9)
            if th.is_alive() or errors or result.get('mutual_tls_client_pin_verified') is not True:
                raise RuntimeError('local_mtls_round_trip_not_confirmed:'+str(errors))
            observed.update(result)
            observed.update({'scope':'loopback_only','separate_physical_hosts':False,'out_of_band_pins_verified':False,
                            'real_cross_host_network_executed':False,'etcd_cluster_started':False})
            return observed


def report_base():
    return {'phase':78,'scope':'three_member_topology_preflight_and_disposable_loopback_mtls_only',
      'status':'BLOCKED','errors':[], 'real_cross_host_network_executed':False,
      'independent_hosts_proven':False,'real_etcd_cross_host_quorum_executed':False,
      'external_fencing_executed':False,'promotion_authorized':False,
      'ha':'NOT_PROVEN','rto':'NOT_PROVEN','rpo':'NOT_PROVEN','production':'BLOCKED',
      'production_ready':False,'operator_approved_deployment':False,'actual_host_attestation':False}


def _safe_private_bind(ip):
    obj=ipaddress.ip_address(ip)
    if not obj.is_private or obj.is_unspecified or obj.is_multicast or obj.is_link_local:
        raise ValueError('bind_requires_private_specific_ip')
    return ip


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    subs=p.add_subparsers(dest='action',required=True)
    subs.add_parser('validate')
    re=subs.add_parser('rehearse');re.add_argument('--ack-disposable',action='store_true')
    sv=subs.add_parser('serve-once')
    cl=subs.add_parser('probe-once')
    for q in (sv,cl):
        for flag in ('ca','cert','key','deployment'):
            q.add_argument('--'+flag,required=True)
        q.add_argument('--ack-readonly-network-probe',action='store_true')
    sv.add_argument('--bind',required=True);sv.add_argument('--port',type=int,required=True)
    sv.add_argument('--pinned-client-sha256',required=True)
    cl.add_argument('--address',required=True);cl.add_argument('--port',type=int,required=True)
    cl.add_argument('--dns-name',required=True);cl.add_argument('--pinned-server-sha256',required=True)
    args=p.parse_args(argv)
    if args.action in ('serve-once','probe-once'):
        try:
            if not args.ack_readonly_network_probe:raise ValueError('network_probe_ack_required')
            if not 1024<=args.port<=65535:raise ValueError('port_not_allowed')
            if args.action=='serve-once':
                _safe_private_bind(args.bind)
                with socket.socket() as sock:
                    sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
                    sock.bind((args.bind,args.port));sock.listen(1)
                    print('READ_ONLY_MTLS_LISTENER_READY no_etcd_no_fencing',flush=True)
                    result=n.receive_once(sock,context=n.server_context(args.ca,args.cert,args.key),
                          expected_client_sha256=args.pinned_client_sha256,deployment=args.deployment)
            else:
                _safe_private_bind(args.address)
                result=n.probe(address=args.address,port=args.port,dns_name=args.dns_name,
                       ca=args.ca,cert=args.cert,key=args.key,expected_server_sha256=args.pinned_server_sha256,
                       deployment=args.deployment)
            result.update({'action':args.action,'cross_host_independence_attested':False,
                 'real_etcd_cross_host_quorum_executed':False,'production':'BLOCKED'})
            print(json.dumps(result,indent=2));return 0
        except Exception as exc:
            print('PHASE78_NETWORK_PROBE: BLOCKED '+type(exc).__name__+': '+str(exc),file=sys.stderr)
            return 1
    report=report_base()
    try:
        topo=json.loads((ROOT/'milestones/phase78'/'topology-three-member.example.json').read_text())
        report['topology']=n.validate_topology(topo)
        if not (ROOT/'milestones/phase77'/'readiness.py').exists() or not (ROOT/'milestones/phase76'/'metrics.py').exists():
            raise ValueError('previous_phase_missing')
        report['offline_policy']='PASS'
        if args.action=='validate':report['status']='OFFLINE_PASS_RUNTIME_NOT_EXECUTED'
        else:
            if not args.ack_disposable:raise ValueError('disposable_ack_required')
            report['loopback_mtls']=lab_trial()
            if not (report['loopback_mtls']['on_wire_mutual_tls'] and report['loopback_mtls']['mutual_tls_client_pin_verified']):
                raise RuntimeError('mtls_not_verified')
            report['status']='PASS'
            print('PASS PHASE78_THREE_MEMBER_TOPOLOGY_PREFLIGHT')
            print('PASS PHASE78_REAL_LOOPBACK_MTLS_HANDSHAKE')
            print('PASS PHASE78_BIDIRECTIONAL_CERTIFICATE_PINS')
    except Exception as exc:
        report['status']='BLOCKED';report['errors'].append(type(exc).__name__+': '+str(exc))
    REPORT.parent.mkdir(parents=True,exist_ok=True)
    REPORT.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    print('PHASE78_CROSS_HOST_READINESS_LAB: '+report['status'])
    print('PHASE78_HA: NOT_PROVEN')
    print('PRODUCTION: BLOCKED')
    print('REPORT: '+str(REPORT))
    return int(report['status'] not in ('PASS','OFFLINE_PASS_RUNTIME_NOT_EXECUTED'))

if __name__=='__main__':sys.exit(main())
