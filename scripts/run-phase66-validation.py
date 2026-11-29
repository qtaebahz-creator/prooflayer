#!/usr/bin/env python3
"""Validate a proposed multi-host ProofLayer architecture; no infrastructure changes."""
import argparse
import datetime as dt
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT = ROOT / 'milestones/phase66' / 'proposed-topology.json'
OUT = ROOT / 'milestones/phase66' / 'local-reports' / 'phase66-decision.json'


def _unique(items):
    return len(items) == len(set(items))


def validate(spec):
    findings = []
    def issue(key, message):
        findings.append({'gate': key, 'message': message})

    if not isinstance(spec, dict):
        return [{'gate': 'schema', 'message': 'Top-level JSON object required'}]
    if spec.get('deployment_status') != 'PROPOSED_NOT_DEPLOYED':
        issue('deployment_label', 'Only explicitly proposed, undeployed topologies may be validated by this design-only tool')
    hosts = spec.get('hosts', [])
    if not isinstance(hosts, list) or len(hosts) < 3:
        issue('independent_hosts', 'At least three distinct independent hosts are required')
        hosts = hosts if isinstance(hosts, list) else []
    host_ids = [h.get('id') for h in hosts if isinstance(h, dict)]
    host_domains = [h.get('failure_domain') for h in hosts if isinstance(h, dict)]
    if len(host_ids) != len(hosts) or any(not x or not isinstance(x, str) for x in host_ids) or not _unique(host_ids):
        issue('host_identity', 'Host identifiers must be nonempty and unique')
    if len(host_domains) != len(hosts) or any(not x or not isinstance(x, str) for x in host_domains):
        issue('failure_domain', 'Every host must declare a failure domain')
    etcd = spec.get('etcd_members', [])
    if not isinstance(etcd, list):
        etcd = []
    eh = [n.get('host') for n in etcd if isinstance(n, dict)]
    if len(etcd) < 3 or len(etcd) % 2 != 1:
        issue('etcd_quorum', 'Use at least three and an odd number of etcd voting members')
    if len(eh) != len(etcd) or any(h not in host_ids for h in eh) or not _unique(eh):
        issue('etcd_placement', 'Each etcd voting member must use a different known host')
    mapping = {h.get('id'): h.get('failure_domain') for h in hosts if isinstance(h, dict)}
    if len({mapping.get(h) for h in eh}) != len(eh):
        issue('etcd_domains', 'etcd members must occupy distinct failure domains')
    pg = spec.get('postgres_nodes', [])
    if not isinstance(pg, list):
        pg = []
    ph = [n.get('host') for n in pg if isinstance(n, dict)]
    if len(pg) < 2 or len(ph) != len(pg) or any(h not in host_ids for h in ph) or not _unique(ph):
        issue('pg_placement', 'At least two PostgreSQL nodes on distinct known hosts required')
    if len({mapping.get(h) for h in ph}) != len(ph):
        issue('pg_domains', 'PostgreSQL nodes must occupy distinct failure domains')
    if not all(isinstance(n, dict) and n.get('data_volume') == 'host_local_dedicated' for n in pg):
        issue('storage_isolation', 'Each PostgreSQL node must use independent dedicated storage; never shared writable volume')
    sec = spec.get('security', {})
    if not isinstance(sec, dict): sec = {}
    for k in ('etcd_peer_mtls', 'etcd_client_mtls', 'patroni_rest_tls', 'patroni_rest_auth', 'least_privilege_network_acls', 'certificate_rotation_plan'):
        if sec.get(k) is not True:
            issue('security_' + k, 'Architecture must explicitly require ' + k)
    fencing = spec.get('fencing', {})
    if not isinstance(fencing, dict): fencing = {}
    if fencing.get('authority') != 'independent_from_database_host':
        issue('fencing_authority', 'Independent external fencing authority required')
    if fencing.get('mechanism') not in ('hypervisor_power_off', 'cloud_instance_fence', 'out_of_band_power'):
        issue('fencing_mechanism', 'Select a verifiable power/instance fencing strategy')
    if fencing.get('verified_off_before_new_writer') is not True:
        issue('fencing_order', 'Require confirmed fencing of former leader before promoting writable successor in hazardous partition scenarios')
    if fencing.get('fail_closed_on_unknown') is not True:
        issue('fencing_fail_closed', 'Unknown fencing result must block promotion or application writes')
    if fencing.get('privileged_actor_separated') is not True:
        issue('fencing_separation', 'Fencing credentials must be isolated from application/database credentials')
    if not isinstance(spec.get('evidence_required'), list) or not {'host_inventory', 'fencing_audit', 'concurrent_writer_probe', 'network_partition', 'recovery', 'rpo_rto'}.issubset(set(spec.get('evidence_required', []))):
        issue('evidence', 'List all mandatory external multi-host acceptance evidence types')
    return findings


def decision(spec, source):
    findings = validate(spec)
    return {
        'phase': 66, 'utc': dt.datetime.now(dt.timezone.utc).isoformat(),
        'scope': 'static-multi-host-architecture-design-only', 'topology_file': str(source),
        'architecture_validation': 'PASS' if not findings else 'BLOCKED',
        'phase66_design_complete': not findings,
        'real_multi_host_executed': False,
        'independent_fencing_executed': False,
        'etcd_quorum_partition_test_executed': False,
        'concurrent_writer_safety_proven': 'NOT_PROVEN',
        'rpo_proven': 'NOT_PROVEN', 'ha': 'NOT_PROVEN',
        'production': 'BLOCKED', 'production_ready': False,
        'findings': findings,
        'next_evidence': [
            'Provision physically independent hosts and demonstrate distinct failure domains',
            'Install mTLS and authenticated Patroni REST; validate deny-by-default policy',
            'Exercise independent power/instance fencing with auditable confirmation',
            'Fault-inject host loss, etcd minority/majority partition, and network split',
            'Continuously probe both databases for concurrent writable leadership',
            'Reconcile acknowledged IDs; report measured RPO/RTO without general guarantee'
        ]
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['validate'])
    parser.add_argument('--topology', type=Path, default=DEFAULT)
    parser.add_argument('--output', type=Path, default=OUT)
    args = parser.parse_args(argv)
    try:
        path = args.topology.resolve(strict=True)
        spec = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print('PHASE66_ARCHITECTURE: BLOCKED (' + type(exc).__name__ + ')', file=sys.stderr)
        return 2
    result = decision(spec, path)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    print('PHASE66_ARCHITECTURE: ' + result['architecture_validation'])
    print('PHASE66_MULTI_HOST_HA: NOT_PROVEN')
    print('PRODUCTION: BLOCKED')
    print('REPORT: ' + str(args.output.resolve()))
    return 0 if result['phase66_design_complete'] else 1


if __name__ == '__main__':
    sys.exit(main())
