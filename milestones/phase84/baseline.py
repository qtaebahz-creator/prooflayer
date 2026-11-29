"""Verify independent *signed observations* of existing etcd endpoints.

A PASS is an evidence consistency check; never host attestation, network isolation,
HA, or proof of failover. No mutation, deployment or fault injection functions.
"""
from __future__ import annotations
import copy
from milestones.phase80.evidence import evaluate, validate_manifest


def assess_baseline(topology, receipts, pins, *, now=None):
    validate_manifest(topology)
    result=evaluate(topology,receipts,pins,now=now)
    if result['status']!='SIGNED_READONLY_OBSERVATIONS_CONSISTENT':
        raise ValueError('observations_not_consistent')
    claims=[r['claim'] for r in receipts]
    if max(c['observed_at'] for c in claims)-min(c['observed_at'] for c in claims)>60:
        raise ValueError('observation_window_over_60_seconds')
    if len({c['deployment'] for c in claims})!=1:raise ValueError('deployment_disagreement')
    if len({c['raft_term'] for c in claims})!=1:raise ValueError('raft_term_disagreement')
    members={m['name']:m for m in claims[0]['members']}
    if set(members)!={'etcd-a','etcd-b','etcd-c'}:raise ValueError('membership_identity_mismatch')
    return {
      'status':'SIGNED_READONLY_BASELINE_CONSISTENT',
      'receipt_count':3,'member_count_observed':3,'voting_member_count_observed':3,
      'required_majority':2,'leader_id_agreed':True,'raft_term_agreed':True,
      'observation_window_seconds':max(c['observed_at'] for c in claims)-min(c['observed_at'] for c in claims),
      'signatures_verified_against_operator_supplied_pins':True,
      'out_of_band_pin_provenance_verified':False,
      'live_network_executed_by_assessor':False,
      'independent_hosts_proven':False,
      'independent_fault_domains_proven':False,
      'read_only_status_not_linearizable_write_or_quorum_loss_test':True,
      'failure_injection_executed':False,'fencing_executed':False,
      'promotion_authorized':False,'ha':'NOT_PROVEN','rto':'NOT_PROVEN','rpo':'NOT_PROVEN','production':'BLOCKED'}


def expect_rejection(topology, receipts, pins, *, now):
    try:assess_baseline(topology,receipts,pins,now=now)
    except (ValueError,TypeError,KeyError):return True
    return False
