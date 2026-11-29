"""Validation for the Phase55 local 3-member *real etcd* DCS drill.
This is not Patroni automatic failover, production fencing or multi-host HA.
"""
import re

ETCD_IMAGE = "prooflayer-etcd:patched-v2"


def validate_acks(disposable, pull, quorum, partition):
    if not all((disposable, pull, quorum, partition)):
        raise ValueError("four explicit laboratory acknowledgements required")


def validate_lease_id(value):
    if not re.fullmatch(r"[0-9a-f]{1,16}", value):
        raise ValueError("invalid etcd lease identifier")
    return value


def transaction_input(key, owner, lease):
    # A compare-and-swap acquisition, NOT an unconditional put.
    if not re.fullmatch(r"/prooflayer/p55/[a-f0-9]{16}/primary", key):
        raise ValueError("invalid namespaced key")
    if not re.fullmatch(r"[a-z][a-z0-9-]{1,32}", owner):
        raise ValueError("invalid owner")
    validate_lease_id(lease)
    # The empty ELSE section still requires its own terminating newline.
    # Compare, THEN and ELSE each terminate at a blank line (etcdctl txn grammar).
    return f'version("{key}") = "0"\n\nput {key} {owner} --lease={lease}\n\n\n'


def transaction_succeeded(output):
    first=output.strip().splitlines()
    if not first:
        raise ValueError("empty transaction result")
    if first[0] == "SUCCESS":
        return True
    if first[0] == "FAILURE":
        return False
    raise ValueError("invalid transaction result")


def validate_owner(observed, expected):
    # --print-value-only returns one value, no key. Refuse ambiguous multiple results.
    if observed.strip() != expected:
        raise RuntimeError("leadership owner mismatch or no linearizable read")


def validate_scoped_name(name):
    if not re.fullmatch(r"prooflayer-p55-[a-f0-9]{16}-(?:net|etcd[123]|data[123])",name):
        raise ValueError("outside disposable Phase55 namespace")
    return name
