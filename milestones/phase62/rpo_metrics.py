"""Pure, deterministic Phase62 sample reconciliation; no DB or side effects."""
from __future__ import annotations


def reconcile_acknowledged(acknowledged, verified, promoted):
    acknowledged,verified,promoted=map(set,(acknowledged,verified,promoted))
    if not verified <= acknowledged:
        raise ValueError('verified IDs not part of acknowledged cohort')
    if promoted-acknowledged:
        raise ValueError('unexpected promoted ledger IDs')
    if verified-promoted:
        raise ValueError('preverified acknowledged IDs were lost')
    lost=acknowledged-promoted
    return {
        'promoted_rows':len(promoted),
        'lost_acknowledged_rows':len(lost),
        'lost_unverified_rows':len(lost-verified),
        'loss_observation':'OBSERVED_LOSS' if lost else 'NO_LOSS_OBSERVED_IN_THIS_TRIAL',
    }
