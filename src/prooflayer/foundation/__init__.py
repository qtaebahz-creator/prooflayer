"""ProofLayer v0.7 Foundation building blocks.

The foundation layer is additive.  The v0.6 local gateway and SQLite store
remain available; these modules establish the seams needed for a later SaaS
runtime without changing the v0.6 data path.
"""

from .tenant import TenantContext, TenantContextError

__all__ = ["TenantContext", "TenantContextError"]
