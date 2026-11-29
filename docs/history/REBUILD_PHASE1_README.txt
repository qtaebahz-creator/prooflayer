ProofLayer — staged reconstruction, phase 1 (2026-11-08)
STATUS: RECOVERED SOURCE — NOT VERIFIED FOR DEPLOYMENT

Source: the recovered v0.7 baseline plus v0.9-06/07/07a patches.
Reconstructed during this phase:
- src/prooflayer/foundation/billing.py: BillingPlan, TenantSubscription, SubscriptionCatalog, InMemorySubscriptionCatalog, validation and allowlisted serialization.
- tests/test_recovered_billing_domain.py: 5 isolated unit tests.

Verification:
- PYTHONPATH=src python -m unittest discover -s tests -p test_recovered_billing_domain.py -v: 5/5 PASS.
- PYTHONPATH=src python -m unittest discover -s tests -q: 95 tests run; FAIL due to 2 import errors caused by missing foundation.auth_http. No successful full test claim is made.

Known missing original modules:
- foundation/auth_http.py, foundation/contracts_http.py, foundation/integrity_http.py
- foundation/billing_persistence.py, foundation PostgresSubscriptionCatalog implementation
- migrations 0002 and 0003 (including 0003_billing_lifecycle.sql)
- Possibly additional original changes to scripts and deployment configuration.

No database is provided, accessed or modified. No migration or setup/upgrade/rotate/revoke action performed. This is a reconstruction from available evidence, NOT a byte-identical original and NOT safe to deploy. Existing Windows app and protected ~/.prooflayer directory must remain untouched.

Next phase: reconstruct AuthHTTPAPI from existing auth.py and tests, validate cookie attributes/CSRF/session/tenant boundary; then contracts and integrity HTTP, then reconcile migrations against verified schema before persistence.
