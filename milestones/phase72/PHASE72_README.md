# Phase72 implementation map

- `security.py`: HTTPS/RBAC-only etcd v3 transport, certificate policy, response-drop injection, bounded failure categories and explicit non-production decision.
- `certificates.py`: 12h disposable lab certificates from a 1-day disposable CA, using P-256 ECDSA.
- `compose.yml`: 3 etcd peers communicating via HTTPS with certificate verification; internal Docker network; no host ports; dedicated probe.
- `scripts/run-phase72-security.py`: offline validation and Docker rehearsal, mandatory destructive-test acknowledgements, image Trivy scans, ETCDCTL RBAC bootstrap, teardown + report.
- `scripts/phase72-container-probe.py`: before/during/after runtime tests with credential denial, no-certificate denial, scoped RBAC, real etcd consume + injected application response loss + read-only reconciliation.
- `tests/test_phase72_security.py`: offline Python security policy and fault tests.

The probe and Docker workflow remain *unproven on Windows* until the operator runs them. No actual network packet-loss injection, real fencing or production promotion.
