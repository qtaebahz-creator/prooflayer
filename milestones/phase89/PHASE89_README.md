# Phase 89 implementation scope

* Real disruptive majority-loss trial on pre-existing Phase87 single-Docker-host disposable etcd cluster only.
* Explicit flags needed for live `run`. Offline `validate`, `rehearse`, `dry-run` never communicate with Docker.
* Check SHA-256 plan, exact Docker ownership labels, fixed image and identities, 3-voter baseline, leader topology.
* Stop two **followers sequentially**; verify 2 survivors can linearizably read after the first stop.
* After second stop, require **two independently executed bounded probes** to the sole surviving leader to fail with specifically classified etcd timeout/no-leader, not auth or TLS error.
* Restore original two containers; verify original cluster and member IDs and 3 successful linearizable reads.
* If failure occurs post-stop, best-effort restoration of both; manual `recover` provided. Reports never include secret values or raw stderr.
* No physical host independence, host fencing, promotion, PostgreSQL failover, HA, RPO or RTO proof. Production blocked.
