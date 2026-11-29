#!/bin/sh
set -eu
[ "${PATRONI_SCOPE:-}" != "" ] || { echo 'PATRONI_SCOPE required' >&2; exit 2; }
[ "${PATRONI_NAME:-}" != "" ] || { echo 'PATRONI_NAME required' >&2; exit 2; }
[ "${PATRONI_SUPERUSER_PASSWORD:-}" != "" ] || { echo 'superuser password required' >&2; exit 2; }
[ "${PATRONI_REPLICATION_PASSWORD:-}" != "" ] || { echo 'replication password required' >&2; exit 2; }
mkdir -p /var/lib/postgresql/data/pgdata
chown -R postgres:postgres /var/lib/postgresql/data
chmod 700 /var/lib/postgresql/data/pgdata
exec gosu postgres /opt/patroni-venv/bin/patroni /etc/patroni.yml
