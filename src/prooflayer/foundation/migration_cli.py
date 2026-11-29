from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

from .db import PostgresConfig, PostgresConnectionFactory
from .migration import export_sqlite_read_only, import_to_postgres, plan_import
from .tenant import TenantContext


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="prooflayer-migration-readonly",
        description="Export v0.6 SQLite read-only and plan an explicit PostgreSQL import",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    export_parser = subparsers.add_parser("export", help="read SQLite without writing to it")
    export_parser.add_argument("--sqlite", required=True)
    export_parser.add_argument("--output", required=True)

    plan_parser = subparsers.add_parser("plan-import", help="validate an export without target writes")
    plan_parser.add_argument("--input", required=True)
    plan_parser.add_argument("--tenant-id", required=True)

    apply_parser = subparsers.add_parser(
        "apply-import",
        help="explicitly write a validated export to an existing PostgreSQL tenant",
    )
    apply_parser.add_argument("--input", required=True)
    apply_parser.add_argument("--tenant-id", required=True)
    apply_parser.add_argument("--confirm-target-write", action="store_true")

    args = parser.parse_args()
    if args.command == "export":
        bundle = export_sqlite_read_only(args.sqlite)
        Path(args.output).write_text(
            json.dumps(bundle, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        print(json.dumps({"exported": True, "output": args.output, "readOnlySource": True}, indent=2))
        return 0

    bundle = json.loads(Path(args.input).read_text(encoding="utf-8"))
    tenant = TenantContext(args.tenant_id)
    if args.command == "plan-import":
        print(json.dumps(plan_import(bundle, tenant).as_dict(), ensure_ascii=False, indent=2))
        return 0

    if not args.confirm_target_write:
        raise SystemExit("refusing target write without --confirm-target-write")
    factory = PostgresConnectionFactory(PostgresConfig.from_environment(dict(os.environ)))
    with factory.session(tenant) as connection:
        result = import_to_postgres(connection, bundle, tenant, dry_run=False)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
