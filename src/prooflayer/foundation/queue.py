from __future__ import annotations

import json
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from threading import RLock
from typing import Any, Protocol
from uuid import uuid4

from .tenant import TenantContext, require_tenant


def _now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(frozen=True, slots=True)
class QueueMessage:
    job_id: str
    tenant_id: str
    job_type: str
    payload: dict[str, Any]
    attempts: int = 0


class Queue(Protocol):
    def enqueue(
        self,
        tenant: TenantContext,
        job_type: str,
        payload: dict[str, Any],
        *,
        idempotency_key: str | None = None,
    ) -> QueueMessage: ...

    def receive(self, tenant: TenantContext, *, limit: int = 1) -> list[QueueMessage]: ...

    def ack(self, tenant: TenantContext, job_id: str) -> None: ...

    def nack(self, tenant: TenantContext, job_id: str, *, retry: bool = True) -> None: ...


class InMemoryQueue:
    """Deterministic local queue used until a durable worker broker is added."""

    def __init__(self) -> None:
        self._lock = RLock()
        self._pending: dict[str, deque[QueueMessage]] = {}
        self._inflight: dict[tuple[str, str], QueueMessage] = {}
        self._idempotency: dict[tuple[str, str], QueueMessage] = {}

    def enqueue(
        self,
        tenant: TenantContext,
        job_type: str,
        payload: dict[str, Any],
        *,
        idempotency_key: str | None = None,
    ) -> QueueMessage:
        context = require_tenant(tenant)
        with self._lock:
            if idempotency_key is not None:
                existing = self._idempotency.get((context.tenant_id, idempotency_key))
                if existing is not None:
                    return existing
            message = QueueMessage(str(uuid4()), context.tenant_id, job_type, dict(payload))
            self._pending.setdefault(context.tenant_id, deque()).append(message)
            if idempotency_key is not None:
                self._idempotency[(context.tenant_id, idempotency_key)] = message
            return message

    def receive(self, tenant: TenantContext, *, limit: int = 1) -> list[QueueMessage]:
        context = require_tenant(tenant)
        if limit < 1:
            raise ValueError("limit must be positive")
        with self._lock:
            pending = self._pending.setdefault(context.tenant_id, deque())
            messages = []
            for _ in range(min(limit, len(pending))):
                message = pending.popleft()
                self._inflight[(context.tenant_id, message.job_id)] = message
                messages.append(message)
            return messages

    def ack(self, tenant: TenantContext, job_id: str) -> None:
        context = require_tenant(tenant)
        with self._lock:
            self._inflight.pop((context.tenant_id, job_id), None)

    def nack(self, tenant: TenantContext, job_id: str, *, retry: bool = True) -> None:
        context = require_tenant(tenant)
        with self._lock:
            message = self._inflight.pop((context.tenant_id, job_id), None)
            if message is not None and retry:
                self._pending.setdefault(context.tenant_id, deque()).appendleft(
                    QueueMessage(message.job_id, message.tenant_id, message.job_type, message.payload, message.attempts + 1)
                )


class PostgresQueue:
    """Durable queue implementation using jobs and SKIP LOCKED."""

    def __init__(self, connection_factory: Any, *, lease_seconds: int = 60) -> None:
        self.connection_factory = connection_factory
        self.lease_seconds = lease_seconds

    def enqueue(
        self,
        tenant: TenantContext,
        job_type: str,
        payload: dict[str, Any],
        *,
        idempotency_key: str | None = None,
    ) -> QueueMessage:
        context = require_tenant(tenant)
        with self.connection_factory.session(context) as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """
                    INSERT INTO jobs(job_id, tenant_id, job_type, payload_json, idempotency_key)
                    VALUES (%s, %s, %s, %s::jsonb, %s)
                    ON CONFLICT (tenant_id, idempotency_key) DO NOTHING
                    RETURNING job_id, attempts
                    """,
                    (str(uuid4()), context.tenant_id, job_type, json.dumps(payload), idempotency_key),
                )
                row = cursor.fetchone()
                if row is None and idempotency_key is not None:
                    cursor.execute(
                        "SELECT job_id, attempts, job_type, payload_json FROM jobs WHERE tenant_id = %s AND idempotency_key = %s",
                        (context.tenant_id, idempotency_key),
                    )
                    existing = cursor.fetchone()
                    if existing is not None:
                        return QueueMessage(str(existing[0]), context.tenant_id, str(existing[2]), existing[3], int(existing[1]))
                if row is None:
                    raise RuntimeError("queue insert did not return a job")
                return QueueMessage(str(row[0]), context.tenant_id, job_type, dict(payload), int(row[1]))

    def receive(self, tenant: TenantContext, *, limit: int = 1) -> list[QueueMessage]:
        context = require_tenant(tenant)
        if limit < 1:
            raise ValueError("limit must be positive")
        lease_until = _now() + timedelta(seconds=self.lease_seconds)
        with self.connection_factory.session(context) as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """
                    WITH claimed AS (
                        SELECT job_id FROM jobs
                        WHERE tenant_id = %s
                          AND status IN ('queued', 'leased')
                          AND available_at <= now()
                          AND (leased_until IS NULL OR leased_until < now())
                        ORDER BY created_at
                        FOR UPDATE SKIP LOCKED
                        LIMIT %s
                    )
                    UPDATE jobs AS j
                    SET status = 'leased', attempts = j.attempts + 1,
                        leased_until = %s, updated_at = now()
                    FROM claimed
                    WHERE j.job_id = claimed.job_id
                    RETURNING j.job_id, j.job_type, j.payload_json, j.attempts
                    """,
                    (context.tenant_id, limit, lease_until),
                )
                rows = cursor.fetchall()
        return [
            QueueMessage(str(row[0]), context.tenant_id, str(row[1]), row[2], int(row[3]))
            for row in rows
        ]

    def ack(self, tenant: TenantContext, job_id: str) -> None:
        context = require_tenant(tenant)
        with self.connection_factory.session(context) as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    "UPDATE jobs SET status = 'succeeded', leased_until = NULL, updated_at = now() WHERE tenant_id = %s AND job_id = %s",
                    (context.tenant_id, job_id),
                )

    def nack(self, tenant: TenantContext, job_id: str, *, retry: bool = True) -> None:
        context = require_tenant(tenant)
        status = "queued" if retry else "failed"
        with self.connection_factory.session(context) as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    "UPDATE jobs SET status = %s, leased_until = NULL, available_at = now(), updated_at = now() WHERE tenant_id = %s AND job_id = %s",
                    (status, context.tenant_id, job_id),
                )
