from __future__ import annotations

import hashlib
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from .tenant import TenantContext, require_tenant


class ObjectStorageError(RuntimeError):
    """Raised for object storage boundary violations or adapter failures."""


@dataclass(frozen=True, slots=True)
class StoredObject:
    tenant_id: str
    object_key: str
    content_type: str
    size_bytes: int
    checksum_sha256: str
    version_id: str | None = None


class ObjectStorage(Protocol):
    def put(
        self,
        tenant: TenantContext,
        object_key: str,
        data: bytes,
        *,
        content_type: str = "application/octet-stream",
    ) -> StoredObject: ...

    def get(self, tenant: TenantContext, object_key: str) -> bytes: ...

    def head(self, tenant: TenantContext, object_key: str) -> StoredObject | None: ...


def scoped_object_key(tenant: TenantContext | None, object_key: str) -> str:
    context = require_tenant(tenant)
    value = object_key.strip().replace("\\", "/")
    if not value or value.startswith("/") or ".." in value.split("/"):
        raise ObjectStorageError("object_key must be a non-empty relative key")
    return f"{context.tenant_id}/{value}"


class LocalFilesystemObjectStorage:
    """Development adapter; production should use versioned object storage."""

    def __init__(self, root: str | Path) -> None:
        self.root = Path(root).expanduser().resolve()
        self.root.mkdir(parents=True, exist_ok=True)

    def _path(self, tenant: TenantContext, object_key: str) -> Path:
        scoped = scoped_object_key(tenant, object_key)
        path = (self.root / scoped).resolve()
        if self.root not in path.parents:
            raise ObjectStorageError("resolved object path escaped storage root")
        return path

    def put(
        self,
        tenant: TenantContext,
        object_key: str,
        data: bytes,
        *,
        content_type: str = "application/octet-stream",
    ) -> StoredObject:
        if not isinstance(data, bytes):
            raise TypeError("object data must be bytes")
        target = self._path(tenant, object_key)
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, temporary_name = tempfile.mkstemp(prefix=".prooflayer-", dir=target.parent)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary_name, target)
        finally:
            Path(temporary_name).unlink(missing_ok=True)
        checksum = hashlib.sha256(data).hexdigest()
        return StoredObject(
            tenant_id=require_tenant(tenant).tenant_id,
            object_key=object_key,
            content_type=content_type,
            size_bytes=len(data),
            checksum_sha256=checksum,
        )

    def get(self, tenant: TenantContext, object_key: str) -> bytes:
        path = self._path(tenant, object_key)
        try:
            return path.read_bytes()
        except FileNotFoundError as exc:
            raise ObjectStorageError("object not found") from exc

    def head(self, tenant: TenantContext, object_key: str) -> StoredObject | None:
        path = self._path(tenant, object_key)
        if not path.is_file():
            return None
        data = path.read_bytes()
        return StoredObject(
            tenant_id=require_tenant(tenant).tenant_id,
            object_key=object_key,
            content_type="application/octet-stream",
            size_bytes=len(data),
            checksum_sha256=hashlib.sha256(data).hexdigest(),
        )


class S3ObjectStorage:
    """Optional boto3 adapter with tenant-scoped object keys."""

    def __init__(self, bucket: str, *, client: Any | None = None, prefix: str = "prooflayer") -> None:
        self.bucket = bucket
        self.prefix = prefix.strip("/")
        self.client = client

    def _client(self) -> Any:
        if self.client is not None:
            return self.client
        try:
            import boto3  # type: ignore[import-not-found]
        except ImportError as exc:
            raise ObjectStorageError(
                "boto3 is required only for S3ObjectStorage; install prooflayer-starter[s3]"
            ) from exc
        self.client = boto3.client("s3")
        return self.client

    def _key(self, tenant: TenantContext, object_key: str) -> str:
        scoped = scoped_object_key(tenant, object_key)
        return f"{self.prefix}/{scoped}" if self.prefix else scoped

    def put(
        self,
        tenant: TenantContext,
        object_key: str,
        data: bytes,
        *,
        content_type: str = "application/octet-stream",
    ) -> StoredObject:
        checksum = hashlib.sha256(data).hexdigest()
        response = self._client().put_object(
            Bucket=self.bucket,
            Key=self._key(tenant, object_key),
            Body=data,
            ContentType=content_type,
            Metadata={"sha256": checksum, "tenant-id": require_tenant(tenant).tenant_id},
        )
        return StoredObject(
            tenant_id=require_tenant(tenant).tenant_id,
            object_key=object_key,
            content_type=content_type,
            size_bytes=len(data),
            checksum_sha256=checksum,
            version_id=response.get("VersionId"),
        )

    def get(self, tenant: TenantContext, object_key: str) -> bytes:
        response = self._client().get_object(Bucket=self.bucket, Key=self._key(tenant, object_key))
        return response["Body"].read()

    def head(self, tenant: TenantContext, object_key: str) -> StoredObject | None:
        try:
            response = self._client().head_object(Bucket=self.bucket, Key=self._key(tenant, object_key))
        except Exception as exc:  # boto3 exception types are client-specific
            if exc.__class__.__name__ in {"NoSuchKey", "NotFound", "ClientError"}:
                return None
            raise
        metadata = response.get("Metadata", {})
        return StoredObject(
            tenant_id=require_tenant(tenant).tenant_id,
            object_key=object_key,
            content_type=response.get("ContentType", "application/octet-stream"),
            size_bytes=int(response.get("ContentLength", 0)),
            checksum_sha256=metadata.get("sha256", ""),
            version_id=response.get("VersionId"),
        )
