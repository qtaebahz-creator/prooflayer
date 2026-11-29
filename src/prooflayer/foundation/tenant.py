from __future__ import annotations

from dataclasses import dataclass
from uuid import UUID


class TenantContextError(ValueError):
    """Raised when an operation has no valid tenant boundary."""


@dataclass(frozen=True, slots=True)
class TenantContext:
    """Explicit tenant identity required by every v0.7 scoped operation."""

    tenant_id: str

    def __post_init__(self) -> None:
        try:
            normalized = str(UUID(str(self.tenant_id)))
        except (TypeError, ValueError) as exc:
            raise TenantContextError("tenant_id must be a valid UUID") from exc
        object.__setattr__(self, "tenant_id", normalized)

    @classmethod
    def from_uuid(cls, value: UUID) -> "TenantContext":
        return cls(str(value))


def require_tenant(context: TenantContext | None) -> TenantContext:
    if context is None:
        raise TenantContextError("tenant context is required; unscoped access is refused")
    return context
