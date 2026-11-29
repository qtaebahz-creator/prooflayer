class ProofLayerError(Exception):
    """Base error for the reference implementation."""


class ContractError(ProofLayerError):
    """The contract document or evidence is invalid."""


class ContractNotFound(ProofLayerError):
    """No registered contract has the requested identifier."""


class InvalidTransition(ProofLayerError):
    """A lifecycle transition is not permitted."""


class PolicyDenied(ProofLayerError):
    """A requested operation violates the active contract."""

