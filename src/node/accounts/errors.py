"""Domain errors of the accounts service that the HTTP layer maps to responses (PRD §3b)."""

from __future__ import annotations


class AuthError(Exception):
  """Base of the errors an authentication check can raise."""


class Unauthenticated(AuthError):
  """No valid session for the token: `401 unauthenticated` (one message for every cause)."""


class StoreUnavailable(AuthError):
  """The account store cannot be used (degraded mode, lock timeout): `503`."""

  def __init__(self, retry_after: int = 5, message: str = "account store unavailable") -> None:
    super().__init__(message)
    self.retry_after = retry_after


class AuditUnavailable(AuthError):
  """A fail-closed audit append is impossible: `503 audit_unavailable`, `Retry-After: 5`."""

  def __init__(self, message: str = "audit log unavailable") -> None:
    super().__init__(message)
    self.retry_after = 5
