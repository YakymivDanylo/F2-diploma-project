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


class InvalidCredentials(AuthError):
  """Any failed login (unknown user, wrong password, disabled, bad pattern): ONE answer, `401`."""


class RateLimited(AuthError):
  """The username or the source IP is locked out: `429 login_rate_limited` + `Retry-After`."""

  def __init__(self, retry_after: int) -> None:
    super().__init__("too many failed attempts")
    self.retry_after = retry_after


class InvalidCurrentPassword(AuthError):
  """Change-password with a wrong current password: `403 invalid_current_password`."""


class InvalidInput(AuthError):
  """A request value violates the FR-5 rules: `422 validation_error` (never echoes it)."""


class PasswordRejected(InvalidInput):
  """The new password violates the policy or equals the current one: `422`."""


class UsernameUnavailable(AuthError):
  """`POST /admin/accounts` with a taken username: `409 username_taken`."""


class AccountMissing(AuthError):
  """An `/admin/accounts/{account_id}/...` target that does not exist: `404 not_found`."""


class OperatorProtected(AuthError):
  """An HTTP action whose target is an operator: `403 operator_account_protected`."""
