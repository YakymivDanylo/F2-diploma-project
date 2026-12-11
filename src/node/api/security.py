"""HTTP authentication dependencies (PRD §3b FR-13, FR-15, FR-19).

Independent of the accounts service: the service is reached through the `Authenticator`
protocol on `request.app.state.authenticator` (wired in Slice 3b-7). Until it is wired, every
protected route fails closed with `503 auth_store_unavailable`.

Header grammar: `Authorization: <scheme> <token>` where the scheme is `Bearer` in any case
(RFC 7235), exactly ONE space, and the token matches `^[A-Za-z0-9_-]{43}$` (32 random bytes,
URL-safe base64). Anything else, and more than one `Authorization` header, is the same `401`.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import time
from collections.abc import Awaitable, Callable
from typing import Protocol

from fastapi import Request

from node.accounts.errors import AuditUnavailable, StoreUnavailable, Unauthenticated
from node.accounts.model import Principal, Role
from node.errors import ApiError

log = logging.getLogger("node.auth")

_TOKEN = re.compile(r"[A-Za-z0-9_-]{43}", re.ASCII)
UNAUTH_WARNING_INTERVAL_S = 60.0


class Authenticator(Protocol):
  async def authenticate(self, token: str) -> Principal: ...


DeniedHook = Callable[[Request, Principal, str], Awaitable[None]]


def parse_bearer(request: Request) -> str | None:
  """The token of a well-formed `Authorization: Bearer <token>` header, else None."""
  values = request.headers.getlist("authorization")
  if len(values) != 1:
    return None
  parts = values[0].split(" ")
  if len(parts) != 2 or parts[0].lower() != "bearer":
    return None
  token = parts[1]
  return token if _TOKEN.fullmatch(token) else None


def source_ip(request: Request) -> str | None:
  """The TRANSPORT peer address in canonical form (never a forwarded header); None if absent
  or not an IP address (D-12)."""
  client = request.scope.get("client")
  if not client:
    return None
  try:
    return str(ipaddress.ip_address(client[0]))
  except ValueError:
    return None


class Unauth401Counter:
  """Counts unauthenticated `401`s; at most ONE WARNING per interval, with the count and never
  a header value (FR-15: an unauthenticated flood must not grow any log per request)."""

  def __init__(
    self,
    mono: Callable[[], float] = time.monotonic,
    interval_s: float = UNAUTH_WARNING_INTERVAL_S,
  ) -> None:
    self._mono = mono
    self._interval = interval_s
    self._count = 0
    self._last: float | None = None

  def record(self) -> None:
    self._count += 1
    now = self._mono()
    if self._last is None or now - self._last >= self._interval:
      log.warning("%d unauthenticated request(s) rejected with 401", self._count)
      self._count = 0
      self._last = now


def _counter(request: Request) -> Unauth401Counter:
  counter = getattr(request.app.state, "unauth_counter", None)
  if counter is None:
    counter = Unauth401Counter()
    request.app.state.unauth_counter = counter
  return counter


def unauthenticated(request: Request) -> ApiError:
  _counter(request).record()
  return ApiError(
    401, "unauthenticated", "authentication required", headers={"WWW-Authenticate": "Bearer"}
  )


def _store_unavailable(retry_after: int) -> ApiError:
  return ApiError(
    503,
    "auth_store_unavailable",
    "the account store is unavailable",
    headers={"Retry-After": str(retry_after)},
  )


async def _denied(request: Request, principal: Principal, code: str, message: str) -> ApiError:
  hook: DeniedHook | None = getattr(request.app.state, "on_denied", None)
  if hook is not None:
    try:  # `authz_denied` is best effort (FR-15.7(c), TC-AC-23.6): the 403 never changes
      await hook(request, principal, code)
    except Exception as exc:  # noqa: BLE001 - any audit fault
      log.error("authz_denied could not be audited (%s)", type(exc).__name__)
  return ApiError(403, code, message)


async def authenticate_request(request: Request) -> Principal:
  """Resolve the caller or raise the mapped `ApiError`; checks no role and no pending change."""
  token = parse_bearer(request)
  if token is None:  # missing or malformed: no store access needed (OQ-3)
    raise unauthenticated(request)
  authenticator: Authenticator | None = getattr(request.app.state, "authenticator", None)
  if authenticator is None:
    raise _store_unavailable(5)
  try:
    return await authenticator.authenticate(token)
  except Unauthenticated:
    raise unauthenticated(request) from None
  except StoreUnavailable as exc:
    raise _store_unavailable(exc.retry_after) from None
  except AuditUnavailable as exc:
    raise ApiError(
      503,
      "audit_unavailable",
      "the audit log is unavailable",
      headers={"Retry-After": str(exc.retry_after)},
    ) from None


def require_session(
  *, allow_must_change: bool = False
) -> Callable[[Request], Awaitable[Principal]]:
  """Dependency: a valid session; a pending password change is `403` unless allowed (the
  self-service endpoints `/auth/me`, `/auth/logout`, `/auth/change-password`)."""

  async def dependency(request: Request) -> Principal:
    principal = await authenticate_request(request)
    if principal.must_change_password and not allow_must_change:
      raise await _denied(
        request, principal, "password_change_required", "change your password first"
      )
    return principal

  return dependency


def require_role(role: Role) -> Callable[[Request], Awaitable[Principal]]:
  """Dependency: a valid session of `role` with no pending password change."""
  session = require_session()

  async def dependency(request: Request) -> Principal:
    principal = await session(request)
    if principal.role is not role:
      raise await _denied(request, principal, "forbidden", "this account may not do this")
    return principal

  return dependency
