"""`/auth/*`: login, logout, who-am-I, change password (PRD §3b FR-8 to FR-12).

No route declares a body parameter: authentication runs first (a dependency) and the handler
then reads the body with the shared strict parser (FR-13). `POST /auth/login` has no session
to check and ignores any `Authorization` header.
"""

from __future__ import annotations

from collections.abc import Awaitable
from typing import Annotated, Any, NoReturn

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, ConfigDict

from node.accounts import AccountService, Principal
from node.accounts.errors import (
  AccountMissing,
  AuditUnavailable,
  AuthError,
  InvalidCredentials,
  InvalidCurrentPassword,
  InvalidInput,
  OperatorProtected,
  RateLimited,
  StoreUnavailable,
  Unauthenticated,
  UsernameUnavailable,
)
from node.accounts.passwords import HashBusy
from node.api.json_body import parse_strict
from node.api.security import require_session, source_ip, unauthenticated
from node.errors import ApiError

router = APIRouter(prefix="/auth", tags=["auth"])
Session = Annotated[Principal, Depends(require_session(allow_must_change=True))]
INVALID_CREDENTIALS = "Invalid username or password"


class LoginRequest(BaseModel):
  model_config = ConfigDict(extra="forbid")

  username: str
  password: str


class ChangePasswordRequest(BaseModel):
  model_config = ConfigDict(extra="forbid")

  current_password: str
  new_password: str


def _service(request: Request) -> AccountService:
  service: AccountService = request.app.state.context.accounts
  return service


def raise_mapped(request: Request, exc: Exception) -> NoReturn:
  """One mapping of the accounts domain errors to the FR-19 envelope (also used by /admin)."""
  if isinstance(exc, InvalidCredentials):
    raise ApiError(401, "invalid_credentials", INVALID_CREDENTIALS) from None
  if isinstance(exc, Unauthenticated):
    raise unauthenticated(request) from None
  if isinstance(exc, RateLimited):
    raise ApiError(
      429,
      "login_rate_limited",
      "too many failed attempts; try again later",
      headers={"Retry-After": str(exc.retry_after)},
    ) from None
  if isinstance(exc, HashBusy):
    raise ApiError(
      503, "login_busy", "the server is busy; try again", headers={"Retry-After": "1"}
    ) from None
  if isinstance(exc, StoreUnavailable):
    raise ApiError(
      503,
      "auth_store_unavailable",
      "the account store is unavailable",
      headers={"Retry-After": str(exc.retry_after)},
    ) from None
  if isinstance(exc, AuditUnavailable):
    raise ApiError(
      503,
      "audit_unavailable",
      "the audit log is unavailable",
      headers={"Retry-After": str(exc.retry_after)},
    ) from None
  if isinstance(exc, InvalidCurrentPassword):
    raise ApiError(403, "invalid_current_password", "the current password is wrong") from None
  if isinstance(exc, InvalidInput):  # the message names the rule, never the value
    raise ApiError(422, "validation_error", str(exc)) from None
  if isinstance(exc, UsernameUnavailable):
    raise ApiError(409, "username_taken", "this username is already taken") from None
  if isinstance(exc, AccountMissing):
    raise ApiError(404, "not_found", "no such account") from None
  if isinstance(exc, OperatorProtected):
    raise ApiError(
      403, "operator_account_protected", "operator accounts cannot be changed here"
    ) from None
  raise exc


async def mapped[T](request: Request, call: Awaitable[T]) -> T:
  try:
    return await call
  except (AuthError, HashBusy) as exc:
    raise_mapped(request, exc)


@router.post("/login")
async def login(request: Request) -> dict[str, Any]:
  body = parse_strict(await request.body(), request.headers.get("content-type"), LoginRequest)
  service = _service(request)
  result = await mapped(request, service.login(body.username, body.password, source_ip(request)))
  return {
    "token": result.token,
    "token_type": "Bearer",
    "expires_at": result.session.expires_at,
    "expires_in_s": service.config.session_ttl_s,
    "account": {
      "account_id": result.account.account_id,
      "username": result.account.username,
      "role": result.account.role.value,
      "must_change_password": result.account.must_change_password,
    },
  }


@router.post("/logout", status_code=204)
async def logout(request: Request, principal: Session) -> Response:
  await mapped(request, _service(request).logout(principal, source_ip(request)))
  return Response(status_code=204)


@router.get("/me")
async def me(request: Request, principal: Session) -> dict[str, Any]:
  expires_at = await mapped(request, _service(request).session_expiry(principal))
  return {
    "account_id": principal.account_id,
    "username": principal.username,
    "role": principal.role.value,
    "must_change_password": principal.must_change_password,
    "expires_at": expires_at,
  }


@router.post("/change-password", status_code=204)
async def change_password(request: Request, principal: Session) -> Response:
  body = parse_strict(
    await request.body(), request.headers.get("content-type"), ChangePasswordRequest
  )
  await mapped(
    request,
    _service(request).change_password(
      principal, body.current_password, body.new_password, source_ip(request)
    ),
  )
  return Response(status_code=204)
