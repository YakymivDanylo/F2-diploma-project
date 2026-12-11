"""`/admin/*`: operator management of ISSUER accounts and the audit log reader (PRD §3b FR-4,
FR-15.5).

Every route depends on `require_role(OPERATOR)` (size limit, authentication, pending change,
role — in that order) and only THEN reads its body with the strict parser; no route declares a
body parameter (FR-13). Operators are listed but can never be changed over HTTP.
"""

from __future__ import annotations

import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, ConfigDict

from node.accounts import AccountService, Principal, Role, Status
from node.accounts.audit import Event
from node.accounts.model import Account
from node.api.auth import mapped
from node.api.json_body import parse_strict
from node.api.security import require_role, source_ip
from node.errors import ApiError

router = APIRouter(prefix="/admin", tags=["admin"])
Operator = Annotated[Principal, Depends(require_role(Role.OPERATOR))]
ACCOUNTS_DEFAULT_LIMIT = 100
AUDIT_DEFAULT_LIMIT = 50


class CreateAccountRequest(BaseModel):
  model_config = ConfigDict(extra="forbid")  # a `role` field is a 422: HTTP creates issuers only

  username: str
  password: str


class ResetPasswordRequest(BaseModel):
  model_config = ConfigDict(extra="forbid")

  new_password: str


def account_object(account: Account) -> dict[str, Any]:
  """The ONE public shape of an account (FR-4): never the hash or session data."""
  return {
    "account_id": account.account_id,
    "username": account.username,
    "role": account.role.value,
    "status": account.status.value,
    "must_change_password": account.must_change_password,
    "created_at": account.created_at,
    "updated_at": account.updated_at,
    "created_by": account.created_by,
  }


def _service(request: Request) -> AccountService:
  service: AccountService = request.app.state.context.accounts
  return service


def _invalid(message: str) -> ApiError:
  return ApiError(422, "validation_error", message)


def _uuid(value: str, name: str) -> str:
  """Canonical lower-case form of a UUID (any case accepted), else `422`."""
  try:
    return str(uuid.UUID(value))
  except ValueError:
    raise _invalid(f"{name} must be a UUID") from None


def _page(request: Request, limit: int | None, offset: int, default: int) -> tuple[int, int]:
  maximum = request.app.state.context.config.max_page_size
  chosen = min(default, maximum) if limit is None else limit
  if not 1 <= chosen <= maximum:  # never clamped (B-4)
    raise _invalid(f"limit must be between 1 and {maximum}")
  if offset < 0:
    raise _invalid("offset must not be negative")
  return chosen, offset


@router.post("/accounts", status_code=201)
async def create_account(request: Request, operator: Operator) -> dict[str, Any]:
  body = parse_strict(
    await request.body(), request.headers.get("content-type"), CreateAccountRequest
  )
  account = await mapped(
    request,
    _service(request).admin_create(operator, body.username, body.password, source_ip(request)),
  )
  return account_object(account)


@router.get("/accounts")
async def list_accounts(
  request: Request,
  operator: Operator,
  limit: Annotated[int | None, Query()] = None,
  offset: Annotated[int, Query()] = 0,
) -> dict[str, Any]:
  chosen, start = _page(request, limit, offset, ACCOUNTS_DEFAULT_LIMIT)
  accounts, total = await mapped(request, _service(request).admin_list(chosen, start))
  return {"accounts": [account_object(a) for a in accounts], "total": total}


async def _set_status(
  request: Request, operator: Principal, account_id: str, status: Status
) -> dict[str, Any]:
  target = _uuid(account_id, "account_id")
  account = await mapped(
    request, _service(request).admin_set_status(operator, target, status, source_ip(request))
  )
  return account_object(account)


@router.post("/accounts/{account_id}/disable")
async def disable_account(request: Request, operator: Operator, account_id: str) -> dict[str, Any]:
  return await _set_status(request, operator, account_id, Status.DISABLED)


@router.post("/accounts/{account_id}/enable")
async def enable_account(request: Request, operator: Operator, account_id: str) -> dict[str, Any]:
  return await _set_status(request, operator, account_id, Status.ACTIVE)


@router.post("/accounts/{account_id}/reset-password")
async def reset_password(request: Request, operator: Operator, account_id: str) -> dict[str, Any]:
  target = _uuid(account_id, "account_id")
  body = parse_strict(
    await request.body(), request.headers.get("content-type"), ResetPasswordRequest
  )
  account = await mapped(
    request,
    _service(request).admin_reset_password(operator, target, body.new_password, source_ip(request)),
  )
  return account_object(account)


@router.get("/audit")
async def read_audit(
  request: Request,
  operator: Operator,
  limit: Annotated[int | None, Query()] = None,
  offset: Annotated[int, Query()] = 0,
  event: Annotated[str | None, Query()] = None,
  account_id: Annotated[str | None, Query()] = None,
) -> dict[str, Any]:
  chosen, start = _page(request, limit, offset, AUDIT_DEFAULT_LIMIT)
  try:
    kind = None if event is None else Event(event)
  except ValueError:
    raise _invalid("event must be a known audit event name") from None
  who = None if account_id is None else _uuid(account_id, "account_id")
  page = await mapped(
    request,
    _service(request).admin_audit(limit=chosen, offset=start, event=kind, account_id=who),
  )
  return {"entries": page.entries, "total": page.total}
