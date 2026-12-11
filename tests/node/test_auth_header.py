"""Slice 3b-3: `Authorization` header grammar and error mapping (FR-13, FR-15; UC-AC-8-E3)."""

from __future__ import annotations

import logging
import secrets
from collections.abc import Iterator
from typing import Annotated

import pytest
from fastapi import Depends, FastAPI, Request
from fastapi.testclient import TestClient

from node.accounts.errors import AuditUnavailable, StoreUnavailable, Unauthenticated
from node.accounts.model import Principal, Role
from node.api.security import (
  Unauth401Counter,
  parse_bearer,
  require_role,
  require_session,
  source_ip,
)
from node.errors import install_error_handlers

IssuerP = Annotated[Principal, Depends(require_role(Role.ISSUER))]
SelfP = Annotated[Principal, Depends(require_session(allow_must_change=True))]
TOKEN = secrets.token_urlsafe(32)
assert len(TOKEN) == 43


class StubAuthenticator:
  def __init__(self) -> None:
    self.principal = Principal("acc-1", "reg1", Role.ISSUER, False, "sess-1")
    self.raise_: Exception | None = None
    self.tokens: list[str] = []

  async def authenticate(self, token: str) -> Principal:
    self.tokens.append(token)
    if self.raise_ is not None:
      raise self.raise_
    return self.principal


@pytest.fixture
def app() -> Iterator[tuple[TestClient, StubAuthenticator, list[tuple[str, str]]]]:
  api = FastAPI()
  install_error_handlers(api)
  stub = StubAuthenticator()
  denied: list[tuple[str, str]] = []

  async def on_denied(request: Request, principal: Principal, code: str) -> None:
    denied.append((principal.account_id, code))

  api.state.authenticator = stub
  api.state.on_denied = on_denied

  @api.post("/issue")
  async def issue(p: IssuerP) -> dict[str, str]:
    return {"account": p.account_id}

  @api.get("/me")
  async def me(p: SelfP) -> dict[str, str]:
    return {"account": p.account_id}

  with TestClient(api) as client:
    yield client, stub, denied


def _auth(value: str) -> dict[str, str]:
  return {"Authorization": value}


@pytest.mark.parametrize("scheme", ["Bearer", "bearer", "BEARER", "bEaReR"])
def test_scheme_is_case_insensitive(app, scheme: str) -> None:  # type: ignore[no-untyped-def]
  """Traceability: TC-AC-7.16."""
  client, stub, _ = app
  assert client.post("/issue", headers=_auth(f"{scheme} {TOKEN}")).status_code == 200
  assert stub.tokens == [TOKEN]


@pytest.mark.parametrize(
  "value",
  [
    f"Bearer{TOKEN}",
    f"Bearer  {TOKEN}",
    f" Bearer {TOKEN}",
    f"Bearer {TOKEN} ",
    f"Bearer {TOKEN[:42]}",
    f"Bearer {TOKEN}A",
    "Bearer " + "+" * 43,
    "Bearer " + "/" * 43,
    "Bearer " + "=" * 43,
    f"Basic {TOKEN}",
    f"Token {TOKEN}",
    "Bearer",
    "",
  ],
)
def test_malformed_header_is_one_identical_401(app, value: str) -> None:  # type: ignore[no-untyped-def]
  """Traceability: TC-AC-7.16."""
  client, stub, _ = app
  bad = client.post("/issue", headers=_auth(value))
  missing = client.post("/issue")
  assert bad.status_code == missing.status_code == 401
  assert (
    bad.json()
    == missing.json()
    == {"error": {"code": "unauthenticated", "message": "authentication required", "details": {}}}
  )
  assert bad.headers["www-authenticate"] == "Bearer"
  assert stub.tokens == []  # the store is never consulted for a malformed header


def test_two_authorization_headers_are_401(app) -> None:  # type: ignore[no-untyped-def]
  client, stub, _ = app
  response = client.post(
    "/issue", headers=[("Authorization", f"Bearer {TOKEN}"), ("Authorization", f"Bearer {TOKEN}")]
  )
  assert response.status_code == 401 and stub.tokens == []


def test_token_in_query_or_body_is_ignored(app) -> None:  # type: ignore[no-untyped-def]
  client, stub, _ = app
  assert client.post(f"/issue?token={TOKEN}", json={"token": TOKEN}).status_code == 401
  assert stub.tokens == []


@pytest.mark.parametrize(
  ("error", "status", "code", "retry_after"),
  [
    (Unauthenticated(), 401, "unauthenticated", None),
    (StoreUnavailable(5), 503, "auth_store_unavailable", "5"),
    (StoreUnavailable(2), 503, "auth_store_unavailable", "2"),
    (AuditUnavailable(), 503, "audit_unavailable", "5"),
  ],
)
def test_domain_errors_map_exactly(  # type: ignore[no-untyped-def]
  app, error: Exception, status: int, code: str, retry_after: str | None
) -> None:
  """Traceability: TC-AC-26.4."""
  client, stub, _ = app
  stub.raise_ = error
  response = client.post("/issue", headers=_auth(f"Bearer {TOKEN}"))
  assert response.status_code == status
  assert response.json()["error"]["code"] == code
  assert response.headers.get("retry-after") == retry_after


def test_wrong_role_is_403_forbidden_and_hooked(app) -> None:  # type: ignore[no-untyped-def]
  client, stub, denied = app
  stub.principal = Principal("op-1", "op1", Role.OPERATOR, False, "s")
  response = client.post("/issue", headers=_auth(f"Bearer {TOKEN}"))
  assert response.status_code == 403 and response.json()["error"]["code"] == "forbidden"
  assert denied == [("op-1", "forbidden")]


def test_pending_password_change_is_403_except_where_allowed(app) -> None:  # type: ignore[no-untyped-def]
  """Traceability: TC-AC-9.1."""
  client, stub, denied = app
  stub.principal = Principal("acc-1", "reg1", Role.ISSUER, True, "s")
  response = client.post("/issue", headers=_auth(f"Bearer {TOKEN}"))
  assert response.status_code == 403
  assert response.json()["error"]["code"] == "password_change_required"
  assert denied == [("acc-1", "password_change_required")]
  assert client.get("/me", headers=_auth(f"Bearer {TOKEN}")).status_code == 200


def test_no_authenticator_wired_fails_closed() -> None:
  api = FastAPI()
  install_error_handlers(api)

  @api.post("/issue")
  async def issue(p: IssuerP) -> dict[str, str]:
    return {}

  with TestClient(api) as client:
    response = client.post("/issue", headers=_auth(f"Bearer {TOKEN}"))
  assert response.status_code == 503
  assert response.json()["error"]["code"] == "auth_store_unavailable"
  assert client.post("/issue").status_code == 401  # malformed/missing still 401 first


def test_parse_bearer_and_source_ip_on_raw_scopes() -> None:
  """Traceability: TC-AC-25.8."""

  def request(headers: list[tuple[bytes, bytes]], client: object) -> Request:
    return Request({"type": "http", "headers": headers, "client": client})

  assert parse_bearer(request([(b"authorization", f"Bearer {TOKEN}".encode())], None)) == TOKEN
  assert source_ip(request([], ("10.0.0.7", 1))) == "10.0.0.7"
  assert source_ip(request([], ("2001:0db8::0001", 1))) == "2001:db8::1"
  assert source_ip(request([], ("testclient", 1))) is None
  assert source_ip(request([], None)) is None


def test_unauthenticated_warning_is_rate_limited(caplog: pytest.LogCaptureFixture) -> None:
  now = [0.0]
  counter = Unauth401Counter(mono=lambda: now[0])
  with caplog.at_level(logging.WARNING, logger="node.auth"):
    for _ in range(1000):
      counter.record()
    now[0] = 59.9
    counter.record()
    now[0] = 60.0
    counter.record()
  lines = [r.getMessage() for r in caplog.records]
  assert lines == [
    "1 unauthenticated request(s) rejected with 401",
    "1001 unauthenticated request(s) rejected with 401",
  ]


def test_401_warning_never_contains_the_header(app, caplog: pytest.LogCaptureFixture) -> None:  # type: ignore[no-untyped-def]
  client, _, _ = app
  sentinel = "Bearer " + "S" * 43 + "x"
  with caplog.at_level(logging.DEBUG):
    client.post("/issue", headers=_auth(sentinel))
  assert all("SSSS" not in r.getMessage() for r in caplog.records)
