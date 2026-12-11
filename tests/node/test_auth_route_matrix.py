"""Whole-surface matrices for the protected and public routes (PRD §3b FR-13, FR-15, FR-19,
FR-20; QA TC-AC-10.12, TC-AC-15.2, TC-AC-19.6, TC-AC-20.1, TC-AC-23.8, TC-AC-26.2,
TC-AC-26.6)."""

from __future__ import annotations

import io
import json
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from auth_helpers import (
  FAST,
  Node,
  accounts_dir,
  add_account,
  audit_entries,
  bearer,
  fail_on,
  password,
  run_cli,
  running_node,
)
from fastapi.routing import APIRoute
from node_helpers import NodeEnv

from blockchain_core import sha256_hex
from node.accounts import cli
from node.accounts.audit import Event

H1 = sha256_hex(b"route-matrix-1")
H2 = sha256_hex(b"route-matrix-2")
POW = {"CONSENSUS_MODE": "pow", "EXPECTED_DIFFICULTY": "1"}
ID = "00000000-0000-4000-8000-000000000000"


@pytest.fixture
def pow_node(node_env: NodeEnv) -> Iterator[Node]:
  with running_node(node_env.env, **POW) as node:
    yield node


def _protected(_node: Node | None = None) -> list[tuple[str, str]]:
  """Every route that needs a session: all of `/auth/*` but the login, all of `/admin/*`,
  and `POST /documents` (read from the routers, so a new route cannot be forgotten)."""
  from node.api.admin import router as admin_router
  from node.api.auth import router as auth_router
  from node.api.documents import router as documents_router

  routes = []
  for route in (*auth_router.routes, *admin_router.routes, *documents_router.routes):
    if not isinstance(route, APIRoute):
      continue
    for method in sorted(route.methods - {"HEAD"}):
      path = route.path.replace("{account_id}", ID)
      if path.startswith("/admin/") or (path.startswith("/auth/") and path != "/auth/login"):
        routes.append((method, path))
      elif (method, path) == ("POST", "/documents"):
        routes.append((method, path))
  return routes


# --- TC-AC-26.2: one identical 401 on every protected route ---------------------------------


def test_every_protected_route_gives_one_identical_401_tc_ac_26_2(
  node_env: NodeEnv, wall: Callable[[], int]
) -> None:
  """No header, a random token, an expired token and a revoked token, each with and without
  a malformed in-limit body: always `401 unauthenticated` with `WWW-Authenticate: Bearer`
  and one identical body; never `422`; no audit entry."""
  with running_node(node_env.env, **POW) as node:
    secret = add_account(node.env, "reg1")
    expired = node.token("reg1", secret)
    revoked = node.token("reg1", secret)
    assert node.client.post("/auth/logout", headers=bearer(revoked)).status_code == 204
    wall.advance(3_600_001)  # type: ignore[attr-defined]  # past the 1 h absolute TTL
    routes = _protected(node)
    assert len(routes) == 10, routes
    before = audit_entries(node.env)
    credentials: list[dict[str, str]] = [
      {},
      bearer("R" * 43),
      bearer(expired),
      bearer(revoked),
    ]
    bodies: list[bytes | None] = [None, b'{"bad', b'{"hash": 5, "x": [}']
    seen = set()
    for method, path in routes:
      for headers in credentials:
        for body in bodies:
          extra = {"Content-Type": "application/json"} if body is not None else {}
          response = node.client.request(method, path, content=body, headers={**headers, **extra})
          assert response.status_code == 401, (method, path, headers, body, response.text)
          assert response.headers["www-authenticate"] == "Bearer"
          seen.add(response.text)
    assert len(seen) == 1 and json.loads(seen.pop())["error"]["code"] == "unauthenticated"
    assert audit_entries(node.env) == before


# --- TC-AC-19.6: strict bodies on every route that takes one --------------------------------


def test_unknown_fields_and_duplicate_keys_are_422_tc_ac_19_6(pow_node: Node) -> None:
  op_secret = add_account(pow_node.env, "op1", "operator")
  op = bearer(pow_node.token("op1", op_secret))
  iss_secret = add_account(pow_node.env, "reg1")
  iss = bearer(pow_node.token("reg1", iss_secret))
  target = _account_id(pow_node, "reg1")
  valid: list[tuple[str, dict[str, str], dict[str, Any]]] = [
    ("/auth/login", {}, {"username": "reg1", "password": iss_secret}),
    ("/auth/change-password", iss, {"current_password": iss_secret, "new_password": password()}),
    ("/admin/accounts", op, {"username": "reg2", "password": password()}),
    (f"/admin/accounts/{target}/reset-password", op, {"new_password": password()}),
    ("/documents", iss, {"hash": H1, "metadata": {}}),
  ]
  before = audit_entries(pow_node.env)
  for path, headers, body in valid:
    unknown = pow_node.client.post(path, json={**body, "unexpected": 1}, headers=headers)
    first = next(iter(body))
    raw = json.dumps(body)[:-1] + f", {json.dumps(first)}: {json.dumps(body[first])}}}"
    duplicate = pow_node.client.post(
      path, content=raw, headers={**headers, "Content-Type": "application/json"}
    )
    for response in (unknown, duplicate):
      assert response.status_code == 422, (path, response.text)
      assert response.json()["error"]["code"] == "validation_error"
  # nothing was changed, issued or audited by any of the refused requests
  assert audit_entries(pow_node.env) == before
  assert len(pow_node.app.state.context.mempool) == 0


def _account_id(node: Node, username: str) -> str:
  raw = json.loads((accounts_dir(node.env) / "accounts.json").read_bytes())
  [account] = [a for a in raw["accounts"] if a["username"] == username]
  account_id: str = account["account_id"]
  return account_id


# --- TC-AC-15.2: public routes ignore every credential --------------------------------------


def test_public_routes_ignore_credentials_and_skip_the_store_tc_ac_15_2(
  node_env: NodeEnv, wall: Callable[[], int], monkeypatch: pytest.MonkeyPatch
) -> None:
  with running_node(node_env.env, **POW) as node:
    iss_secret = add_account(node.env, "reg1")
    iss = node.token("reg1", iss_secret)
    op = node.token("op1", add_account(node.env, "op1", "operator"))
    expired = node.token("reg1", iss_secret)
    assert (
      node.client.post(
        "/documents", json={"hash": H1, "metadata": {}}, headers=bearer(iss)
      ).status_code
      == 202
    )
    wall.advance(1)  # type: ignore[attr-defined]
    calls: list[str] = []
    service = node.service
    original = service.authenticate

    async def spy(token: str) -> Any:
      calls.append(token)
      return await original(token)

    monkeypatch.setattr(service, "authenticate", spy)
    variants: list[Any] = [
      bearer(iss),
      bearer(op),
      bearer(expired),
      {"Authorization": "garbage!!"},
      [("Authorization", f"Bearer {iss}"), ("Authorization", f"Bearer {op}")],
    ]
    for path in (
      f"/documents/{H1}",
      f"/documents/{H2}",
      "/chain",
      "/chain?limit=1",
      "/node/info",
      "/peers",
      "/metrics/consensus",
    ):
      plain = node.client.get(path)
      assert plain.status_code in (200, 404), path
      for headers in variants:
        response = node.client.get(path, headers=headers)
        assert response.status_code == plain.status_code, (path, headers)
        if path != "/node/info":  # carries a live clock reading
          assert response.json() == plain.json(), path
    assert node.client.get(f"/documents/{H2}").json()["error"]["code"] == "not_found"
    assert calls == []  # no public read consulted the account store


# --- TC-AC-20.1: the degraded-store matrix ---------------------------------------------------


@pytest.mark.parametrize(
  "damage",
  [b"{not json", b'{"format_version": 2, "accounts": []}', b'{"format_version": 1}'],
  ids=["not-json", "format-version", "schema"],
)
def test_degraded_store_matrix_tc_ac_20_1(node_env: NodeEnv, damage: bytes) -> None:
  """With the account store unusable: public and peer routes are unchanged; login and a
  syntactically valid token answer `503 auth_store_unavailable` with `Retry-After: 5` (never
  `401`, never access); a missing or malformed header is still `401`."""
  with running_node(node_env.env, **POW) as node:
    secret = add_account(node.env, "reg1")
    token = node.token("reg1", secret)
    public = {
      p: node.client.get(p).status_code
      for p in ("/chain", "/node/info", "/peers", "/metrics/consensus", f"/documents/{H1}")
    }
    register = node.client.post("/peers/register", json={"node_id": "x"}).status_code
    (accounts_dir(node.env) / "accounts.json").write_bytes(damage)
    for path, status in public.items():
      assert node.client.get(path).status_code == status, path
    assert node.client.post("/peers/register", json={"node_id": "x"}).status_code == register
    login = node.login("reg1", secret)
    assert login.status_code == 503 and login.headers["retry-after"] == "5"
    assert login.json()["error"]["code"] == "auth_store_unavailable"
    valid_syntax = [token, "T" * 43]
    for method, path in _protected(node):
      body = {"hash": H1, "metadata": {}} if path == "/documents" else None
      for value in valid_syntax:
        response = node.client.request(method, path, json=body, headers=bearer(value))
        assert response.status_code == 503, (method, path, response.text)
        assert response.json()["error"]["code"] == "auth_store_unavailable"
        assert response.headers["retry-after"] == "5"
      for headers in ({}, {"Authorization": "Basic x"}, {"Authorization": "Bearer"}):
        assert node.client.request(method, path, json=body, headers=headers).status_code == 401
    assert len(node.app.state.context.mempool) == 0


# --- TC-AC-10.12: Epic 3 outcomes keep their contract behind authentication -----------------


def test_issuance_outcomes_keep_the_epic3_contract_tc_ac_10_12(pow_node: Node) -> None:
  """With a valid issuer session: every body error is `422 validation_error` with NO audit
  entry; every outcome of a valid body keeps its Epic 3 status, code and `Retry-After` and
  writes exactly one `issue_requested`/`issue_result` pair (the PBFT-only outcomes are
  mapped by the same wrapper; see TC-AC-11.3 and the Epic 3 forward tests)."""
  issuer = bearer(pow_node.token("reg1", add_account(pow_node.env, "reg1")))
  invalid: list[Any] = [
    {"hash": "nope", "metadata": {}},
    {"hash": H1, "metadata": {"blob": "x" * 70_000}},
    {"hash": H1, "metadata": {}, "signature": "00"},
    {"hash": H1, "metadata": {}, "issuer_id": "issuer9"},
    {"hash": H1, "metadata": {}, "account_id": ID},
    '{"hash": "' + H1 + '", "hash": "' + H2 + '", "metadata": {}}',
  ]
  for body in invalid:
    if isinstance(body, str):
      headers = {**issuer, "Content-Type": "application/json"}
      response = pow_node.client.post("/documents", content=body, headers=headers)
    else:
      response = pow_node.client.post("/documents", json=body, headers=issuer)
    assert response.status_code in (413, 422), response.text
    if response.status_code == 422:
      assert response.json()["error"]["code"] == "validation_error"
  assert _issue_pairs(pow_node) == []

  def post(document_hash: str) -> Any:
    return pow_node.client.post(
      "/documents", json={"hash": document_hash, "metadata": {}}, headers=issuer
    )

  pow_node.app.state.accepting = False
  not_ready = post(H1)
  assert not_ready.status_code == 503 and not_ready.json()["error"]["code"] == "not_ready"
  pow_node.app.state.accepting = True
  assert post(H1).status_code == 202
  duplicate = post(H1)
  assert duplicate.status_code == 409 and duplicate.json()["error"]["code"] == "duplicate_hash"
  pairs = _issue_pairs(pow_node)
  assert [(p["status"], p["error_code"]) for p in pairs] == [
    (503, "not_ready"),
    (202, None),
    (409, "duplicate_hash"),
  ]


def _issue_pairs(node: Node) -> list[dict[str, Any]]:
  entries = [
    e for e in audit_entries(node.env) if e["event"] in ("issue_requested", "issue_result")
  ]
  requested = [e for e in entries if e["event"] == "issue_requested"]
  results = [e for e in entries if e["event"] == "issue_result"]
  assert [e["request_id"] for e in requested] == [e["request_id"] for e in results]
  return results


# --- TC-AC-23.8: every audit event has exactly one failure policy ---------------------------

FAIL_CLOSED = {
  "login_success",
  "password_changed",
  "issue_requested",
  "account_created",
  "account_disabled",
  "account_enabled",
  "password_reset",
  "audit_tail_repaired",  # CLI: a failed marker is exit 2 (TC-AC-22.10)
}
BEST_EFFORT = {"login_failure", "login_lockout", "logout", "issue_result", "authz_denied"}


def test_every_event_has_one_failure_policy_tc_ac_23_8(
  node_env: NodeEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
  """Every event of the enum is classified exactly once; for each HTTP event a failing append
  refuses the action (`503 audit_unavailable`) when it is fail-closed and leaves the
  response unchanged when it is best effort."""
  events = {e.value for e in Event}
  assert FAIL_CLOSED | BEST_EFFORT == events and not FAIL_CLOSED & BEST_EFFORT

  def scenario(event: str) -> int:
    fresh_dir = str(Path(node_env.env["CHAIN_PATH"]).parent / f"acc-{event}")
    env = {**node_env.env, **POW, "LOGIN_MAX_FAILURES_PER_USERNAME": "1", "ACCOUNTS_DIR": fresh_dir}
    with running_node(env) as node:
      op_secret = add_account(node.env, "op1", "operator")
      secret = add_account(node.env, "reg1")
      add_account(node.env, "reg2")
      if event == "account_enabled":
        assert run_cli(node.env, "disable", "--username", "reg2") == 0
      op = bearer(node.token("op1", op_secret))
      token = node.token("reg1", secret)
      audit = node.service.audit
      monkeypatch.setattr(audit, "append", fail_on(event, audit.append))
      monkeypatch.setattr(audit, "append_locked", fail_on(event, audit.append_locked))
      reg2 = _account_id(node, "reg2")
      action: dict[str, Callable[[], Any]] = {
        "login_success": lambda: node.login("reg1", secret),
        "login_failure": lambda: node.login("ghost1", "x" * 12),
        "login_lockout": lambda: node.login("reg2", "x" * 12),
        "logout": lambda: node.client.post("/auth/logout", headers=bearer(token)),
        "password_changed": lambda: node.client.post(
          "/auth/change-password",
          json={"current_password": secret, "new_password": password()},
          headers=bearer(token),
        ),
        "issue_requested": lambda: node.client.post(
          "/documents", json={"hash": H1, "metadata": {}}, headers=bearer(token)
        ),
        "issue_result": lambda: node.client.post(
          "/documents", json={"hash": H1, "metadata": {}}, headers=bearer(token)
        ),
        "authz_denied": lambda: node.client.post(
          "/documents", json={"hash": H1, "metadata": {}}, headers=op
        ),
        "account_created": lambda: node.client.post(
          "/admin/accounts", json={"username": "reg3", "password": password()}, headers=op
        ),
        "account_disabled": lambda: node.client.post(f"/admin/accounts/{reg2}/disable", headers=op),
        "account_enabled": lambda: node.client.post(f"/admin/accounts/{reg2}/enable", headers=op),
        "password_reset": lambda: node.client.post(
          f"/admin/accounts/{reg2}/reset-password", json={"new_password": password()}, headers=op
        ),
      }
      response = action[event]()
      if event in FAIL_CLOSED:
        assert response.status_code == 503, (event, response.text)
        assert response.json()["error"]["code"] == "audit_unavailable"
      else:
        assert response.status_code in (200, 202, 204, 401, 403), (event, response.text)
      return int(response.status_code)

  expected_best_effort = {
    "login_failure": 401,
    "login_lockout": 401,
    "logout": 204,
    "issue_result": 202,
    "authz_denied": 403,
  }
  for event in sorted(events - {"audit_tail_repaired"}):
    status = scenario(event)
    if event in BEST_EFFORT:
      assert status == expected_best_effort[event], event


# --- TC-AC-26.6: the golden path -------------------------------------------------------------


def test_golden_path_from_bootstrap_to_verified_audit_tc_ac_26_6(pow_node: Node) -> None:
  """CLI bootstrap of the operator; operator login; HTTP create of an issuer; issuer login
  with the forced change; issuance; the operator reads the audit; `audit-verify` exit 0."""
  op_secret = add_account(pow_node.env, "op1", "operator")
  op = bearer(pow_node.token("op1", op_secret))
  initial = password()
  created = pow_node.client.post(
    "/admin/accounts", json={"username": "reg1", "password": initial}, headers=op
  )
  assert created.status_code == 201 and created.json()["must_change_password"] is True
  token = pow_node.token("reg1", initial)
  blocked = pow_node.client.post(
    "/documents", json={"hash": H1, "metadata": {}}, headers=bearer(token)
  )
  assert blocked.status_code == 403
  assert blocked.json()["error"]["code"] == "password_change_required"
  fresh = password()
  change = {"current_password": initial, "new_password": fresh}
  assert (
    pow_node.client.post("/auth/change-password", json=change, headers=bearer(token)).status_code
    == 204
  )
  token = pow_node.token("reg1", fresh)
  issued = pow_node.client.post(
    "/documents", json={"hash": H1, "metadata": {}}, headers=bearer(token)
  )
  assert issued.status_code == 202
  page = pow_node.client.get("/admin/audit?limit=100", headers=op).json()
  events = [e["event"] for e in reversed(page["entries"])]
  for expected in (
    "account_created",
    "login_success",
    "password_changed",
    "issue_requested",
    "issue_result",
  ):
    assert expected in events, expected
  reg1 = _account_id(pow_node, "reg1")
  [created_entry] = [
    e for e in page["entries"]
    if e["event"] == "account_created" and e["target_account_id"] == reg1
  ]  # fmt: skip
  assert created_entry["username"] == "op1" and created_entry["role"] == "operator"
  out = io.StringIO()
  code = cli.main(
    ["--accounts-dir", str(accounts_dir(pow_node.env)), "audit-verify"],
    stdin=io.BytesIO(b""),
    stdout=out,
    stderr=io.StringIO(),
    env={},
    hasher=FAST,
    cli_user=lambda: "tester",
    platform="linux",
  )
  assert code == 0, out.getvalue()
