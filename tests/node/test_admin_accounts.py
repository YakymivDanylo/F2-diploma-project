"""`/admin/accounts...` (PRD §3b FR-4; QA TC-AC-12.x)."""

from __future__ import annotations

import json
import uuid
from typing import Any

import pytest
from auth_helpers import (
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

from node.accounts.passwords import HashBusy

ACCOUNT_KEYS = {
  "account_id",
  "username",
  "role",
  "status",
  "must_change_password",
  "created_at",
  "updated_at",
  "created_by",
}


@pytest.fixture
def operator(auth_node: Node) -> dict[str, str]:
  secret = add_account(auth_node.env, "op1", "operator")
  return bearer(auth_node.token("op1", secret))


def _accounts(node: Node) -> list[dict[str, Any]]:
  data = json.loads((accounts_dir(node.env) / "accounts.json").read_bytes())
  accounts: list[dict[str, Any]] = data["accounts"]
  return accounts


def _id(node: Node, username: str) -> str:
  return next(a["account_id"] for a in _accounts(node) if a["username"] == username)


def _create(node: Node, headers: dict[str, str], username: str, secret: str) -> Any:
  body = {"username": username, "password": secret}
  return node.client.post("/admin/accounts", json=body, headers=headers)


def test_create_issuer_tc_ac_12_1(auth_node: Node, operator: dict[str, str]) -> None:
  """Traceability: TC-AC-12.25."""
  response = _create(auth_node, operator, "registrar2", password())
  assert response.status_code == 201
  assert response.headers["cache-control"] == "no-store"
  account = response.json()
  assert set(account) == ACCOUNT_KEYS
  assert account["role"] == "issuer" and account["status"] == "active"
  assert account["must_change_password"] is True
  assert account["created_by"] == _id(auth_node, "op1")
  [entry] = [e for e in audit_entries(auth_node.env) if e["event"] == "account_created"][-1:]
  assert entry["username"] == "op1" and entry["role"] == "operator"
  assert entry["cli_user"] is None and entry["target_account_id"] == account["account_id"]


def test_onboarding_end_to_end_tc_ac_12_2(auth_node: Node, operator: dict[str, str]) -> None:
  initial = password()
  assert _create(auth_node, operator, "registrar2", initial).status_code == 201
  token = auth_node.token("registrar2", initial)
  me = auth_node.client.get("/auth/me", headers=bearer(token)).json()
  assert me["must_change_password"] is True
  fresh = password()
  body = {"current_password": initial, "new_password": fresh}
  changed = auth_node.client.post("/auth/change-password", json=body, headers=bearer(token))
  assert changed.status_code == 204
  relogin = auth_node.login("registrar2", fresh).json()
  assert relogin["account"]["must_change_password"] is False


def test_list_tc_ac_12_3_12_8(auth_node: Node, operator: dict[str, str]) -> None:
  for i in range(3):
    assert _create(auth_node, operator, f"reg{i}", password()).status_code == 201
  response = auth_node.client.get("/admin/accounts", headers=operator)
  assert response.status_code == 200
  body = response.json()
  assert body["total"] == 4 and len(body["accounts"]) == 4
  assert {a["role"] for a in body["accounts"]} == {"operator", "issuer"}
  assert all(set(a) == ACCOUNT_KEYS for a in body["accounts"])
  assert "password_hash" not in response.text and "sessions_valid_after" not in response.text
  page = auth_node.client.get("/admin/accounts?limit=1&offset=2", headers=operator).json()
  assert page["total"] == 4 and len(page["accounts"]) == 1
  past = auth_node.client.get("/admin/accounts?offset=10", headers=operator).json()
  assert past == {"accounts": [], "total": 4}
  assert auth_node.client.get("/admin/accounts?limit=100", headers=operator).status_code == 200


@pytest.mark.parametrize("query", ["limit=0", "limit=-1", "limit=101", "limit=abc", "offset=-1"])
def test_bad_paging_is_422_tc_ac_12_19(
  auth_node: Node, operator: dict[str, str], query: str
) -> None:
  response = auth_node.client.get(f"/admin/accounts?{query}", headers=operator)
  assert response.status_code == 422
  assert response.json()["error"]["code"] == "validation_error"


def test_disable_enable_reset_tc_ac_12_4_to_12_6(auth_node: Node, operator: dict[str, str]) -> None:
  """Traceability: TC-AC-7.8, TC-AC-7.10, TC-AC-8.11, TC-AC-12.5, TC-AC-12.6."""
  secret = add_account(auth_node.env, "reg1")
  token = auth_node.token("reg1", secret)
  target = _id(auth_node, "reg1")
  disabled = auth_node.client.post(f"/admin/accounts/{target}/disable", headers=operator)
  assert disabled.status_code == 200 and disabled.json()["status"] == "disabled"
  assert auth_node.client.get("/auth/me", headers=bearer(token)).status_code == 401
  enabled = auth_node.client.post(f"/admin/accounts/{target}/enable", headers=operator)
  assert enabled.status_code == 200 and enabled.json()["status"] == "active"
  token = auth_node.token("reg1", secret)
  fresh = password()
  reset = auth_node.client.post(
    f"/admin/accounts/{target}/reset-password", json={"new_password": fresh}, headers=operator
  )
  assert reset.status_code == 200 and reset.json()["must_change_password"] is True
  assert auth_node.client.get("/auth/me", headers=bearer(token)).status_code == 401
  assert auth_node.login("reg1", secret).status_code == 401
  assert auth_node.login("reg1", fresh).status_code == 200
  events = [e["event"] for e in audit_entries(auth_node.env)]
  for event in ("account_disabled", "account_enabled", "password_reset"):
    assert event in events
  run_cli(auth_node.env, "list")  # the CLI sees the same store (TC-AC-12.7)


def test_idempotent_actions_tc_ac_12_10(auth_node: Node, operator: dict[str, str]) -> None:
  add_account(auth_node.env, "reg1")
  target = _id(auth_node, "reg1")
  before = len(audit_entries(auth_node.env))
  valid_after = []
  for action in ("disable", "disable", "enable", "enable"):
    response = auth_node.client.post(f"/admin/accounts/{target}/{action}", headers=operator)
    assert response.status_code == 200
    valid_after.append(
      next(a["sessions_valid_after"] for a in _accounts(auth_node) if a["username"] == "reg1")
    )
  assert len(audit_entries(auth_node.env)) == before + 4
  assert valid_after[1] >= valid_after[0] and valid_after[2] == valid_after[3] == valid_after[1]


def test_username_rules_tc_ac_12_9_12_15(auth_node: Node, operator: dict[str, str]) -> None:
  assert _create(auth_node, operator, "registrar2", password()).status_code == 201
  taken = _create(auth_node, operator, "REGISTRAR2", password())
  assert taken.status_code == 409 and taken.json()["error"]["code"] == "username_taken"
  assert _create(auth_node, operator, "Registrar3", password()).json()["username"] == "registrar3"


@pytest.mark.parametrize(
  "body",
  [
    {"username": "a b", "password": "x" * 12},
    {"username": "ab", "password": "x" * 12},
    {"username": "x" * 65, "password": "y" * 12},
    {"username": "newreg", "password": "x" * 11},
    {"username": "newreg", "password": "x" * 129},
    {"username": "newreg", "password": "NEWREG"},
    {"username": "newreg"},
    {"username": "newreg", "password": "x" * 12, "extra": 1},
    {"username": 1, "password": "x" * 12},
    {"username": "newreg", "password": "x" * 12, "role": "operator"},
    {"username": "newreg", "password": "x" * 12, "role": "issuer"},
    {"username": "newreg", "password": "x" * 12, "role": None},
  ],
)
def test_create_validation_tc_ac_12_16(
  auth_node: Node, operator: dict[str, str], body: dict[str, Any]
) -> None:
  """Traceability: TC-AC-12.25."""
  response = auth_node.client.post("/admin/accounts", json=body, headers=operator)
  assert response.status_code == 422
  assert response.json()["error"]["code"] == "validation_error"
  assert "newreg" not in [a["username"] for a in _accounts(auth_node)]


def test_create_lone_surrogate_is_422(auth_node: Node, operator: dict[str, str]) -> None:
  raw = b'{"username":"newreg","password":"\\ud800aaaaaaaaaaaaa"}'
  headers = {**operator, "Content-Type": "application/json"}
  response = auth_node.client.post("/admin/accounts", content=raw, headers=headers)
  assert response.status_code == 422


def test_path_ids_tc_ac_12_17_12_28(auth_node: Node, operator: dict[str, str]) -> None:
  add_account(auth_node.env, "reg1")
  target = _id(auth_node, "reg1")
  for action in ("disable", "enable"):
    bad = auth_node.client.post(f"/admin/accounts/not-a-uuid/{action}", headers=operator)
    assert bad.status_code == 422
    missing = auth_node.client.post(f"/admin/accounts/{uuid.uuid4()}/{action}", headers=operator)
    assert missing.status_code == 404 and missing.json()["error"]["code"] == "not_found"
    upper = auth_node.client.post(f"/admin/accounts/{target.upper()}/{action}", headers=operator)
    assert upper.status_code == 200
  reset = auth_node.client.post(
    "/admin/accounts/not-a-uuid/reset-password", json={"new_password": password()}, headers=operator
  )
  assert reset.status_code == 422


def test_operator_targets_are_protected_tc_ac_12_14(
  auth_node: Node, operator: dict[str, str]
) -> None:
  add_account(auth_node.env, "op2", "operator")
  path = accounts_dir(auth_node.env) / "accounts.json"
  before = path.read_bytes()
  for target in (_id(auth_node, "op2"), _id(auth_node, "op1")):
    for action, body in (("disable", None), ("enable", None), ("reset-password", password())):
      json_body = None if body is None else {"new_password": body}
      response = auth_node.client.post(
        f"/admin/accounts/{target}/{action}", json=json_body, headers=operator
      )
      assert response.status_code == 403
      assert response.json()["error"]["code"] == "operator_account_protected"
  assert path.read_bytes() == before
  denied = [e for e in audit_entries(auth_node.env) if e["event"] == "authz_denied"]
  assert len(denied) == 6
  assert {e["error_code"] for e in denied} == {"operator_account_protected"}
  assert all(e["target_account_id"] for e in denied) and all(
    e["document_hash"] is None for e in denied
  )


def test_issuer_and_pending_change_are_refused_tc_ac_12_12_12_13(auth_node: Node) -> None:
  issuer = bearer(auth_node.token("reg1", add_account(auth_node.env, "reg1")))
  pending = bearer(
    auth_node.token("op9", add_account(auth_node.env, "op9", "operator", must_change=True))
  )
  routes = [
    ("POST", "/admin/accounts"),
    ("GET", "/admin/accounts"),
    ("POST", f"/admin/accounts/{uuid.uuid4()}/disable"),
    ("POST", f"/admin/accounts/{uuid.uuid4()}/enable"),
    ("POST", f"/admin/accounts/{uuid.uuid4()}/reset-password"),
    ("GET", "/admin/audit"),
  ]
  for headers, code in ((issuer, "forbidden"), (pending, "password_change_required")):
    for method, path in routes:
      response = auth_node.client.request(method, path, content=b"{bad", headers=headers)
      assert response.status_code == 403, (method, path)
      assert response.json()["error"]["code"] == code
      assert "www-authenticate" not in response.headers
  denied = [e for e in audit_entries(auth_node.env) if e["event"] == "authz_denied"]
  assert len(denied) == 2 * len(routes)


def test_unauthenticated_before_body_tc_ac_12_11_12_18(auth_node: Node) -> None:
  """Traceability: TC-AC-19.8."""
  for headers in ({}, bearer("F" * 43)):
    response = auth_node.client.post("/admin/accounts", content=b"{bad", headers=headers)
    assert response.status_code == 401
  oversize = auth_node.client.post("/admin/accounts", content=b"x" * 4097)
  assert oversize.status_code == 413 and oversize.headers["cache-control"] == "no-store"


def test_no_registration_or_deletion_surface_tc_ac_12_21(auth_node: Node) -> None:
  assert auth_node.client.post("/auth/register", json={}).status_code == 404
  assert auth_node.client.post("/accounts", json={}).status_code == 404
  assert auth_node.client.delete(f"/admin/accounts/{uuid.uuid4()}").status_code in (404, 405)
  paths = auth_node.client.get("/openapi.json").json()["paths"]
  assert not any("register" in p for p in paths if p != "/peers/register")  # node-to-node
  assert all("delete" not in ops for ops in paths.values())


def test_busy_tc_ac_12_22(
  auth_node: Node, operator: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
  add_account(auth_node.env, "reg1")
  target = _id(auth_node, "reg1")
  before = (accounts_dir(auth_node.env) / "accounts.json").read_bytes()

  async def busy(*args: object, **kwargs: object) -> str:
    raise HashBusy("no hash slot available")

  monkeypatch.setattr(auth_node.service._pool, "hash", busy)
  for response in (
    _create(auth_node, operator, "registrar2", password()),
    auth_node.client.post(
      f"/admin/accounts/{target}/reset-password",
      json={"new_password": password()},
      headers=operator,
    ),
  ):
    assert response.status_code == 503 and response.headers["retry-after"] == "1"
    assert response.json()["error"]["code"] == "login_busy"
  assert (accounts_dir(auth_node.env) / "accounts.json").read_bytes() == before


def test_audit_failure_rolls_back_tc_ac_12_23(
  auth_node: Node, operator: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
  """Traceability: TC-AC-23.11."""
  secret = add_account(auth_node.env, "reg1")
  token = auth_node.token("reg1", secret)
  target = _id(auth_node, "reg1")
  path = accounts_dir(auth_node.env) / "accounts.json"
  before = path.read_bytes()
  audit = auth_node.service.audit
  original = audit.append_locked

  def failing(fields: dict[str, Any]) -> Any:
    if fields["event"] in {
      "account_created",
      "account_disabled",
      "account_enabled",
      "password_reset",
    }:
      raise OSError("injected")
    return original(fields)

  monkeypatch.setattr(audit, "append_locked", failing)
  responses = [
    _create(auth_node, operator, "registrar2", password()),
    auth_node.client.post(f"/admin/accounts/{target}/disable", headers=operator),
    auth_node.client.post(f"/admin/accounts/{target}/enable", headers=operator),
    auth_node.client.post(
      f"/admin/accounts/{target}/reset-password",
      json={"new_password": password()},
      headers=operator,
    ),
  ]
  for response in responses:
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "audit_unavailable"
    assert response.headers["retry-after"] == "5"
  assert path.read_bytes() == before
  assert auth_node.client.get("/auth/me", headers=bearer(token)).status_code == 200


def test_store_unavailable_tc_ac_12_20_12_24(auth_node: Node, operator: dict[str, str]) -> None:
  import os
  import sys

  path = accounts_dir(auth_node.env) / "accounts.json"
  tmp = path.with_name("accounts.json.bad")
  tmp.write_bytes(b"{bad")
  if sys.platform != "win32":
    os.chmod(tmp, 0o600)
  with auth_node.service.store.lock():
    os.replace(tmp, path)
  for method, route in (
    ("GET", "/admin/accounts"),
    ("GET", "/admin/audit"),
    ("POST", "/admin/accounts"),
  ):
    response = auth_node.client.request(method, route, headers=operator, json={})
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "auth_store_unavailable"


def test_cli_and_http_entries_differ_only_in_actor_tc_ac_12_30(
  auth_node: Node, operator: dict[str, str]
) -> None:
  add_account(auth_node.env, "viacli")
  assert _create(auth_node, operator, "viahttp", password()).status_code == 201
  cli_entry, http_entry = [
    e for e in audit_entries(auth_node.env) if e["event"] == "account_created"
  ][-2:]
  assert cli_entry["cli_user"] == "tester" and cli_entry["account_id"] is None
  assert http_entry["cli_user"] is None and http_entry["username"] == "op1"


def test_audit_failure_on_protected_denial_keeps_403_tc_ac_23_6(
  auth_node: Node, operator: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
  add_account(auth_node.env, "op2", "operator")
  audit = auth_node.service.audit
  monkeypatch.setattr(audit, "append", fail_on("authz_denied", audit.append))
  target = _id(auth_node, "op2")
  response = auth_node.client.post(f"/admin/accounts/{target}/disable", headers=operator)
  assert response.status_code == 403
  issuer = bearer(auth_node.token("reg1", add_account(auth_node.env, "reg1")))
  assert auth_node.client.get("/admin/accounts", headers=issuer).status_code == 403


def test_omitted_limit_is_capped_by_max_page_size_tc_ac_12_31(
  node_env: Any, fast_hash: None
) -> None:
  with running_node(node_env.env, MAX_PAGE_SIZE="2") as node:
    headers = bearer(node.token("op1", add_account(node.env, "op1", "operator")))
    for name in ("reg1", "reg2"):
      add_account(node.env, name)
    body = node.client.get("/admin/accounts", headers=headers).json()
    assert body["total"] == 3
    assert [a["username"] for a in body["accounts"]] == ["op1", "reg1"]  # creation order
    explicit = node.client.get("/admin/accounts?limit=3", headers=headers)
    assert explicit.status_code == 422  # explicit values above the maximum are never clamped
