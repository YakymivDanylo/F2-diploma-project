"""`POST /auth/change-password` (PRD §3b FR-12, FR-15.7(a); QA TC-AC-9.x)."""

from __future__ import annotations

import json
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
)

from node.accounts.passwords import HashBusy


def _change(node: Node, token: str | None, current: str, new: str, **kwargs: Any) -> Any:
  headers = bearer(token) if token else {}
  body = {"current_password": current, "new_password": new}
  return node.client.post("/auth/change-password", json=body, headers=headers, **kwargs)


def _account(node: Node) -> dict[str, Any]:
  data = json.loads((accounts_dir(node.env) / "accounts.json").read_bytes())
  account: dict[str, Any] = data["accounts"][0]
  return account


def test_first_change_clears_the_flag_tc_ac_9_2(auth_node: Node) -> None:
  initial = add_account(auth_node.env, "new1", must_change=True)
  token = auth_node.token("new1", initial)
  before = _account(auth_node)
  fresh = password()
  response = _change(auth_node, token, initial, fresh)
  assert response.status_code == 204 and response.content == b""
  assert response.headers["cache-control"] == "no-store"
  after = _account(auth_node)
  assert after["password_hash"] != before["password_hash"]
  assert after["must_change_password"] is False
  assert after["sessions_valid_after"] > before["sessions_valid_after"]
  assert auth_node.client.get("/auth/me", headers=bearer(token)).status_code == 401
  assert auth_node.login("new1", initial).status_code == 401
  relogin = auth_node.login("new1", fresh)
  assert relogin.status_code == 200
  assert relogin.json()["account"]["must_change_password"] is False


def test_change_revokes_every_session_tc_ac_7_7_9_3(auth_node: Node) -> None:
  secret = add_account(auth_node.env, "reg1")
  tokens = [auth_node.token("reg1", secret) for _ in range(3)]
  assert _change(auth_node, tokens[1], secret, password()).status_code == 204
  for token in tokens:
    assert auth_node.client.get("/auth/me", headers=bearer(token)).status_code == 401


def test_operator_changes_own_password_tc_ac_9_4(auth_node: Node) -> None:
  secret = add_account(auth_node.env, "op1", "operator")
  token = auth_node.token("op1", secret)
  assert _change(auth_node, token, secret, password()).status_code == 204


def test_wrong_current_password_tc_ac_9_5(auth_node: Node) -> None:
  secret = add_account(auth_node.env, "reg1")
  token = auth_node.token("reg1", secret)
  before = _account(auth_node)
  response = _change(auth_node, token, "wrong-" + secret, password())
  assert response.status_code == 403
  assert response.json()["error"]["code"] == "invalid_current_password"
  assert auth_node.client.get("/auth/me", headers=bearer(token)).status_code == 200
  assert _account(auth_node) == before
  assert auth_node.service.limiter.failure_count("reg1") == 1
  [entry] = [e for e in audit_entries(auth_node.env) if e["event"] == "login_failure"]
  assert entry["error_code"] == "invalid_current_password" and entry["username"] == "reg1"


@pytest.mark.parametrize(
  ("current", "new"),
  [
    (None, "a" * 11),
    (None, "a" * 129),
    (None, "reg1"),
    (None, "\ud800" + "a" * 12),
    ("\ud800" + "a" * 12, None),
  ],
  ids=["short", "long", "username", "surrogate-new", "surrogate-current"],
)
def test_policy_violations_are_422_tc_ac_9_6(
  auth_node: Node, current: str | None, new: str | None
) -> None:
  secret = add_account(auth_node.env, "reg1")
  token = auth_node.token("reg1", secret)
  before = _account(auth_node)
  current_value = current if current is not None else secret
  new_value = new if new is not None else password()
  body = json.dumps({"current_password": current_value, "new_password": new_value})
  response = auth_node.client.post(
    "/auth/change-password",
    content=body.encode(),
    headers={**bearer(token), "Content-Type": "application/json"},
  )
  assert response.status_code == 422, response.text
  assert response.json()["error"]["code"] == "validation_error"
  assert secret not in response.text and new_value not in response.text
  assert _account(auth_node) == before
  assert auth_node.client.get("/auth/me", headers=bearer(token)).status_code == 200
  assert auth_node.service.limiter.failure_count("reg1") == 0


@pytest.mark.parametrize("token", [None, "C" * 43])
@pytest.mark.parametrize("raw", [b"{bad", b'{"current_password":"a","current_password":"b"}'])
def test_authentication_before_parsing_tc_ac_9_8(
  auth_node: Node, token: str | None, raw: bytes
) -> None:
  headers = {"Content-Type": "application/json", **(bearer(token) if token else {})}
  response = auth_node.client.post("/auth/change-password", content=raw, headers=headers)
  assert response.status_code == 401
  assert response.json()["error"]["code"] == "unauthenticated"


def test_body_errors_after_authentication_tc_ac_9_9(auth_node: Node) -> None:
  secret = add_account(auth_node.env, "reg1")
  token = auth_node.token("reg1", secret)
  json_ct = {**bearer(token), "Content-Type": "application/json"}
  oversize = auth_node.client.post("/auth/change-password", content=b"x" * 4097, headers=json_ct)
  assert oversize.status_code == 413
  for raw, headers in (
    (b'{"current_password":"a","new_password":"b","x":1}', json_ct),
    (b'{"current_password":"a","current_password":"a","new_password":"b"}', json_ct),
    (b'{"current_password":"a"}', json_ct),
    (
      b'{"current_password":"a","new_password":"b"}',
      {**bearer(token), "Content-Type": "text/plain"},
    ),
  ):
    response = auth_node.client.post("/auth/change-password", content=raw, headers=headers)
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_error"


def test_store_write_failure_tc_ac_9_10(auth_node: Node, monkeypatch: pytest.MonkeyPatch) -> None:
  from node.accounts.store import StoreProblem

  secret = add_account(auth_node.env, "reg1")
  token = auth_node.token("reg1", secret)
  before = _account(auth_node)

  def broken(*args: object, **kwargs: object) -> None:
    raise StoreProblem("write", "injected")

  monkeypatch.setattr(auth_node.service.store, "mutate", broken)
  response = _change(auth_node, token, secret, password())
  assert response.status_code == 503
  assert response.json()["error"]["code"] == "auth_store_unavailable"
  assert _account(auth_node) == before


def test_audit_failure_rolls_back_tc_ac_9_11(
  auth_node: Node, monkeypatch: pytest.MonkeyPatch
) -> None:
  secret = add_account(auth_node.env, "new1", must_change=True)
  token = auth_node.token("new1", secret)
  path = accounts_dir(auth_node.env) / "accounts.json"
  before = path.read_bytes()
  audit = auth_node.service.audit
  monkeypatch.setattr(audit, "append_locked", fail_on("password_changed", audit.append_locked))
  response = _change(auth_node, token, secret, password())
  assert response.status_code == 503
  assert response.json()["error"]["code"] == "audit_unavailable"
  assert response.headers["retry-after"] == "5"
  assert path.read_bytes() == before
  assert auth_node.client.get("/auth/me", headers=bearer(token)).status_code == 200
  assert auth_node.login("new1", secret).status_code == 200


def test_equal_and_near_passwords_tc_ac_9_12(auth_node: Node) -> None:
  secret = add_account(auth_node.env, "reg1")
  token = auth_node.token("reg1", secret)
  same = _change(auth_node, token, secret, secret)
  assert same.status_code == 422
  assert auth_node.service.limiter.failure_count("reg1") == 0
  assert _change(auth_node, token, secret, secret.swapcase()).status_code == 204
  token = auth_node.token("reg1", secret.swapcase())
  assert _change(auth_node, token, secret.swapcase(), secret.swapcase() + "x").status_code == 204


def test_busy_is_503_tc_ac_9_13(auth_node: Node, monkeypatch: pytest.MonkeyPatch) -> None:
  secret = add_account(auth_node.env, "reg1")
  token = auth_node.token("reg1", secret)

  async def busy(*args: object, **kwargs: object) -> bool:
    raise HashBusy("no hash slot available")

  monkeypatch.setattr(auth_node.service._pool, "verify_or_dummy", busy)
  response = _change(auth_node, token, secret, password())
  assert response.status_code == 503
  assert response.json()["error"]["code"] == "login_busy"
  assert response.headers["retry-after"] == "1"
  assert auth_node.service.limiter.failure_count("reg1") == 0


def test_change_is_audited_tc_ac_9_17(auth_node: Node) -> None:
  secret = add_account(auth_node.env, "reg1")
  token = auth_node.token("reg1", secret)
  fresh = password()
  assert _change(auth_node, token, secret, fresh).status_code == 204
  assert auth_node.login("reg1", secret).status_code == 401
  assert auth_node.login("reg1", fresh).status_code == 200
  [entry] = [e for e in audit_entries(auth_node.env) if e["event"] == "password_changed"]
  account = _account(auth_node)
  assert entry["account_id"] == account["account_id"] == entry["target_account_id"]
  assert entry["username"] == "reg1" and entry["role"] == "issuer"
  assert entry["outcome"] == "success"
  for name in ("accounts.json", "sessions.json", "audit.log"):
    raw = (accounts_dir(auth_node.env) / name).read_bytes()
    assert fresh.encode() not in raw and secret.encode() not in raw
