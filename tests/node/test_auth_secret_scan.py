"""Secrets stay where they belong: no response, log line or audit entry carries a password,
token, token hash, `Authorization` value or Argon2 string (PRD §3b FR-17, NFR-SEC-10;
QA TC-AC-5.29, TC-AC-17.1, TC-AC-17.2, TC-AC-17.4, TC-AC-17.8)."""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Iterator
from typing import Any

import pytest
from auth_helpers import Node, accounts_dir, add_account, bearer, password, running_node
from node_helpers import NodeEnv

from blockchain_core import sha256_hex

H1 = sha256_hex(b"secret-scan-1")


@pytest.fixture
def pow_node(node_env: NodeEnv) -> Iterator[Node]:
  with running_node(node_env.env, CONSENSUS_MODE="pow", EXPECTED_DIFFICULTY="1") as node:
    yield node


class _Recorder:
  """Keeps the text of every response for a later scan."""

  def __init__(self, node: Node) -> None:
    self.node = node
    self.texts: list[str] = []

  def __call__(self, method: str, path: str, **kwargs: Any) -> Any:
    response = self.node.client.request(method, path, **kwargs)
    self.texts.append(json.dumps(dict(response.headers)) + response.text)
    return response


def _file(node: Node, name: str) -> str:
  path = accounts_dir(node.env) / name
  return path.read_text(encoding="utf-8") if path.exists() else ""


def test_secrets_appear_only_where_they_are_stored_tc_ac_17_1_17_2_5_29(
  pow_node: Node, caplog: pytest.LogCaptureFixture
) -> None:
  """A full session at DEBUG: the token exists only in the one login response, token hashes
  only in `sessions.json`, Argon2 hashes only in `accounts.json`; passwords, bodies and
  `Authorization` values exist nowhere; a token in the query string or body is ignored."""
  caplog.set_level(logging.DEBUG)
  call = _Recorder(pow_node)
  op_secret = add_account(pow_node.env, "op1", "operator")
  iss_secret = add_account(pow_node.env, "reg1")
  op_login = call("POST", "/auth/login", json={"username": "op1", "password": op_secret})
  op_token = op_login.json()["token"]
  login = call("POST", "/auth/login", json={"username": "reg1", "password": iss_secret})
  token = login.json()["token"]
  wrong = "wrong-" + iss_secret
  assert (
    call("POST", "/auth/login", json={"username": "reg1", "password": wrong}).status_code == 401
  )
  assert call("GET", "/auth/me", headers=bearer(token)).status_code == 200
  body = {"hash": H1, "metadata": {"title": "Diploma"}}
  assert call("POST", "/documents", json=body, headers=bearer(token)).status_code == 202
  assert call("GET", f"/auth/me?token={token}").status_code == 401  # 5.29: query ignored
  in_body = {"hash": sha256_hex(b"x"), "metadata": {}, "token": token}
  assert call("POST", "/documents", json=in_body).status_code == 401  # 5.29: body ignored
  admin_pw = password()
  created = call(
    "POST", "/admin/accounts",
    json={"username": "reg2", "password": admin_pw},
    headers=bearer(op_token),
  )  # fmt: skip
  assert created.status_code == 201, created.text
  fresh = password()
  change = {"current_password": iss_secret, "new_password": fresh}
  assert (
    call("POST", "/auth/change-password", json=change, headers=bearer(token)).status_code == 204
  )
  new_token = call("POST", "/auth/login", json={"username": "reg1", "password": fresh}).json()
  assert call("POST", "/auth/logout", headers=bearer(new_token["token"])).status_code == 204

  client_side = ("httpx", "httpcore")  # the test client's own request log is not the node's
  logs = "\n".join(r.getMessage() for r in caplog.records if not r.name.startswith(client_side))
  accounts, sessions, audit = (
    _file(pow_node, n) for n in ("accounts.json", "sessions.json", "audit.log")
  )
  token_hashes = re.findall(r'"token_hash":\s*"([0-9a-f]{64})"', sessions)
  argon = re.findall(r"\$argon2id\$[^\"]+", accounts)
  assert token_hashes and argon
  stores = {"logs": logs, "audit": audit, "accounts": accounts, "sessions": sessions}
  responses = "\n".join(call.texts)
  for secret in (op_secret, iss_secret, wrong, admin_pw, fresh):
    for name, text in {**stores, "responses": responses}.items():
      assert secret not in text, (name, "password")
  for value in (token, op_token, new_token["token"]):
    for name, text in stores.items():
      assert value not in text, (name, "token")
    assert sum(t.count(value) for t in call.texts) == 1  # only its own login response
  for name, text in {
    "logs": logs,
    "audit": audit,
    "accounts": accounts,
    "responses": responses,
  }.items():
    for value in token_hashes:
      assert value not in text, (name, "token hash")
  for name, text in {
    "logs": logs,
    "audit": audit,
    "sessions": sessions,
    "responses": responses,
  }.items():
    assert "$argon2" not in text, (name, "argon2")
  assert "Bearer " not in logs + audit  # 17.2: no Authorization value is logged
  assert "Diploma" not in logs + audit  # 17.2: no request body is logged


def _ids(node: Node) -> dict[str, str]:
  raw = json.loads((accounts_dir(node.env) / "accounts.json").read_bytes())
  return {a["username"]: a["account_id"] for a in raw["accounts"]}


def test_no_response_exposes_a_password_hash_tc_ac_17_4(pow_node: Node) -> None:
  """Every GET route of `/openapi.json` and every `/auth/*` and `/admin/*` POST, called with
  an operator and with an issuer token: no response contains `$argon2` or `password_hash`."""
  op = bearer(pow_node.token("op1", add_account(pow_node.env, "op1", "operator")))
  iss_secret = add_account(pow_node.env, "reg1")
  iss = bearer(pow_node.token("reg1", iss_secret))
  assert (
    pow_node.client.post("/documents", json={"hash": H1, "metadata": {}}, headers=iss).status_code
    == 202
  )
  target = _ids(pow_node)["reg1"]
  spec = pow_node.client.get("/openapi.json").json()
  fill = {"document_hash": H1, "hash": H1, "account_id": target, "node_id": "node1"}
  texts: list[str] = []
  for path, operations in spec["paths"].items():
    if "get" not in operations:
      continue
    concrete = re.sub(r"\{(\w+)\}", lambda m: fill.get(m[1], "x"), path)
    for headers in (op, iss, {}):
      texts.append(pow_node.client.get(concrete, headers=headers).text)
  posts = {
    "/auth/login": [{"username": "reg1", "password": iss_secret}],
    "/admin/accounts": [{"username": "reg2", "password": password()}],
    "/admin/accounts/{account_id}/disable": [None],
    "/admin/accounts/{account_id}/enable": [None],
    "/admin/accounts/{account_id}/reset-password": [{"new_password": password()}],
    "/auth/change-password": [{"current_password": "x" * 12, "new_password": password()}],
    "/auth/logout": [None],
  }
  declared = {
    p for p, ops in spec["paths"].items() if "post" in ops and p.startswith(("/auth", "/admin"))
  }
  assert declared == set(posts), "a new /auth or /admin POST must be added to this scan"
  for path, bodies in posts.items():
    for body in bodies:
      for headers in (op, iss):
        concrete = path.replace("{account_id}", target)
        texts.append(pow_node.client.post(concrete, json=body, headers=headers).text)
  joined = "\n".join(texts)
  assert len(texts) > 20
  assert "$argon2" not in joined and "password_hash" not in joined


SENTINEL = "Sentinel-Pw-9z"  # 14 chars: valid length, so only the rule under test fails


def test_password_422s_never_echo_the_input_tc_ac_17_8(pow_node: Node) -> None:
  """Every `422` that touches a password (login, change-password, admin create and reset),
  by type error, unknown field, duplicate key or policy: the response never contains the
  submitted password, and no validation error copies the `input`."""
  op = bearer(pow_node.token("op1", add_account(pow_node.env, "op1", "operator")))
  iss_secret = add_account(pow_node.env, "reg1")
  iss = bearer(pow_node.token("reg1", iss_secret))
  target = _ids(pow_node)["reg1"]
  short = "Ab1" + SENTINEL[:5]  # below the 12-character minimum
  dup = '{"username": "reg1", "password": "' + SENTINEL + '", "password": "' + SENTINEL + '"}'
  cases: list[tuple[str, dict[str, str], Any]] = [
    ("/auth/login", {}, {"username": "reg1", "password": SENTINEL, "extra": SENTINEL}),
    ("/auth/login", {}, {"username": ["reg1"], "password": SENTINEL}),
    ("/auth/login", {}, dup),
    ("/auth/change-password", iss, {"current_password": iss_secret, "new_password": short}),
    ("/auth/change-password", iss, {"current_password": SENTINEL, "new_password": 5}),
    ("/admin/accounts", op, {"username": "reg9", "password": short}),
    ("/admin/accounts", op, {"username": "reg9", "role": "boss", "password": SENTINEL}),
    ("/admin/accounts", op, {"username": "registrar12345", "password": "Registrar12345"}),
    (f"/admin/accounts/{target}/reset-password", op, {"new_password": short}),
    (f"/admin/accounts/{target}/reset-password", op, {"new_password": SENTINEL, "x": SENTINEL}),
  ]
  for path, headers, body in cases:
    if isinstance(body, str):
      response = pow_node.client.post(
        path, content=body, headers={**headers, "Content-Type": "application/json"}
      )
    else:
      response = pow_node.client.post(path, json=body, headers=headers)
    assert response.status_code == 422, (path, body, response.text)
    assert response.json()["error"]["code"] == "validation_error"
    text = response.text
    for secret in (SENTINEL, short, iss_secret, "Registrar12345"):
      assert secret not in text, (path, secret)
    assert '"input"' not in text, path
