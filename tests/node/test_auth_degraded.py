"""`/auth/*` while the accounts store or the audit log is unusable (PRD §3b FR-22;
QA TC-AC-7.11, TC-AC-20.x, TC-AC-23.x)."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest
from auth_helpers import Node, accounts_dir, add_account, bearer, password, running_node
from node_helpers import NodeEnv


def _private(path: Path) -> None:
  if sys.platform != "win32":
    os.chmod(path, 0o600)


def _corrupt_store(node: Node) -> None:
  path = accounts_dir(node.env) / "accounts.json"
  tmp = path.with_name("accounts.json.bad")
  tmp.write_bytes(b"{not json")
  _private(tmp)
  with node.service.store.lock():
    os.replace(tmp, path)


def test_store_failure_at_runtime_tc_ac_7_11(auth_node: Node) -> None:
  secret = add_account(auth_node.env, "reg1")
  token = auth_node.token("reg1", secret)
  _corrupt_store(auth_node)
  for token_value in (token, "D" * 43):
    response = auth_node.client.get("/auth/me", headers=bearer(token_value))
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "auth_store_unavailable"
    assert response.headers["retry-after"] == "5"
  for headers in ({}, {"Authorization": "Basic x"}):
    assert auth_node.client.get("/auth/me", headers=headers).status_code == 401
  login = auth_node.login("reg1", secret)
  assert login.status_code == 503 and "token" not in login.json()
  assert auth_node.client.get("/chain").status_code == 200  # verification unaffected


def test_store_recovers_without_restart(auth_node: Node) -> None:
  secret = add_account(auth_node.env, "reg1")
  path = accounts_dir(auth_node.env) / "accounts.json"
  good = path.read_bytes()
  _corrupt_store(auth_node)
  assert auth_node.login("reg1", secret).status_code == 503
  tmp = path.with_name("accounts.json.fix")
  tmp.write_bytes(good)
  _private(tmp)
  with auth_node.service.store.lock():
    os.replace(tmp, path)
  assert auth_node.login("reg1", secret).status_code == 200


def test_torn_audit_tail_blocks_login_tc_ac_23_x(node_env: NodeEnv, fast_hash: None) -> None:
  with running_node(node_env.env) as node:
    secret = add_account(node.env, "reg1")
  log = accounts_dir(node_env.env) / "audit.log"
  with log.open("ab") as handle:
    handle.write(b'{"seq":')  # an unterminated fragment: audit-degraded at the next boot
  with running_node(node_env.env) as node:
    response = node.login("reg1", secret)
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "audit_unavailable"
    assert response.headers["retry-after"] == "5"
    assert node.service.limiter.tracked_usernames() == 0
    assert node.client.get("/node/info").status_code == 200


def test_audit_degraded_sessions_still_authenticate_tc_ac_20_a4(
  node_env: NodeEnv, fast_hash: None
) -> None:
  """An audit problem does not stop `/auth/me` (it needs no audit entry)."""
  with running_node(node_env.env) as node:
    secret = add_account(node.env, "reg1")
    token = node.token("reg1", secret)
  log = accounts_dir(node_env.env) / "audit.log"
  with log.open("ab") as handle:
    handle.write(b"{")
  with running_node(node_env.env) as node:
    assert node.client.get("/auth/me", headers=bearer(token)).status_code == 200
    change = node.client.post(
      "/auth/change-password",
      json={"current_password": secret, "new_password": password()},
      headers=bearer(token),
    )
    assert change.status_code == 503
    assert change.json()["error"]["code"] == "audit_unavailable"


@pytest.mark.parametrize("path", ["/auth/me", "/auth/logout", "/auth/change-password"])
def test_no_authenticator_is_503_for_a_valid_token(auth_node: Node, path: str) -> None:
  auth_node.app.state.authenticator = None
  method = "GET" if path == "/auth/me" else "POST"
  response = auth_node.client.request(method, path, headers=bearer("E" * 43))
  assert response.status_code == 503
  assert response.json()["error"]["code"] == "auth_store_unavailable"
