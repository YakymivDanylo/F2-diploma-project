"""`GET /auth/me`, `POST /auth/logout` and session lifetime over HTTP (PRD §3b FR-11, FR-12;
QA TC-AC-7.x, TC-AC-8.x), including revocation by the offline CLI in another process."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from auth_helpers import (
  Clock,
  Node,
  accounts_dir,
  add_account,
  audit_entries,
  bearer,
  fail_on,
  run_cli,
  running_node,
)
from node_helpers import NodeEnv

from node.accounts.sessions import token_hash

REPO = Path(__file__).resolve().parents[2]


def _me(node: Node, token: str) -> Any:
  return node.client.get("/auth/me", headers=bearer(token))


def _shape(response: Any) -> tuple[int, bytes, str | None]:
  return response.status_code, response.content, response.headers.get("www-authenticate")


def test_me_contract_tc_ac_8_1(auth_node: Node) -> None:
  secret = add_account(auth_node.env, "reg1")
  login = auth_node.login("reg1", secret).json()
  response = _me(auth_node, login["token"])
  assert response.status_code == 200
  assert response.headers["cache-control"] == "no-store"
  assert response.json() == {
    "account_id": login["account"]["account_id"],
    "username": "reg1",
    "role": "issuer",
    "must_change_password": False,
    "expires_at": login["expires_at"],
  }


def test_absolute_ttl_tc_ac_7_1_7_3(node_env: NodeEnv, fast_hash: None, wall: Clock) -> None:
  """Traceability: TC-AC-8.5."""
  with running_node(node_env.env) as node:
    secret = add_account(node.env, "reg1")
    login = node.login("reg1", secret).json()
    token, expires_at = login["token"], login["expires_at"]
    for step in (10_000, 1_790_000, 1_799_000):
      wall.advance(step)
      response = _me(node, token)
      assert response.status_code == 200 and response.json()["expires_at"] == expires_at
    wall.value = expires_at - 1
    assert _me(node, token).status_code == 200
    wall.value = expires_at
    expired = _me(node, token)
    assert expired.status_code == 401
    assert expired.headers["www-authenticate"] == "Bearer"
    assert node.client.post("/auth/logout", headers=bearer(token)).status_code == 401


def test_sessions_survive_a_restart_tc_ac_7_4(
  node_env: NodeEnv, fast_hash: None, wall: Clock
) -> None:
  """Traceability: TC-AC-4.2."""
  with running_node(node_env.env) as node:
    secret = add_account(node.env, "reg1")
    short = node.token("reg1", secret)
    wall.advance(1_000_000)
    long = node.token("reg1", secret)
  wall.advance(3_000_000)  # `short` expired, `long` still valid
  with running_node(node_env.env) as node:
    assert _me(node, long).status_code == 200
    assert _me(node, short).status_code == 401


@pytest.mark.parametrize("command", ["disable", "reset-password"])
def test_cli_revocation_in_another_process_tc_ac_7_5(auth_node: Node, command: str) -> None:
  """Done-when: a CLI `disable` (a real subprocess) gives `401` at the next `/auth/me`."""
  secret = add_account(auth_node.env, "reg1")
  token = auth_node.token("reg1", secret)
  assert _me(auth_node, token).status_code == 200
  argv = [sys.executable, "-m", "node.accounts", "--accounts-dir", str(accounts_dir(auth_node.env))]
  argv += [command, "--username", "reg1"]
  stdin = None
  if command == "reset-password":
    argv.append("--password-stdin")
    stdin = b"pw-" + os.urandom(12).hex().encode() + b"\n"
  env = {**os.environ, "PYTHONPATH": str(REPO / "src")}
  done = subprocess.run(argv, input=stdin, capture_output=True, env=env, timeout=60, check=False)
  assert done.returncode == 0, done.stderr.decode(errors="replace")
  response = _me(auth_node, token)
  assert response.status_code == 401
  assert response.json()["error"]["code"] == "unauthenticated"


def test_disable_enable_does_not_revive_old_tokens_tc_ac_7_9(auth_node: Node) -> None:
  """Traceability: TC-AC-2.4."""
  secret = add_account(auth_node.env, "reg1")
  token = auth_node.token("reg1", secret)
  assert run_cli(auth_node.env, "disable", "--username", "reg1") == 0
  assert run_cli(auth_node.env, "enable", "--username", "reg1") == 0
  assert _me(auth_node, token).status_code == 401
  assert _me(auth_node, auth_node.token("reg1", secret)).status_code == 200


def test_unknown_expired_revoked_are_identical_tc_ac_7_12(
  node_env: NodeEnv, fast_hash: None, wall: Clock
) -> None:
  with running_node(node_env.env) as node:
    secret = add_account(node.env, "reg1")
    expired = node.token("reg1", secret)
    wall.advance(3_600_000)
    revoked = node.token("reg1", secret)
    assert node.client.post("/auth/logout", headers=bearer(revoked)).status_code == 204
    shapes = {_shape(_me(node, t)) for t in ("A" * 43, expired, revoked)}
    assert len(shapes) == 1
    [(status, _, challenge)] = shapes
    assert status == 401 and challenge == "Bearer"


def test_removed_account_is_401_tc_ac_7_14(auth_node: Node) -> None:
  from blockchain_core import canonicalize

  secret = add_account(auth_node.env, "reg1")
  token = auth_node.token("reg1", secret)
  path = accounts_dir(auth_node.env) / "accounts.json"
  data = json.loads(path.read_bytes())
  data["accounts"] = []
  tmp = path.with_name("accounts.json.edit")
  tmp.write_bytes(canonicalize(data) + b"\n")
  if sys.platform != "win32":
    os.chmod(tmp, 0o600)
  with auth_node.service.store.lock():
    os.replace(tmp, path)
  assert _me(auth_node, token).status_code == 401


def test_token_outside_the_header_is_ignored_tc_ac_7_15(auth_node: Node) -> None:
  secret = add_account(auth_node.env, "reg1")
  token = auth_node.token("reg1", secret)
  assert auth_node.client.get(f"/auth/me?token={token}").status_code == 401


def test_stored_hash_is_not_a_credential_tc_ac_7_17(auth_node: Node) -> None:
  secret = add_account(auth_node.env, "reg1")
  token = auth_node.token("reg1", secret)
  raw = (accounts_dir(auth_node.env) / "sessions.json").read_bytes()
  assert token.encode() not in raw
  stored = token_hash(token)
  assert stored.encode() in raw
  assert _me(auth_node, stored[:43]).status_code == 401


def test_logout_contract_tc_ac_8_2_8_6_8_8(auth_node: Node) -> None:
  secret = add_account(auth_node.env, "reg1")
  first, second = auth_node.token("reg1", secret), auth_node.token("reg1", secret)
  response = auth_node.client.post("/auth/logout", headers=bearer(first), content=b"ignored")
  assert response.status_code == 204 and response.content == b""
  assert response.headers["cache-control"] == "no-store"
  assert _me(auth_node, first).status_code == 401
  assert _me(auth_node, second).status_code == 200
  raw = (accounts_dir(auth_node.env) / "sessions.json").read_bytes()
  assert token_hash(first).encode() not in raw and token_hash(second).encode() in raw
  again = auth_node.client.post("/auth/logout", headers=bearer(first))
  assert again.status_code == 401
  [entry] = [e for e in audit_entries(auth_node.env) if e["event"] == "logout"]
  assert entry["username"] == "reg1" and entry["outcome"] == "success"


def test_must_change_session_may_use_me_and_logout_tc_ac_8_3(auth_node: Node) -> None:
  secret = add_account(auth_node.env, "new1", must_change=True)
  token = auth_node.token("new1", secret)
  me = _me(auth_node, token)
  assert me.status_code == 200 and me.json()["must_change_password"] is True
  assert auth_node.client.post("/auth/logout", headers=bearer(token)).status_code == 204


def test_logout_audit_failure_is_best_effort_tc_ac_8_7(
  auth_node: Node, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
  secret = add_account(auth_node.env, "reg1")
  first, second = auth_node.token("reg1", secret), auth_node.token("reg1", secret)
  audit = auth_node.service.audit
  monkeypatch.setattr(audit, "append", fail_on("logout", audit.append))
  with caplog.at_level("ERROR", logger="node.auth"):
    assert auth_node.client.post("/auth/logout", headers=bearer(first)).status_code == 204
  assert any("audit append failed" in r.getMessage() for r in caplog.records)
  assert _me(auth_node, second).status_code == 200


def test_unauthenticated_calls_write_no_audit_tc_ac_8_9(auth_node: Node) -> None:
  """Traceability: TC-AC-11.10."""
  add_account(auth_node.env, "reg1")
  before = audit_entries(auth_node.env)
  assert auth_node.client.get("/auth/me").status_code == 401  # creates the counter
  counter = auth_node.app.state.unauth_counter
  start = counter._count
  for headers in ({}, {"Authorization": "Bearer " + "B" * 43}, {"Authorization": "Basic x"}):
    for method, path in (("GET", "/auth/me"), ("POST", "/auth/logout")):
      response = auth_node.client.request(method, path, headers=headers)
      assert response.status_code == 401
      assert response.headers["www-authenticate"] == "Bearer"
  assert audit_entries(auth_node.env) == before
  assert counter._count - start == 6


def test_logout_oversize_body_is_413_before_auth_tc_ac_8_10_8_12(auth_node: Node) -> None:
  """Traceability: TC-AC-19.8."""
  response = auth_node.client.post("/auth/logout", content=b"x" * 4097)
  assert response.status_code == 413
  assert response.headers["cache-control"] == "no-store"
  secret = add_account(auth_node.env, "reg1")
  token = auth_node.token("reg1", secret)
  for body in (b"{bad", b'{"a":1,"a":2}', b"x" * 4096):
    assert auth_node.client.post(
      "/auth/logout", content=body, headers=bearer(token)
    ).status_code in (
      204,
      401,
    )
    token = auth_node.token("reg1", secret)


def test_logout_persist_failure_tc_ac_7_23(
  auth_node: Node, monkeypatch: pytest.MonkeyPatch
) -> None:
  secret = add_account(auth_node.env, "reg1")
  token = auth_node.token("reg1", secret)

  def broken(_sessions: object) -> None:
    raise OSError("disk")

  monkeypatch.setattr(auth_node.service.sessions._file, "save", broken)
  response = auth_node.client.post("/auth/logout", headers=bearer(token))
  assert response.status_code == 503
  assert response.json()["error"]["code"] == "auth_store_unavailable"
  assert response.headers["retry-after"] == "5"
  assert _me(auth_node, token).status_code == 401  # dead in memory (L9)
