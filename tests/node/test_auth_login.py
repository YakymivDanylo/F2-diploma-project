"""`POST /auth/login` (PRD §3b FR-8, FR-9, FR-11, FR-15.7(b); QA TC-AC-5.x)."""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import argon2
import pytest
from auth_helpers import (
  Clock,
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
from node_helpers import NodeEnv

from node.accounts.passwords import HashBusy

TOKEN = re.compile(r"^[A-Za-z0-9_-]{43}$")


def _sessions_file(node: Node) -> list[dict[str, Any]]:
  path = accounts_dir(node.env) / "sessions.json"
  if not path.exists():
    return []
  data = json.loads(path.read_bytes())
  sessions: list[dict[str, Any]] = data["sessions"] if isinstance(data, dict) else data
  return sessions


def _uniform(response: Any) -> tuple[int, bytes, list[tuple[str, str]]]:
  headers = sorted((k, v) for k, v in response.headers.items() if k.lower() != "date")
  return response.status_code, response.content, headers


def test_login_success_contract_tc_ac_5_1(auth_node: Node) -> None:
  """Traceability: TC-AC-19.2."""
  secret = add_account(auth_node.env, "reg1")
  response = auth_node.login("reg1", secret, headers={"Authorization": "Bearer garbage"})
  assert response.status_code == 200, response.text
  assert response.headers["cache-control"] == "no-store"
  body = response.json()
  assert TOKEN.match(body["token"])
  assert body["token_type"] == "Bearer"
  assert body["expires_in_s"] == auth_node.service.config.session_ttl_s == 3600
  assert isinstance(body["expires_at"], int)
  assert set(body["account"]) == {"account_id", "username", "role", "must_change_password"}
  assert body["account"]["username"] == "reg1"
  assert body["account"]["role"] == "issuer"
  assert body["account"]["must_change_password"] is False
  me = auth_node.client.get("/auth/me", headers=bearer(body["token"]))
  assert me.status_code == 200 and me.json()["expires_at"] == body["expires_at"]


def test_no_secret_is_stored_and_login_is_audited_tc_ac_5_2_5_3(auth_node: Node) -> None:
  secret = add_account(auth_node.env, "reg1")
  token = auth_node.token("reg1", secret)
  directory = accounts_dir(auth_node.env)
  for name in ("accounts.json", "sessions.json", "audit.log"):
    raw = (directory / name).read_bytes()
    assert secret.encode() not in raw and token.encode() not in raw
  [stored] = _sessions_file(auth_node)
  assert re.fullmatch(r"[0-9a-f]{64}", stored["token_hash"])
  [entry] = [e for e in audit_entries(auth_node.env) if e["event"] == "login_success"]
  assert entry["username"] == "reg1" and entry["role"] == "issuer"
  assert entry["outcome"] == "success" and entry["status"] == 200
  assert entry["account_id"] == stored["account_id"]


@pytest.mark.parametrize("role", ["issuer", "operator"])
def test_login_case_insensitive_and_roles_tc_ac_5_4_5_6(auth_node: Node, role: str) -> None:
  secret = add_account(auth_node.env, "reg1", role)
  response = auth_node.login("Reg1", secret)
  assert response.status_code == 200
  assert response.json()["account"] == {**response.json()["account"], "username": "reg1"}
  assert response.json()["account"]["role"] == role


def test_must_change_flag_in_login_tc_ac_5_5(auth_node: Node) -> None:
  secret = add_account(auth_node.env, "new1", must_change=True)
  response = auth_node.login("new1", secret)
  assert response.status_code == 200
  assert response.json()["account"]["must_change_password"] is True


def test_uniform_failure_tc_ac_5_10(auth_node: Node) -> None:
  """Traceability: TC-AC-4.4, TC-AC-5.15."""
  secret = add_account(auth_node.env, "reg1")
  disabled = add_account(auth_node.env, "dis1")
  assert run_cli(auth_node.env, "disable", "--username", "dis1") == 0
  cases = [
    ("ghost-user", secret),
    ("reg1", "wrong-" + secret),
    ("dis1", disabled),
    ("ab", secret),
    ("x" * 65, secret),
    ("re g1", secret),
    ("reg1\n", secret),
    ("Keg1", secret),
    ("reg1", "a" * 11),
    ("reg1", "a" * 129),
  ]
  results: list[object] = []
  for username, attempt in cases:
    response = auth_node.login(username, attempt)
    assert response.status_code == 401, (username, response.text)
    assert response.json()["error"] == {
      "code": "invalid_credentials",
      "message": "Invalid username or password",
      "details": {},
    }
    assert "www-authenticate" not in response.headers
    results.append(_uniform(response))
  assert all(r == results[0] for r in results)


def test_lone_surrogate_password_is_401_tc_ac_5_23(auth_node: Node) -> None:
  add_account(auth_node.env, "reg1")
  raw = b'{"username":"reg1","password":"\\ud800aaaaaaaaaaaa"}'
  response = auth_node.client.post(
    "/auth/login", content=raw, headers={"Content-Type": "application/json"}
  )
  assert response.status_code == 401
  assert response.json()["error"]["code"] == "invalid_credentials"
  assert auth_node.service.limiter.failure_count("reg1") == 1


@pytest.mark.parametrize(
  "raw",
  [
    b"not json",
    b"[]",
    b'"text"',
    b'{"username":"reg1"}',
    b'{"username":1,"password":"x"}',
    b'{"username":"reg1","password":"x","extra":1}',
    b'{"username":"a","username":"b","password":"x"}',
  ],
)
def test_malformed_bodies_are_422_and_not_counted_tc_ac_5_13(auth_node: Node, raw: bytes) -> None:
  response = auth_node.client.post(
    "/auth/login", content=raw, headers={"Content-Type": "application/json"}
  )
  assert response.status_code == 422
  assert response.json()["error"]["code"] == "validation_error"
  assert auth_node.service.limiter.tracked_usernames() == 0


def test_wrong_method_and_content_types_tc_ac_5_19(auth_node: Node) -> None:
  assert auth_node.client.get("/auth/login").status_code == 405
  body = '{"username":"reg1","password":"x"}'
  plain = auth_node.client.post("/auth/login", content=body, headers={"Content-Type": "text/plain"})
  assert plain.status_code == 422
  form = auth_node.client.post("/auth/login", data={"username": "reg1", "password": "x"})
  assert form.status_code == 422


def test_body_limit_4_kib_tc_ac_5_14(auth_node: Node) -> None:
  head = b'{"username":"reg1","password":"'
  tail = b'"}'
  for size, status in ((4096, 401), (4097, 413)):
    raw = head + b"a" * (size - len(head) - len(tail)) + tail
    assert len(raw) == size
    response = auth_node.client.post(
      "/auth/login", content=raw, headers={"Content-Type": "application/json"}
    )
    assert response.status_code == status, size
    assert response.headers["cache-control"] == "no-store"


def test_authorization_header_is_ignored_tc_ac_5_33(auth_node: Node) -> None:
  secret = add_account(auth_node.env, "reg1")
  for headers in (
    {"Authorization": "Bearer " + "A" * 43},
    {"Authorization": "Basic xxx"},
    [("Authorization", "Bearer a"), ("Authorization", "Bearer b")],
  ):
    response = auth_node.client.post(
      "/auth/login", json={"username": "reg1", "password": secret}, headers=headers
    )
    assert response.status_code == 200


def test_session_cap_revokes_the_oldest_tc_ac_5_8(auth_node: Node) -> None:
  """Traceability: TC-AC-7.6."""
  secret = add_account(auth_node.env, "reg1")
  tokens = [auth_node.token("reg1", secret) for _ in range(6)]
  statuses = [auth_node.client.get("/auth/me", headers=bearer(t)).status_code for t in tokens]
  assert statuses == [401, 200, 200, 200, 200, 200]
  assert len(_sessions_file(auth_node)) == 5


def test_same_millisecond_logins_are_distinct_tc_ac_5_9(
  node_env: NodeEnv, fast_hash: None, wall: Clock
) -> None:
  with running_node(node_env.env) as node:
    secret = add_account(node.env, "reg1")
    first, second = node.token("reg1", secret), node.token("reg1", secret)
    assert first != second
    ids = {s["session_id"] for s in _sessions_file(node)}
    assert len(ids) == 2


def test_account_added_while_running_tc_ac_5_31(auth_node: Node) -> None:
  """Traceability: TC-AC-24.1."""
  assert auth_node.client.get("/node/info").status_code == 200
  secret = add_account(auth_node.env, "late1")
  assert auth_node.login("late1", secret).status_code == 200


def test_login_busy_is_503_and_not_counted_tc_ac_5_17(
  auth_node: Node, monkeypatch: pytest.MonkeyPatch
) -> None:
  secret = add_account(auth_node.env, "reg1")
  auth_node.token("reg1", secret)  # the pool exists
  pool = auth_node.service._pool

  async def busy(*args: object, **kwargs: object) -> bool:
    raise HashBusy("no hash slot available")

  monkeypatch.setattr(pool, "verify_or_dummy", busy)
  response = auth_node.login("reg1", secret)
  assert response.status_code == 503
  assert response.json()["error"]["code"] == "login_busy"
  assert response.headers["retry-after"] == "1"
  assert auth_node.service.limiter.failure_count("reg1") == 0


@pytest.mark.parametrize(("fault", "retry_after"), [(OSError("disk"), "5"), (None, "2")])
def test_session_write_failure_is_503_tc_ac_5_18(
  auth_node: Node, monkeypatch: pytest.MonkeyPatch, fault: Exception | None, retry_after: str
) -> None:
  from node.accounts.fileio import LockTimeout

  secret = add_account(auth_node.env, "reg1")
  error = fault if fault is not None else LockTimeout("auth.lock")

  def broken(_sessions: object) -> None:
    raise error

  monkeypatch.setattr(auth_node.service.sessions._file, "save", broken)
  response = auth_node.login("reg1", secret)
  assert response.status_code == 503
  assert response.json()["error"]["code"] == "auth_store_unavailable"
  assert response.headers["retry-after"] == retry_after
  assert "token" not in response.text
  assert len(auth_node.service.sessions) == 0
  monkeypatch.undo()
  assert auth_node.login("reg1", secret).status_code == 200  # not degraded


def test_login_success_audit_failure_fails_closed_tc_ac_5_21(
  auth_node: Node, monkeypatch: pytest.MonkeyPatch
) -> None:
  secret = add_account(auth_node.env, "reg1")
  before = (accounts_dir(auth_node.env) / "accounts.json").read_bytes()
  audit = auth_node.service.audit
  monkeypatch.setattr(audit, "append", fail_on("login_success", audit.append))
  response = auth_node.login("reg1", secret)
  assert response.status_code == 503
  assert response.json()["error"]["code"] == "audit_unavailable"
  assert response.headers["retry-after"] == "5"
  assert "token" not in response.json()
  assert len(auth_node.service.sessions) == 0
  assert _sessions_file(auth_node) == []
  assert (accounts_dir(auth_node.env) / "accounts.json").read_bytes() == before


def test_orphan_session_when_discard_fails_tc_ac_5_22(
  auth_node: Node, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
  secret = add_account(auth_node.env, "reg1")
  service = auth_node.service
  monkeypatch.setattr(service.audit, "append", fail_on("login_success", service.audit.append))
  original = service.sessions._file.save
  calls = {"n": 0}

  def second_save_fails(sessions: object) -> None:
    calls["n"] += 1
    if calls["n"] > 1:
      raise OSError("disk")
    original(sessions)

  monkeypatch.setattr(service.sessions._file, "save", second_save_fails)
  with caplog.at_level("ERROR", logger="node.auth"):
    response = auth_node.login("reg1", secret)
  assert response.status_code == 503
  assert response.json()["error"]["code"] == "audit_unavailable"
  assert any("orphan" in r.getMessage() or "discard" in r.getMessage() for r in caplog.records)
  assert len(service.sessions) == 0  # gone in memory; the file copy expires by TTL


def test_degraded_store_login_is_503_and_not_counted_tc_ac_5_20(
  node_env: NodeEnv, fast_hash: None
) -> None:
  import os
  import sys

  directory = Path(node_env.env["CHAIN_PATH"]).parent / "accounts"
  directory.mkdir(mode=0o700)
  (directory / "accounts.json").write_bytes(b"{not json")
  if sys.platform != "win32":
    os.chmod(directory / "accounts.json", 0o600)
  with running_node(node_env.env) as node:
    for _ in range(30):
      response = node.login("reg1", password())
      assert response.status_code == 503
      assert response.json()["error"]["code"] == "auth_store_unavailable"
      assert response.headers["retry-after"] == "5"
    assert node.service.limiter.tracked_usernames() == 0
    assert node.service.limiter.tracked_ips() == 0


STRONGER = argon2.PasswordHasher(time_cost=2, memory_cost=16, parallelism=1)


@pytest.fixture
def stronger_node(node_env: NodeEnv, monkeypatch: pytest.MonkeyPatch) -> Iterator[Node]:
  """The node runs parameters stronger than the test CLI's `FAST` hasher, so every account
  created by `add_account` holds an outdated hash (FR-7)."""
  monkeypatch.setattr("node.accounts.service.make_hasher", lambda: STRONGER)
  with running_node(node_env.env) as node:
    yield node


def _stored_hash(node: Node) -> str:
  path = accounts_dir(node.env) / "accounts.json"
  stored: str = json.loads(path.read_bytes())["accounts"][0]["password_hash"]
  return stored


def test_outdated_hash_is_rehashed_tc_ac_5_7(stronger_node: Node) -> None:
  secret = add_account(stronger_node.env, "reg1")
  assert argon2.extract_parameters(_stored_hash(stronger_node)).time_cost == 1
  assert stronger_node.login("reg1", secret).status_code == 200
  params = argon2.extract_parameters(_stored_hash(stronger_node))
  assert (params.time_cost, params.memory_cost) == (2, 16)
  assert stronger_node.login("reg1", secret).status_code == 200
  assert stronger_node.login("reg1", "wrong-" + secret).status_code == 401


def test_rehash_write_failure_still_logs_in_tc_ac_5_32(
  stronger_node: Node, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
  """Traceability: TC-AC-20.13."""
  secret = add_account(stronger_node.env, "reg1")
  old = _stored_hash(stronger_node)

  def broken(*args: object, **kwargs: object) -> None:
    raise OSError("disk")

  monkeypatch.setattr(stronger_node.service, "_store_rehash", broken)
  with caplog.at_level("WARNING", logger="node.auth"):
    assert stronger_node.login("reg1", secret).status_code == 200
  assert any("rehash" in r.getMessage() for r in caplog.records)
  assert _stored_hash(stronger_node) == old
  assert not stronger_node.service.causes
  assert stronger_node.login("reg1", secret).status_code == 200


def test_rehash_never_overwrites_a_concurrent_password_change(
  stronger_node: Node, monkeypatch: pytest.MonkeyPatch
) -> None:
  """The CLI resets the password while the login computes the rehash: the reset wins and the
  login fails (its verified hash is gone)."""
  secret = add_account(stronger_node.env, "reg1")
  assert stronger_node.login("reg1", "wrong-" + secret).status_code == 401  # pool exists
  pool = stronger_node.service._pool
  original = pool.hash
  fresh = password()

  async def hash_during_reset(value: str) -> str:
    args = ("reset-password", "--username", "reg1", "--password-stdin")
    assert run_cli(stronger_node.env, *args, stdin=fresh.encode() + b"\n") == 0
    result: str = await original(value)
    return result

  monkeypatch.setattr(pool, "hash", hash_during_reset)
  assert stronger_node.login("reg1", secret).status_code == 401
  stored = _stored_hash(stronger_node)
  assert argon2.extract_parameters(stored).time_cost == 1  # the CLI's hash, not the rehash
  monkeypatch.undo()
  assert stronger_node.login("reg1", fresh).status_code == 200
