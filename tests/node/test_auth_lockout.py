"""Login rate limiting and lockout over HTTP (PRD §3b FR-10; QA TC-AC-6.x)."""

from __future__ import annotations

from typing import Any

import pytest
from auth_helpers import Clock, Node, add_account, audit_entries, bearer, password, running_node
from node_helpers import NodeEnv

IP_A, IP_B = "192.0.2.10", "192.0.2.20"


@pytest.fixture
def mono(auth_node: Node) -> Clock:
  clock = Clock(1000.0)
  auth_node.service.limiter._mono = clock
  return clock


def _login(node: Node, ip: str, username: str, secret: str, **kwargs: Any) -> Any:
  return node.from_ip(ip).post(
    "/auth/login", json={"username": username, "password": secret}, **kwargs
  )


def _count_verifications(node: Node, monkeypatch: pytest.MonkeyPatch) -> list[int]:
  """Counts calls into the hash pool's verification (the Argon2id work)."""
  calls = [0]
  pool = node.service._pool
  original = pool._verify_sync

  def counted(*args: Any) -> bool:
    calls[0] += 1
    result: bool = original(*args)
    return result

  monkeypatch.setattr(pool, "_verify_sync", counted)
  return calls


def test_username_lockout_and_expiry_tc_ac_6_1(auth_node: Node, mono: Clock) -> None:
  secret = add_account(auth_node.env, "reg1")
  for _ in range(5):
    assert _login(auth_node, IP_A, "reg1", "wrong-" + secret).status_code == 401
  locked = _login(auth_node, IP_A, "reg1", secret)
  assert locked.status_code == 429
  assert locked.json()["error"]["code"] == "login_rate_limited"
  assert locked.headers["retry-after"] == "900"
  assert locked.headers["cache-control"] == "no-store"
  mono.advance(900)
  assert _login(auth_node, IP_A, "reg1", secret).status_code == 200


def test_success_resets_only_the_username_tc_ac_6_2(auth_node: Node, mono: Clock) -> None:
  secret = add_account(auth_node.env, "reg1")
  for _ in range(4):
    _login(auth_node, IP_A, "reg1", "wrong-" + secret)
  assert _login(auth_node, IP_A, "reg1", secret).status_code == 200
  limiter = auth_node.service.limiter
  assert limiter.failure_count("reg1") == 0
  assert limiter.ip_failure_count(IP_A) == 4


def test_one_lockout_entry_and_none_per_refusal_tc_ac_6_3_5_36(
  auth_node: Node, mono: Clock
) -> None:
  """Traceability: TC-AC-14.17."""
  secret = add_account(auth_node.env, "reg1")
  for _ in range(5):
    _login(auth_node, IP_A, "reg1", "wrong-" + secret)
  before = audit_entries(auth_node.env)
  for _ in range(20):
    assert _login(auth_node, IP_A, "reg1", secret).status_code == 429
  after = audit_entries(auth_node.env)
  assert after == before
  events = [e["event"] for e in after]
  assert events.count("login_failure") == 5 and events.count("login_lockout") == 1
  [lockout] = [e for e in after if e["event"] == "login_lockout"]
  assert lockout["username"] == "reg1" and lockout["source_ip"] == IP_A


def test_ip_lockout_applies_to_every_username_tc_ac_6_4(auth_node: Node, mono: Clock) -> None:
  secret = add_account(auth_node.env, "reg1")
  for i in range(20):
    assert _login(auth_node, IP_A, f"user{i:02d}", password()).status_code == 401
  assert _login(auth_node, IP_A, "reg1", secret).status_code == 429
  assert _login(auth_node, IP_B, "reg1", secret).status_code == 200


def test_unknown_username_locks_the_same_way_tc_ac_6_5(auth_node: Node, mono: Clock) -> None:
  secret = add_account(auth_node.env, "reg1")
  for name in ("ghost-user", "reg1"):
    for _ in range(5):
      _login(auth_node, IP_A, name, "wrong-" + secret)
  ghost = _login(auth_node, IP_B, "ghost-user", secret)
  real = _login(auth_node, IP_B, "reg1", secret)
  assert ghost.status_code == real.status_code == 429
  assert ghost.content == real.content


def test_refused_attempt_does_not_verify_tc_ac_5_16(
  auth_node: Node, mono: Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
  secret = add_account(auth_node.env, "reg1")
  for _ in range(5):
    _login(auth_node, IP_A, "reg1", "wrong-" + secret)
  calls = _count_verifications(auth_node, monkeypatch)
  assert _login(auth_node, IP_B, "reg1", secret).status_code == 429
  assert calls == [0]


def test_lockout_starting_while_waiting_for_a_slot_tc_ac_5_24(
  auth_node: Node, mono: Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
  """The re-check after the slot is acquired refuses without verifying the password."""
  secret = add_account(auth_node.env, "reg1")
  for _ in range(4):
    _login(auth_node, IP_A, "reg1", "wrong-" + secret)
  calls = _count_verifications(auth_node, monkeypatch)
  limiter = auth_node.service.limiter
  pool = auth_node.service._pool
  acquire = pool._acquire

  async def acquire_then_lock() -> None:
    await acquire()
    limiter.record_failure("reg1", IP_B)  # the 5th failure lands meanwhile

  monkeypatch.setattr(pool, "_acquire", acquire_then_lock)
  response = _login(auth_node, IP_A, "reg1", secret)
  assert response.status_code == 429
  assert calls == [0]
  monkeypatch.setattr(pool, "_acquire", acquire)
  mono.advance(900)
  assert _login(auth_node, IP_A, "reg1", secret).status_code == 200  # the slot was released


def test_invalid_usernames_share_one_bucket_tc_ac_6_8_5_34(auth_node: Node, mono: Clock) -> None:
  secret = add_account(auth_node.env, "reg1")
  assert _login(auth_node, IP_A, "Reg1", secret).status_code == 200
  for name in ("x" * 200, "re g1", "Keg1", "reg1\n", "a"):
    assert _login(auth_node, IP_A, name, secret).status_code == 401
  limiter = auth_node.service.limiter
  assert limiter.tracked_usernames() == 1
  assert limiter.failure_count("<invalid>") == 0  # the 5th failure started the lock
  assert _login(auth_node, IP_A, "Keg1", secret).status_code == 429
  assert _login(auth_node, IP_A, "reg1", secret).status_code == 200


def test_retry_after_counts_down_tc_ac_6_10(auth_node: Node, mono: Clock) -> None:
  secret = add_account(auth_node.env, "reg1")
  for _ in range(5):
    _login(auth_node, IP_A, "reg1", "wrong-" + secret)
  seen = []
  for step in (10, 90, 799):
    mono.advance(step)
    seen.append(int(_login(auth_node, IP_A, "reg1", secret).headers["retry-after"]))
  assert seen == [890, 800, 1]


def test_refusals_do_not_extend_the_lock_tc_ac_6_12(auth_node: Node, mono: Clock) -> None:
  secret = add_account(auth_node.env, "reg1")
  for _ in range(5):
    _login(auth_node, IP_A, "reg1", "wrong-" + secret)
  for _ in range(100):
    mono.advance(1)
    _login(auth_node, IP_A, "reg1", secret)
  mono.advance(800)
  assert _login(auth_node, IP_A, "reg1", secret).status_code == 200


def test_non_credential_failures_are_not_counted_tc_ac_6_13(auth_node: Node, mono: Clock) -> None:
  secret = add_account(auth_node.env, "reg1")
  client = auth_node.from_ip(IP_A)
  json_ct = {"Content-Type": "application/json"}
  for _ in range(6):
    assert client.post("/auth/login", content=b"x" * 4097, headers=json_ct).status_code == 413
    duplicate = b'{"username":"reg1","username":"reg1","password":"x"}'
    assert client.post("/auth/login", content=duplicate, headers=json_ct).status_code == 422
  assert auth_node.service.limiter.tracked_usernames() == 0
  assert _login(auth_node, IP_A, "reg1", secret).status_code == 200


def test_case_variants_share_one_key_tc_ac_6_19(auth_node: Node, mono: Clock) -> None:
  secret = add_account(auth_node.env, "reg1")
  for name in ("reg1", "Reg1", "REG1", "reg1", "Reg1"):
    _login(auth_node, IP_A, name, "wrong-" + secret)
  assert _login(auth_node, IP_B, "REG1", secret).status_code == 429


def test_threshold_one_tc_ac_6_18(node_env: NodeEnv, fast_hash: None) -> None:
  with running_node(node_env.env, LOGIN_MAX_FAILURES_PER_USERNAME="1") as node:
    secret = add_account(node.env, "reg1")
    assert node.login("reg1", "wrong-" + secret).status_code == 401
    assert node.login("reg1", secret).status_code == 429


def test_restart_forgets_the_limiter_tc_ac_6_15(node_env: NodeEnv, fast_hash: None) -> None:
  with running_node(node_env.env) as node:
    secret = add_account(node.env, "reg1")
    for _ in range(5):
      node.login("reg1", "wrong-" + secret)
    assert node.login("reg1", secret).status_code == 429
  with running_node(node_env.env) as node:
    assert node.login("reg1", secret).status_code == 200


def test_lockout_never_blocks_public_reads_tc_ac_6_16(auth_node: Node, mono: Clock) -> None:
  secret = add_account(auth_node.env, "reg1")
  for _ in range(20):
    _login(auth_node, IP_A, "reg1", "wrong-" + secret)
  client = auth_node.from_ip(IP_A)
  assert client.get("/chain").status_code == 200
  assert client.get("/node/info").status_code == 200
  assert client.get("/documents/" + "0" * 64).status_code == 404


def test_wrong_current_password_counts_tc_ac_6_6_9_7(
  auth_node: Node, mono: Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
  secret = add_account(auth_node.env, "reg1")
  token = auth_node.token("reg1", secret)
  client = auth_node.from_ip(IP_A)
  body = {"current_password": "wrong-" + secret, "new_password": password()}
  for _ in range(5):
    response = client.post("/auth/change-password", json=body, headers=bearer(token))
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "invalid_current_password"
  calls = _count_verifications(auth_node, monkeypatch)
  good = {"current_password": secret, "new_password": password()}
  locked = client.post("/auth/change-password", json=good, headers=bearer(token))
  assert locked.status_code == 429 and int(locked.headers["retry-after"]) > 0
  assert calls == [0]
  failures = [e for e in audit_entries(auth_node.env) if e["event"] == "login_failure"]
  assert len(failures) == 5
  assert {e["error_code"] for e in failures} == {"invalid_current_password"}
  assert _login(auth_node, IP_B, "reg1", secret).status_code == 429  # the username is locked
