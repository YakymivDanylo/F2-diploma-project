"""Login, session and password follow-ups of the Epic 3b traceability audit (PRD §3b FR-7 to
FR-12, FR-17, FR-18; QA TC-AC-1.25, 5.26, 5.28, 5.30, 5.35, 7.2, 7.19, 7.21, 7.22, 8.4,
9.16, 12.27, 17.7, 18.7, 25.6)."""

from __future__ import annotations

import json
import logging
import subprocess
import sys
import textwrap
import threading
import time
import unicodedata
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import argon2
import httpx
import pytest
from auth_helpers import (
  Clock,
  Node,
  accounts_dir,
  add_account,
  audit_entries,
  bearer,
  password,
  run_cli,
  running_node,
)
from fastapi.testclient import TestClient
from node_helpers import NodeEnv
from uvicorn_helpers import serve

from node.accounts.passwords import make_hasher
from node.accounts.rate_limit import ip_key
from node.config import load_config
from node.main import create_app

SRC = Path(__file__).resolve().parents[2] / "src"
TTL_MS = 3_600_000


def _add_with(env: dict[str, str], username: str, secret: str, role: str = "issuer") -> None:
  args = ("create", "--role", role, "--username", username, "--password-stdin")
  assert run_cli(env, *args, stdin=secret.encode("utf-8") + b"\n") == 0


def _sessions(node: Node) -> list[dict[str, Any]]:
  path = accounts_dir(node.env) / "sessions.json"
  raw = json.loads(path.read_bytes()) if path.exists() else {"sessions": []}
  sessions: list[dict[str, Any]] = raw["sessions"] if isinstance(raw, dict) else raw
  return sessions


# --- password bytes are taken literally ------------------------------------------------------


def test_passwords_are_not_unicode_normalised_tc_ac_1_25(auth_node: Node) -> None:
  """Documented limitation (L11): the NFC form logs in, the NFD form of the same visible text
  does not."""
  nfc = unicodedata.normalize("NFC", "Йоржик-Їжак-Ёлка")
  nfd = unicodedata.normalize("NFD", nfc)
  assert nfc != nfd and len(nfc) >= 12
  _add_with(auth_node.env, "reg1", nfc)
  assert auth_node.login("reg1", nfc).status_code == 200
  refused = auth_node.login("reg1", nfd)
  assert refused.status_code == 401 and refused.json()["error"]["code"] == "invalid_credentials"


def test_boundary_passwords_at_login_tc_ac_5_26(auth_node: Node) -> None:
  spaces = " " * 12
  wide = "\U0001f600" * 128  # 128 code points, about 512 UTF-8 bytes
  _add_with(auth_node.env, "space1", spaces)
  _add_with(auth_node.env, "wide1", wide)
  assert auth_node.login("space1", spaces).status_code == 200
  assert auth_node.login("space1", spaces + " ").status_code == 401
  assert auth_node.login("wide1", wide).status_code == 200
  assert auth_node.login("wide1", wide + "\U0001f600").status_code == 401  # 129 code points


def test_escaped_non_bmp_password_login_tc_ac_5_35(auth_node: Node) -> None:
  wide = "\U0001f511" * 128
  _add_with(auth_node.env, "wide1", wide)
  body = json.dumps({"username": "wide1", "password": wide}, ensure_ascii=True)  # \\ud83d\\udd11
  assert "\\ud83d" in body and len(body.encode()) < 4096
  response = auth_node.client.post(
    "/auth/login", content=body, headers={"Content-Type": "application/json"}
  )
  assert response.status_code == 200


def test_escaped_change_password_bodies_near_the_cap_tc_ac_9_16(auth_node: Node) -> None:
  current = "\U0001f511" * 128
  _add_with(auth_node.env, "wide1", current)
  token = auth_node.token("wide1", current)
  fresh = "\U0001f512" * 128
  body = json.dumps({"current_password": current, "new_password": fresh}, ensure_ascii=True)
  assert 3000 < len(body.encode()) < 4096
  headers = {**bearer(token), "Content-Type": "application/json"}
  assert (
    auth_node.client.post("/auth/change-password", content=body, headers=headers).status_code == 204
  )
  token = auth_node.token("wide1", fresh)
  headers = {**bearer(token), "Content-Type": "application/json"}

  def padded(size: int) -> bytes:
    base = {"current_password": fresh, "new_password": "x"}
    raw = json.dumps(base).encode()
    return json.dumps({**base, "new_password": "x" * (1 + size - len(raw))}).encode()

  exact, over = padded(4096), padded(4097)
  assert (len(exact), len(over)) == (4096, 4097)
  processed = auth_node.client.post("/auth/change-password", content=exact, headers=headers)
  assert processed.status_code == 422  # reached the router: too long a password
  too_big = auth_node.client.post("/auth/change-password", content=over, headers=headers)
  assert too_big.status_code == 413


# --- source address -----------------------------------------------------------------------------


def test_source_ip_is_the_transport_address_tc_ac_5_30(auth_node: Node) -> None:
  secret = add_account(auth_node.env, "reg1")
  first = auth_node.from_ip("192.0.2.10").post(
    "/auth/login", json={"username": "reg1", "password": secret}
  )
  second = auth_node.from_ip("192.0.2.20").post(
    "/auth/login",
    json={"username": "reg1", "password": secret},
    headers={"X-Forwarded-For": "198.51.100.7"},
  )
  assert first.status_code == second.status_code == 200
  entries = [e for e in audit_entries(auth_node.env) if e["event"] == "login_success"]
  assert [e["source_ip"] for e in entries] == ["192.0.2.10", "192.0.2.20"]
  assert first.json()["token"] != second.json()["token"]


def test_ipv6_source_is_canonical_with_one_limiter_key_tc_ac_25_6(auth_node: Node) -> None:
  secret = add_account(auth_node.env, "reg1")
  client = TestClient(auth_node.app, client=("0:0:0:0:0:0:0:1", 50000))
  assert (
    client.post("/auth/login", json={"username": "reg1", "password": "x" * 12}).status_code == 401
  )
  assert (
    client.post("/auth/login", json={"username": "reg1", "password": secret}).status_code == 200
  )
  entries = [e for e in audit_entries(auth_node.env) if e["event"].startswith("login_")]
  assert {e["source_ip"] for e in entries} == {"::1"}
  ip_keys = list(auth_node.service.limiter._ips.entries)
  assert ip_keys == [ip_key("::1")] == ["::/64"]


# --- sessions over time --------------------------------------------------------------------------


@pytest.fixture
def clocked(node_env: NodeEnv, wall: Clock) -> Iterator[tuple[Node, Clock]]:
  with running_node(node_env.env) as node:
    yield node, wall


def test_expired_sessions_are_purged_at_login_and_at_boot_tc_ac_7_2(
  node_env: NodeEnv, wall: Clock
) -> None:
  secrets_ = {f"user{n:02d}": "" for n in range(50)}
  with running_node(node_env.env) as node:
    for name in secrets_:
      secrets_[name] = add_account(node.env, name)
      for _ in range(5):
        node.token(name, secrets_[name])
    assert len(_sessions(node)) == 250  # bounded by accounts x cap
    wall.advance(TTL_MS + 1)
    node.token("user00", secrets_["user00"])
    assert len(_sessions(node)) == 1  # the login purged every expired entry
    for _ in range(3):
      node.token("user01", secrets_["user01"])
    wall.advance(TTL_MS + 1)
  with running_node(node_env.env) as node:  # boot purges as well
    assert _sessions(node) == []


def test_revocation_relies_on_the_wall_clock_limitation_l8_tc_ac_7_19(
  clocked: tuple[Node, Clock],
) -> None:
  """PINS documented limitation L8: revocation compares wall-clock milliseconds. After the
  clock steps back, a fresh login is invalid until the clock passes the revocation mark, and
  a session's validity follows the (stepped) clock, not elapsed time."""
  node, wall = clocked
  op = bearer(node.token("op1", add_account(node.env, "op1", "operator")))
  secret = add_account(node.env, "reg1")
  raw = json.loads((accounts_dir(node.env) / "accounts.json").read_bytes())
  target = next(a["account_id"] for a in raw["accounts"] if a["username"] == "reg1")
  mark = wall.value
  assert node.client.post(f"/admin/accounts/{target}/disable", headers=op).status_code == 200
  assert node.client.post(f"/admin/accounts/{target}/enable", headers=op).status_code == 200
  wall.advance(5)
  survivor = node.token("reg1", secret)  # created after the mark: valid
  wall.value = mark - 10_000  # the clock steps back by 10 s
  stale = node.token("reg1", secret)  # created "before" the mark
  assert node.client.get("/auth/me", headers=bearer(stale)).status_code == 401
  assert node.client.get("/auth/me", headers=bearer(survivor)).status_code == 200
  wall.value = mark + TTL_MS + 4  # survivor's expiry is judged on the stepped clock
  assert node.client.get("/auth/me", headers=bearer(survivor)).status_code == 200
  wall.value = mark + 2
  assert node.client.get("/auth/me", headers=bearer(node.token("reg1", secret))).status_code == 200


@pytest.mark.slow
def test_expiry_decisions_are_monotonic_under_load_tc_ac_7_21(
  clocked: tuple[Node, Clock],
) -> None:
  node, wall = clocked
  secret = add_account(node.env, "reg1")
  created = wall.value
  token = node.token("reg1", secret)
  wall.value = created + TTL_MS - 20
  events: list[tuple[float, float, int]] = []
  lock = threading.Lock()

  def call(_: int) -> None:
    start = time.perf_counter()
    status = node.client.get("/auth/me", headers=bearer(token)).status_code
    with lock:
      events.append((start, time.perf_counter(), status))

  def tick() -> None:
    for _ in range(40):
      wall.advance(1)
      time.sleep(0.005)

  ticker = threading.Thread(target=tick)
  ticker.start()
  with ThreadPoolExecutor(10) as pool:
    list(pool.map(call, range(50)))
  ticker.join()
  assert {s for *_, s in events} <= {200, 401}
  first_401_end = min((end for _, end, s in events if s == 401), default=None)
  if first_401_end is not None:
    assert all(s != 200 for start, _, s in events if start > first_401_end)


def test_two_simultaneous_logins_respect_the_cap_tc_ac_7_22(auth_node: Node) -> None:
  secret = add_account(auth_node.env, "reg1")
  for _ in range(4):  # MAX - 1 with the default cap of 5
    auth_node.token("reg1", secret)
  with ThreadPoolExecutor(2) as pool:
    statuses = list(pool.map(lambda _: auth_node.login("reg1", secret).status_code, range(2)))
  assert statuses == [200, 200]
  assert len([s for s in _sessions(auth_node)]) == 5


def test_operator_me_and_logout_tc_ac_8_4(auth_node: Node) -> None:
  token = auth_node.token("op1", add_account(auth_node.env, "op1", "operator"))
  me = auth_node.client.get("/auth/me", headers=bearer(token))
  assert me.status_code == 200 and me.json()["role"] == "operator"
  assert auth_node.client.post("/auth/logout", headers=bearer(token)).status_code == 204
  assert auth_node.client.get("/auth/me", headers=bearer(token)).status_code == 401


# --- the hasher ----------------------------------------------------------------------------


def test_policy_and_hash_parameters_ignore_the_environment_tc_ac_18_7(
  node_env: NodeEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
  for name, value in (("PASSWORD_MIN_LENGTH", "1"), ("ARGON2_TIME_COST", "1")):
    monkeypatch.setenv(name, value)
  params = make_hasher()
  default = argon2.profiles.RFC_9106_LOW_MEMORY
  assert (params.time_cost, params.memory_cost, params.parallelism) == (
    default.time_cost,
    default.memory_cost,
    default.parallelism,
  )
  env = {**node_env.env, "PASSWORD_MIN_LENGTH": "1", "ARGON2_TIME_COST": "1"}
  args = ("create", "--role", "issuer", "--username", "reg1", "--password-stdin")
  assert run_cli(env, *args, stdin=b"abcde\n") != 0
  with running_node(env) as node:
    op = bearer(node.token("op1", add_account(node.env, "op1", "operator")))
    short = node.client.post(
      "/admin/accounts", json={"username": "reg2", "password": "abcde"}, headers=op
    )
    assert short.status_code == 422


def test_hasher_and_io_faults_leak_no_body_tc_ac_17_7(
  auth_node: Node, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
  caplog.set_level(logging.DEBUG)
  secret = add_account(auth_node.env, "reg1")
  token = auth_node.token("reg1", secret)
  sentinel = "Sentinel-Body-17-7"
  pool = auth_node.service._pool

  def broken(*_args: Any) -> Any:
    raise RuntimeError("injected hasher fault")

  monkeypatch.setattr(pool, "_verify_sync", broken)
  client = TestClient(auth_node.app, raise_server_exceptions=False)  # as a real server answers
  responses = [
    client.post("/auth/login", json={"username": "reg1", "password": sentinel}),
    client.post(
      "/auth/change-password",
      json={"current_password": sentinel, "new_password": sentinel + "-new"},
      headers=bearer(token),
    ),
  ]
  monkeypatch.undo()
  monkeypatch.setattr(
    "node.accounts.store.change_key",
    lambda *_a: (_ for _ in ()).throw(OSError(5, "injected io fault")),
  )
  responses.append(client.post("/auth/login", json={"username": "reg1", "password": sentinel}))
  for response in responses:
    assert response.status_code in (500, 503), response.text
    assert sentinel not in response.text
  node_logs = "\n".join(
    r.getMessage() + (str(r.exc_info[1]) if r.exc_info else "")
    for r in caplog.records
    if not r.name.startswith(("httpx", "httpcore"))
  )
  assert sentinel not in node_logs and sentinel not in caplog.text.replace("httpx", "")


class _Counting:
  """The production hasher, counting peak concurrency of hash AND verify operations."""

  def __init__(self) -> None:
    self.inner = make_hasher()
    self.active = self.peak = 0
    self._lock = threading.Lock()

  def __getattr__(self, name: str) -> Any:
    return getattr(self.inner, name)

  def _run(self, fn: Any, *args: Any) -> Any:
    with self._lock:
      self.active += 1
      self.peak = max(self.peak, self.active)
    try:
      return fn(*args)
    finally:
      with self._lock:
        self.active -= 1

  def hash(self, value: str) -> str:
    return str(self._run(self.inner.hash, value))

  def verify(self, encoded: str, value: str) -> bool:
    return bool(self._run(self.inner.verify, encoded, value))

  def check_needs_rehash(self, encoded: str) -> bool:
    return self.inner.check_needs_rehash(encoded)


@pytest.mark.slow
def test_one_hash_cap_is_shared_by_every_hashing_endpoint_tc_ac_12_27(
  node_env: NodeEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
  """[REAL-HASH] With `LOGIN_MAX_CONCURRENT_HASHES=2`, ten mixed calls to login,
  change-password, admin create and admin reset never run more than two Argon2id operations
  at once; the overflow answers `503 login_busy`."""
  real = make_hasher()
  counting = _Counting()
  monkeypatch.setattr("node.accounts.service.make_hasher", lambda: counting)
  env = {
    **node_env.env,
    "LOGIN_MAX_CONCURRENT_HASHES": "2",
    "LOGIN_MAX_FAILURES_PER_IP": "1000",
    "CONSENSUS_MODE": "pow",
    "EXPECTED_DIFFICULTY": "1",
  }
  op_secret = add_account(env, "op1", "operator", hasher=real)
  secrets_ = {f"reg{n}": add_account(env, f"reg{n}", hasher=real) for n in range(4)}
  app = create_app(load_config(env), mine=False)
  with serve(app) as port, httpx.Client(base_url=f"http://127.0.0.1:{port}", timeout=60) as c:

    def login(name: str, secret: str) -> httpx.Response:
      return c.post("/auth/login", json={"username": name, "password": secret})

    op = bearer(login("op1", op_secret).json()["token"])
    tokens = {n: login(n, s).json()["token"] for n, s in secrets_.items()}
    raw = json.loads((accounts_dir(env) / "accounts.json").read_bytes())
    ids = {a["username"]: a["account_id"] for a in raw["accounts"]}
    counting.peak = 0
    calls = [
      lambda: login("reg0", secrets_["reg0"]),
      lambda: login("reg1", "wrong-" + secrets_["reg1"]),
      lambda: c.post(
        "/auth/change-password",
        headers=bearer(tokens["reg2"]),
        json={"current_password": secrets_["reg2"], "new_password": password()},
      ),
      lambda: c.post(
        "/admin/accounts", headers=op, json={"username": "new1", "password": password()}
      ),
      lambda: c.post(
        f"/admin/accounts/{ids['reg3']}/reset-password",
        headers=op,
        json={"new_password": password()},
      ),
    ] * 2
    with ThreadPoolExecutor(10) as pool:
      responses = list(pool.map(lambda f: f(), calls))
  assert counting.peak <= 2, counting.peak
  for response in responses:
    if response.status_code == 503:
      assert response.json()["error"]["code"] == "login_busy"
    else:
      assert response.status_code in (200, 201, 204, 401, 403, 409), response.text


_RSS = textwrap.dedent(
  """
  import json, resource, sys, threading
  sys.path.insert(0, sys.argv[1])
  from argon2 import PasswordHasher
  from fastapi.testclient import TestClient
  from node.accounts import cli
  from node.accounts.passwords import make_hasher
  from node.config import load_config
  from node.main import create_app
  import io
  env = json.loads(sys.argv[2])
  cli.main(["--accounts-dir", env["ACCOUNTS_DIR"], "create", "--role", "issuer", "--username",
            "reg1", "--password-stdin"], stdin=io.BytesIO(b"pw-rss-check-12345\\n"),
           stdout=io.StringIO(), stderr=io.StringIO(), env={}, hasher=make_hasher(),
           cli_user=lambda: "t", platform="linux")
  with TestClient(create_app(load_config(env), mine=False)) as client:
    client.post("/auth/login", json={"username": "reg1", "password": "pw-rss-check-12345"})
    before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    threads = [threading.Thread(target=client.post, args=("/auth/login",),
               kwargs={"json": {"username": "reg1", "password": "pw-rss-check-12345"}})
               for _ in range(10)]
    [t.start() for t in threads]; [t.join() for t in threads]
    after = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
  print(json.dumps({"before_kib": before, "after_kib": after}))
  """
)


@pytest.mark.slow
@pytest.mark.skipif(sys.platform == "win32", reason="ru_maxrss is POSIX")
def test_peak_memory_follows_the_hash_cap_tc_ac_5_28(node_env: NodeEnv) -> None:
  """[REAL-HASH] Ten concurrent logins in a child process: the extra peak RSS stays near
  2 x 64 MiB (the default cap of two concurrent hashes), far below 10 x 64 MiB."""
  env = {
    **node_env.env,
    "ACCOUNTS_DIR": str(Path(node_env.env["CHAIN_PATH"]).parent / "acc"),
    "LOGIN_MAX_FAILURES_PER_IP": "1000",
    "CONSENSUS_MODE": "pow",
    "EXPECTED_DIFFICULTY": "1",
  }
  done = subprocess.run(
    [sys.executable, "-c", _RSS, str(SRC), json.dumps(env)],
    capture_output=True,
    text=True,
    timeout=300,
  )
  assert done.returncode == 0, done.stderr
  sizes = json.loads(done.stdout.strip().splitlines()[-1])
  extra_mib = (sizes["after_kib"] - sizes["before_kib"]) / 1024
  assert extra_mib < 2 * 64 + 64, extra_mib  # documented tolerance: one more 64 MiB block
