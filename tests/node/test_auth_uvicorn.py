"""`[REAL-HASH, SLOW]` login behaviour with the production Argon2id parameters over a real
uvicorn server (PRD §3b FR-7, FR-9; QA TC-AC-5.11, TC-AC-5.12, TC-AC-5.27)."""

from __future__ import annotations

import asyncio
import json
import statistics
import threading
import time
from typing import Any

import httpx
import pytest
from auth_helpers import add_account, run_cli
from node_helpers import NodeEnv
from uvicorn_helpers import serve

from node.accounts.passwords import make_hasher
from node.config import load_config
from node.main import create_app

pytestmark = pytest.mark.slow
REAL = make_hasher()


class _Counting:
  """Wraps the production hasher; counts verifications and their peak concurrency."""

  def __init__(self) -> None:
    self.inner = make_hasher()
    self.verifications = 0
    self.active = 0
    self.peak = 0
    self._lock = threading.Lock()

  def __getattr__(self, name: str) -> Any:
    return getattr(self.inner, name)

  def hash(self, password: str) -> str:
    return self.inner.hash(password)

  def check_needs_rehash(self, encoded: str) -> bool:
    return self.inner.check_needs_rehash(encoded)

  def verify(self, encoded: str, password: str) -> bool:
    with self._lock:
      self.verifications += 1
      self.active += 1
      self.peak = max(self.peak, self.active)
    try:
      return self.inner.verify(encoded, password)
    finally:
      with self._lock:
        self.active -= 1


def _env(node_env: NodeEnv, **extra: str) -> dict[str, str]:
  return {**node_env.env, **extra}


def test_every_failure_costs_one_verification_tc_ac_5_11(
  node_env: NodeEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
  hasher = _Counting()
  monkeypatch.setattr("node.accounts.service.make_hasher", lambda: hasher)
  env = _env(node_env, LOGIN_MAX_FAILURES_PER_USERNAME="100", LOGIN_MAX_FAILURES_PER_IP="100")
  secret = add_account(env, "reg1", hasher=REAL)
  add_account(env, "dis1", hasher=REAL)
  assert run_cli(env, "disable", "--username", "dis1", hasher=REAL) == 0
  app = create_app(load_config(env), mine=False)
  with serve(app) as port, httpx.Client(base_url=f"http://127.0.0.1:{port}") as client:
    cases = [
      ("ghost-user", secret),
      ("dis1", secret),
      ("re g1", secret),
      ("reg1", "a" * 11),
      ("reg1", "a" * 129),
      ("reg1", "\ud800" + "a" * 12),
      ("reg1", "wrong-" + secret),
    ]
    for username, attempt in cases:
      before = hasher.verifications
      raw = json.dumps({"username": username, "password": attempt}).encode()  # ASCII escapes
      response = client.post(
        "/auth/login", content=raw, headers={"Content-Type": "application/json"}
      )
      assert response.status_code == 401, (username, response.text)
      assert hasher.verifications - before == 1, username


def test_unknown_user_is_not_faster_tc_ac_5_12(
  node_env: NodeEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
  monkeypatch.setattr("node.accounts.service.make_hasher", make_hasher)
  env = _env(node_env, LOGIN_MAX_FAILURES_PER_USERNAME="100", LOGIN_MAX_FAILURES_PER_IP="100")
  secret = add_account(env, "reg1", hasher=REAL)
  app = create_app(load_config(env), mine=False)
  with serve(app) as port, httpx.Client(base_url=f"http://127.0.0.1:{port}") as client:

    def timed(username: str) -> float:
      start = time.perf_counter()
      response = client.post("/auth/login", json={"username": username, "password": "x" * 12})
      assert response.status_code == 401
      return time.perf_counter() - start

    timed("warm-up")
    unknown, known = [], []
    for i in range(20):  # interleaved so drift affects both samples alike
      unknown.append(timed(f"ghost{i:02d}"))
      known.append(timed("reg1"))
    ratio = statistics.median(unknown) / statistics.median(known)
    assert 0.6 < ratio < 1.6, (statistics.median(unknown), statistics.median(known))
    assert secret  # the real account exists; only its wrong password was sent


def test_hash_concurrency_is_bounded_tc_ac_5_27(
  node_env: NodeEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
  hasher = _Counting()
  monkeypatch.setattr("node.accounts.service.make_hasher", lambda: hasher)
  env = _env(node_env, LOGIN_MAX_FAILURES_PER_USERNAME="100", LOGIN_MAX_FAILURES_PER_IP="100")
  secret = add_account(env, "reg1", hasher=REAL)
  app = create_app(load_config(env), mine=False)

  async def scenario(port: int) -> tuple[list[int], float]:
    async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{port}", timeout=60) as client:
      body = {"username": "reg1", "password": secret}
      logins = [client.post("/auth/login", json=body) for _ in range(10)]
      tasks = [asyncio.ensure_future(c) for c in logins]
      await asyncio.sleep(0.05)
      start = time.perf_counter()
      info = await client.get("/node/info")
      info_latency = time.perf_counter() - start
      assert info.status_code == 200
      statuses = [r.status_code for r in await asyncio.gather(*tasks)]
      return statuses, info_latency

  with serve(app) as port:
    statuses, info_latency = asyncio.run(scenario(port))
  assert hasher.peak <= 2
  assert set(statuses) <= {200, 503}
  assert statuses.count(200) >= 1
  assert info_latency < 1.0  # the event loop is never blocked by hashing
