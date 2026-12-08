"""Slice 3b-2: Argon2id hasher, dedicated hash pool with slots, dummy-hash verification.

Covers TC-AC-17.3 [REAL-HASH] and the unit groundwork for TC-AC-5.17, 5.27 and 6.9: the slot
wait is injected (B-9), so no test sleeps for real.
"""

from __future__ import annotations

import asyncio
import base64
import secrets
import threading
from collections.abc import Awaitable, Callable
from unittest import mock

import argon2
import pytest
from argon2.exceptions import InvalidHashError, VerifyMismatchError

from node.accounts.passwords import HashBusy, HashPool, make_hasher


def _pw() -> str:
  return secrets.token_urlsafe(16)  # random per run (FR-20)


class CheapHasher:
  """Same interface as `argon2.PasswordHasher`, no real cost; records every call."""

  def __init__(self, rehash: bool = False) -> None:
    self.verify_calls: list[tuple[str, str]] = []
    self.hash_calls: list[str] = []
    self.threads: list[str] = []
    self.rehash = rehash

  def hash(self, password: str) -> str:
    self.hash_calls.append(password)
    password.encode("utf-8")  # like argon2: a lone surrogate cannot be encoded
    return "cheap$" + password

  def verify(self, hash: str, password: str) -> bool:
    self.verify_calls.append((hash, password))
    self.threads.append(threading.current_thread().name)
    password.encode("utf-8")
    if not hash.startswith("cheap$"):
      raise InvalidHashError()
    if hash != "cheap$" + password:
      raise VerifyMismatchError()
    return True

  def check_needs_rehash(self, hash: str) -> bool:
    return self.rehash


class BlockingHasher(CheapHasher):
  """Each verify blocks on a gate; tracks the peak number of verifications in flight."""

  def __init__(self) -> None:
    super().__init__()
    self.gate = threading.Event()
    self.entered = threading.Semaphore(0)
    self._lock = threading.Lock()
    self.active = 0
    self.peak = 0

  def verify(self, hash: str, password: str) -> bool:
    with self._lock:
      self.active += 1
      self.peak = max(self.peak, self.active)
    self.entered.release()
    try:
      assert self.gate.wait(timeout=30)
      return super().verify(hash, password)
    finally:
      with self._lock:
        self.active -= 1


def _never_fires() -> Callable[[float], Awaitable[None]]:
  async def sleep(_: float) -> None:
    await asyncio.get_running_loop().create_future()  # pending until cancelled

  return sleep


# --- TC-AC-17.3 [REAL-HASH] ---------------------------------------------------------


def test_make_hasher_uses_rfc9106_low_memory_explicitly() -> None:
  with mock.patch.object(
    argon2.PasswordHasher, "from_parameters", wraps=argon2.PasswordHasher.from_parameters
  ) as spy:
    make_hasher()
  spy.assert_called_once_with(argon2.profiles.RFC_9106_LOW_MEMORY)


def test_real_hash_is_argon2id_with_explicit_parameters() -> None:
  hasher = make_hasher()
  password = _pw()
  encoded = hasher.hash(password)
  assert encoded.startswith("$argon2id$")
  params = argon2.extract_parameters(encoded)
  assert params.type is argon2.Type.ID
  assert (params.time_cost, params.memory_cost, params.parallelism) == (3, 65536, 4)
  assert params.salt_len == 16
  assert params.hash_len == 32
  # the encoded salt and hash themselves have the declared byte lengths
  salt_b64, hash_b64 = encoded.split("$")[-2:]
  assert len(base64.b64decode(salt_b64 + "=" * (-len(salt_b64) % 4))) == 16
  assert len(base64.b64decode(hash_b64 + "=" * (-len(hash_b64) % 4))) == 32
  assert hasher.verify(encoded, password)


def test_real_pool_round_trip_and_dummy_has_same_parameters() -> None:
  async def main() -> None:
    pool = HashPool(make_hasher(), workers=1)
    try:
      password = _pw()
      encoded = await pool.hash(password)
      assert await pool.verify_or_dummy(encoded, password) is True
      assert await pool.verify_or_dummy(encoded, password + "x") is False
      assert await pool.verify_or_dummy(None, password) is False
      assert await pool.verify_or_dummy(encoded, "\ud800" + password) is False
      assert argon2.extract_parameters(pool.dummy_hash) == argon2.extract_parameters(encoded)
    finally:
      pool.close()

  asyncio.run(main())


# --- pool behaviour (cheap hasher) -------------------------------------------------


def test_hash_and_verify_run_on_the_dedicated_executor() -> None:
  async def main() -> None:
    hasher = CheapHasher()
    pool = HashPool(hasher, workers=2)
    try:
      password = _pw()
      encoded = await pool.hash(password)
      assert await pool.verify_or_dummy(encoded, password) is True
      assert hasher.threads and all(t.startswith("argon2") for t in hasher.threads)
    finally:
      pool.close()

  asyncio.run(main())


def test_dummy_hash_is_computed_at_construction() -> None:
  hasher = CheapHasher()
  pool = HashPool(hasher, workers=1)
  try:
    assert len(hasher.hash_calls) == 1
    assert pool.dummy_hash == "cheap$" + hasher.hash_calls[0]
  finally:
    pool.close()


@pytest.mark.parametrize("encoded", [None, "not-a-valid-hash"])
def test_dummy_path_performs_exactly_one_verify(encoded: str | None) -> None:
  async def main() -> None:
    hasher = CheapHasher()
    pool = HashPool(hasher, workers=1)
    try:
      dummy_password = hasher.hash_calls[0]
      # even the dummy's own password never authenticates through the dummy path
      assert await pool.verify_or_dummy(encoded, dummy_password) is False
      real = [c for c in hasher.verify_calls if c[0].startswith("cheap$")]
      assert len(real) == 1
      assert real[0][0] == pool.dummy_hash
    finally:
      pool.close()

  asyncio.run(main())


def test_wrong_password_performs_exactly_one_verify_against_the_stored_hash() -> None:
  async def main() -> None:
    hasher = CheapHasher()
    pool = HashPool(hasher, workers=1)
    try:
      password = _pw()
      encoded = await pool.hash(password)
      assert await pool.verify_or_dummy(encoded, password + "!") is False
      assert hasher.verify_calls == [(encoded, password + "!")]
    finally:
      pool.close()

  asyncio.run(main())


@pytest.mark.parametrize("bad", ["\ud800", "abc\udfffdef", "\udc00" * 12])
def test_lone_surrogate_takes_the_dummy_path_without_exception(bad: str) -> None:
  async def main() -> None:
    hasher = CheapHasher()
    pool = HashPool(hasher, workers=1)
    try:
      encoded = await pool.hash(_pw())
      assert await pool.verify_or_dummy(encoded, bad) is False
      assert len(hasher.verify_calls) == 1
      assert hasher.verify_calls[0][0] == pool.dummy_hash
    finally:
      pool.close()

  asyncio.run(main())


def test_needs_rehash_detects_weaker_encoded_hash() -> None:
  async def main() -> None:
    pool = HashPool(make_hasher(), workers=1)
    try:
      weak = argon2.PasswordHasher(time_cost=1, memory_cost=8, parallelism=1).hash(_pw())
      strong = await pool.hash(_pw())
      assert await pool.needs_rehash(weak) is True
      assert await pool.needs_rehash(strong) is False
    finally:
      pool.close()

  asyncio.run(main())


def test_slot_timeout_raises_hash_busy_with_injected_wait() -> None:
  async def main() -> None:
    hasher = BlockingHasher()
    waits: list[float] = []
    fired = asyncio.Event()

    async def fake_sleep(seconds: float) -> None:
      waits.append(seconds)
      await fired.wait()

    pool = HashPool(hasher, workers=1, sleep=fake_sleep)
    try:
      holder = asyncio.ensure_future(pool.verify_or_dummy(None, _pw()))
      await asyncio.to_thread(hasher.entered.acquire)  # slot is held by a blocked hash
      waiter = asyncio.ensure_future(pool.verify_or_dummy(None, _pw()))
      for _ in range(100):  # let the waiter reach its slot wait
        if waits:
          break
        await asyncio.sleep(0)
      assert waits == [2.0]  # default slot wait (FR-7)
      assert not waiter.done()
      fired.set()  # the injected 2 s elapse
      with pytest.raises(HashBusy):
        await waiter
      assert len(hasher.verify_calls) == 0 and hasher.active == 1  # waiter never hashed
      hasher.gate.set()
      assert await holder is False
      # the slot is free again and usable
      assert await pool.verify_or_dummy(None, _pw()) is False
    finally:
      hasher.gate.set()
      pool.close()

  asyncio.run(main())


def test_custom_slot_wait_is_passed_to_the_timer() -> None:
  async def main() -> None:
    waits: list[float] = []

    async def instant(seconds: float) -> None:
      waits.append(seconds)

    hasher = BlockingHasher()
    pool = HashPool(hasher, workers=1, slot_wait_s=0.5, sleep=instant)
    try:
      holder = asyncio.ensure_future(pool.verify_or_dummy(None, _pw()))
      await asyncio.to_thread(hasher.entered.acquire)
      with pytest.raises(HashBusy):
        await pool.verify_or_dummy(None, _pw())
      assert waits == [0.5]
      hasher.gate.set()
      await holder
    finally:
      hasher.gate.set()
      pool.close()

  asyncio.run(main())


def test_hash_also_raises_hash_busy_when_no_slot() -> None:
  async def main() -> None:
    hasher = BlockingHasher()

    async def instant(_: float) -> None:
      return None

    pool = HashPool(hasher, workers=1, sleep=instant)
    try:
      holder = asyncio.ensure_future(pool.verify_or_dummy(None, _pw()))
      await asyncio.to_thread(hasher.entered.acquire)
      with pytest.raises(HashBusy):
        await pool.hash(_pw())
      hasher.gate.set()
      await holder
    finally:
      hasher.gate.set()
      pool.close()

  asyncio.run(main())


@pytest.mark.parametrize("workers", [1, 2, 3])
def test_at_most_workers_concurrent_verifications(workers: int) -> None:
  async def main() -> None:
    hasher = BlockingHasher()
    pool = HashPool(hasher, workers=workers, sleep=_never_fires())
    try:
      tasks = [asyncio.ensure_future(pool.verify_or_dummy(None, _pw())) for _ in range(8)]
      for _ in range(workers):
        await asyncio.to_thread(hasher.entered.acquire)
      await asyncio.sleep(0.01)  # give any extra (wrongly admitted) call a chance to start
      assert hasher.active == workers
      hasher.gate.set()
      assert await asyncio.gather(*tasks) == [False] * 8
      assert hasher.peak == workers
      assert len(hasher.verify_calls) == 8
    finally:
      hasher.gate.set()
      pool.close()

  asyncio.run(main())


def test_recheck_runs_after_the_slot_and_can_abort_without_hashing() -> None:
  class Locked(Exception):
    pass

  async def main() -> None:
    hasher = CheapHasher()
    pool = HashPool(hasher, workers=1)
    order: list[str] = []
    try:

      def recheck() -> None:
        order.append("recheck")
        raise Locked

      with pytest.raises(Locked):
        await pool.verify_or_dummy(None, _pw(), recheck=recheck)
      assert hasher.verify_calls == []
      # the slot was released: a later call still gets it
      ok = await pool.verify_or_dummy(None, _pw(), recheck=lambda: order.append("ok"))
      assert ok is False and order == ["recheck", "ok"]
      assert len(hasher.verify_calls) == 1
    finally:
      pool.close()

  asyncio.run(main())


def test_hasher_exception_releases_the_slot() -> None:
  class Boom(CheapHasher):
    def __init__(self) -> None:
      super().__init__()
      self.fail = False

    def verify(self, hash: str, password: str) -> bool:
      if self.fail:
        raise RuntimeError("fault")
      return super().verify(hash, password)

  async def main() -> None:
    hasher = Boom()
    pool = HashPool(hasher, workers=1, sleep=_never_fires())
    try:
      hasher.fail = True
      with pytest.raises(RuntimeError):
        await pool.verify_or_dummy(None, _pw())
      hasher.fail = False
      assert await pool.verify_or_dummy(None, _pw()) is False
    finally:
      pool.close()

  asyncio.run(main())


def test_cancelled_waiter_does_not_leak_a_slot() -> None:
  async def main() -> None:
    hasher = BlockingHasher()
    pool = HashPool(hasher, workers=1, sleep=_never_fires())
    try:
      holder = asyncio.ensure_future(pool.verify_or_dummy(None, _pw()))
      await asyncio.to_thread(hasher.entered.acquire)
      waiter = asyncio.ensure_future(pool.verify_or_dummy(None, _pw()))
      await asyncio.sleep(0)
      waiter.cancel()
      with pytest.raises(asyncio.CancelledError):
        await waiter
      hasher.gate.set()
      await holder
      assert await asyncio.wait_for(pool.verify_or_dummy(None, _pw()), timeout=10) is False
    finally:
      hasher.gate.set()
      pool.close()

  asyncio.run(main())


@pytest.mark.parametrize("workers", [0, -1])
def test_pool_rejects_invalid_worker_count(workers: int) -> None:
  with pytest.raises(ValueError):
    HashPool(CheapHasher(), workers=workers)


# --- TC-AC-17.5 static checks --------------------------------------------------------


def test_pyproject_declares_argon2_and_registers_markers() -> None:
  import pathlib
  import tomllib

  root = pathlib.Path(__file__).resolve().parents[2]
  data = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
  assert "argon2-cffi>=23.1,<26" in data["project"]["dependencies"]
  assert "node.accounts" in data["tool"]["mypy"]["packages"]
  assert data["tool"]["mypy"]["strict"] is True
  markers = " ".join(data["tool"]["pytest"]["ini_options"]["markers"])
  assert "slow" in markers and "compose" in markers


def test_accounts_modules_import_no_session_or_weak_hash_packages() -> None:
  import ast
  import pathlib

  forbidden = {"jwt", "jose", "authlib", "oauthlib", "itsdangerous", "bcrypt", "passlib"}
  src = pathlib.Path(__file__).resolve().parents[2] / "src" / "node" / "accounts"
  for name in ("passwords.py", "rate_limit.py"):
    tree = ast.parse((src / name).read_text(encoding="utf-8"))
    for node in ast.walk(tree):
      if isinstance(node, ast.Import):
        mods = [a.name for a in node.names]
      elif isinstance(node, ast.ImportFrom):
        mods = [node.module or ""]
      else:
        continue
      for mod in mods:
        assert mod.split(".")[0] not in forbidden, (name, mod)
        assert mod != "hashlib", (name, "no SHA-256/PBKDF2 for passwords")
