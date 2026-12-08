"""Argon2id password hashing off the event loop, with bounded hash slots (PRD §3b FR-7, FR-9).

Every hash/verify runs on a dedicated `ThreadPoolExecutor` guarded by an `asyncio.Semaphore`
of the same size, so at most `workers` Argon2id computations (64 MiB each) run at once and the
event loop never stalls. A caller that cannot get a slot within `slot_wait_s` gets `HashBusy`
(mapped to `503 login_busy` by the API layer).

Login timing is uniform: `verify_or_dummy` always performs exactly one Argon2id verification,
against the stored hash or, for an unknown/disabled/invalid username or a password with a lone
surrogate, against a dummy hash computed at construction with the same parameters.
"""

from __future__ import annotations

import asyncio
import contextlib
import secrets
from collections.abc import AsyncIterator, Awaitable, Callable
from concurrent.futures import ThreadPoolExecutor
from typing import Protocol

import argon2.profiles
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

DEFAULT_SLOT_WAIT_S = 2.0


class Hasher(Protocol):
  """The subset of `argon2.PasswordHasher` the node uses; tests inject a cheap stand-in.

  `verify` returns True or raises `VerificationError` (mismatch) / `InvalidHashError`.
  """

  def hash(self, password: str) -> str: ...

  def verify(self, hash: str, password: str) -> bool: ...

  def check_needs_rehash(self, hash: str) -> bool: ...


class HashBusy(Exception):
  """No hash slot became free within the slot wait (`503 login_busy`, `Retry-After: 1`)."""


def make_hasher() -> PasswordHasher:
  """The production hasher with EXPLICIT parameters (t=3, m=64 MiB, p=4, salt 16, hash 32),
  so a change of library defaults can neither weaken nor inflate the cost."""
  return PasswordHasher.from_parameters(argon2.profiles.RFC_9106_LOW_MEMORY)


def _has_lone_surrogate(password: str) -> bool:
  try:
    password.encode("utf-8")
  except UnicodeEncodeError:
    return True
  return False


class HashPool:
  """Async front of a `Hasher`: dedicated executor + semaphore with an injectable slot wait.

  `sleep` is the timer of the slot wait (B-9): tests inject one that fires on demand.
  """

  def __init__(
    self,
    hasher: Hasher,
    workers: int,
    slot_wait_s: float = DEFAULT_SLOT_WAIT_S,
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
  ) -> None:
    if workers < 1:
      raise ValueError("workers must be >= 1")
    self._hasher = hasher
    self._slot_wait_s = slot_wait_s
    self._sleep = sleep
    self._sem = asyncio.Semaphore(workers)
    self._executor = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="argon2")
    # Same parameters as real hashes; the password is random and discarded.
    self.dummy_hash = hasher.hash(secrets.token_urlsafe(32))

  def close(self) -> None:
    self._executor.shutdown(wait=True, cancel_futures=True)

  async def _acquire(self) -> None:
    if not self._sem.locked():
      await self._sem.acquire()  # a free slot: no suspension
      return
    acquire = asyncio.ensure_future(self._sem.acquire())
    timer = asyncio.ensure_future(self._sleep(self._slot_wait_s))
    try:
      await asyncio.wait({acquire, timer}, return_when=asyncio.FIRST_COMPLETED)
    except BaseException:  # the caller was cancelled while waiting: never leak a slot
      timer.cancel()
      if await self._abandon(acquire):
        self._sem.release()
      raise
    timer.cancel()
    if not await self._abandon(acquire):  # the slot wait elapsed first
      raise HashBusy("no hash slot available")

  @staticmethod
  async def _abandon[T](acquire: asyncio.Future[T]) -> bool:
    """Cancel `acquire` if still pending; True if it nevertheless obtained the slot (it won
    the race against the timer or the cancellation), which the caller then owns."""
    if not acquire.done():
      acquire.cancel()
      with contextlib.suppress(asyncio.CancelledError):
        await acquire
    return not acquire.cancelled() and acquire.exception() is None

  @contextlib.asynccontextmanager
  async def slot(self) -> AsyncIterator[None]:
    """Hold one hash slot; raises `HashBusy` if none frees up within the slot wait."""
    await self._acquire()
    try:
      yield
    finally:
      self._sem.release()

  async def _run[T](self, fn: Callable[..., T], *args: object) -> T:
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(self._executor, fn, *args)

  async def hash(self, password: str) -> str:
    async with self.slot():
      return await self._run(self._hasher.hash, password)

  async def needs_rehash(self, encoded: str) -> bool:
    """Parameter check only (parses the encoded string, no Argon2 work, no slot)."""
    return self._hasher.check_needs_rehash(encoded)

  async def verify_or_dummy(
    self,
    encoded: str | None,
    password: str,
    recheck: Callable[[], object] | None = None,
  ) -> bool:
    """True only if `password` matches `encoded`. Performs exactly one Argon2id verification
    in every case; `encoded=None` (unknown, disabled or pattern-violating username) and a
    password containing a lone surrogate verify against the dummy hash and return False.

    `recheck` runs after the slot is acquired and before any hashing (the login lockout
    re-check, FR-10); if it raises, the slot is released and nothing is verified.
    """
    async with self.slot():
      if recheck is not None:
        recheck()
      return await self._run(self._verify_sync, encoded, password)

  def _verify_sync(self, encoded: str | None, password: str) -> bool:
    use_dummy = encoded is None or _has_lone_surrogate(password)
    if not use_dummy:
      assert encoded is not None
      try:
        return self._hasher.verify(encoded, password)
      except VerificationError:
        return False
      except InvalidHashError:
        pass  # malformed stored hash: parsing failed before any work, fall through to dummy
    # Same cost as a real verification; the result is discarded.
    candidate = password.encode("utf-8", "surrogatepass").decode("utf-8", "replace")
    try:
      self._hasher.verify(self.dummy_hash, candidate)
    except (VerificationError, InvalidHashError):
      pass
    return False
