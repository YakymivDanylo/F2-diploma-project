"""Argon2id password hashing off the event loop, with bounded hash slots (PRD §3b FR-7, FR-9).

Every hash/verify runs on a dedicated `ThreadPoolExecutor` guarded by an `asyncio.Semaphore`
of the same size, so at most `workers` Argon2id computations (64 MiB each) run at once and the
event loop never stalls. A slot is held until the worker thread has actually finished, even if
the awaiting request is cancelled, so cancelled requests cannot pile up executor work. A caller
that cannot get a slot within `slot_wait_s` gets `HashBusy` (`503 login_busy`).

Login timing is uniform: `verify_or_dummy` always performs exactly one Argon2id verification,
against the stored hash or, for an unknown/disabled/invalid username, a password with a lone
surrogate, or a stored hash that is not a well-formed Argon2id hash with the pool's parameters,
against a dummy hash computed at construction with the same parameters.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import secrets
from collections.abc import AsyncIterator, Awaitable, Callable
from concurrent.futures import Future, ThreadPoolExecutor
from typing import Protocol

import argon2.profiles
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError

from node.accounts.model import PasswordPolicyError, has_lone_surrogate

log = logging.getLogger(__name__)

DEFAULT_SLOT_WAIT_S = 2.0


class Hasher(Protocol):
  """The subset of `argon2.PasswordHasher` the node uses; tests inject a cheap stand-in.

  `verify` returns True, raises `VerifyMismatchError` (wrong password) or `InvalidHashError`
  (unparseable hash). Any other exception is a hasher fault and propagates.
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


MAX_COST_FACTOR = 4  # a stored hash may cost at most 4x the current parameters (DoS guard)


def _parameters(encoded: str) -> argon2.Parameters | None:
  if not encoded.isascii() or not encoded.startswith("$argon2id$"):
    return None
  try:
    return argon2.extract_parameters(encoded)
  except (InvalidHashError, ValueError):
    return None


def argon2_hash_check(hasher: PasswordHasher) -> Callable[[str], bool]:
  """A stored hash is usable if it is ASCII Argon2id that parses and costs at most
  `MAX_COST_FACTOR` times the hasher's parameters. Older (cheaper) parameters stay usable so
  the login can verify and then rehash them (FR-7); anything else takes the dummy path, so a
  corrupt or doctored hash costs exactly one dummy verification."""

  def check(encoded: str) -> bool:
    p = _parameters(encoded)
    return (
      p is not None
      and p.type is argon2.Type.ID
      and 1 <= p.time_cost <= MAX_COST_FACTOR * hasher.time_cost
      and 8 <= p.memory_cost <= MAX_COST_FACTOR * hasher.memory_cost
      and 1 <= p.parallelism <= MAX_COST_FACTOR * hasher.parallelism
      and 16 <= p.salt_len <= 64  # RFC 9106 salt; a short salt or tag marks a corrupt body
      and 16 <= p.hash_len <= 64
    )

  return check


def argon2_cheaper(hasher: PasswordHasher) -> Callable[[str], bool]:
  """True for a stored hash that is cheaper to verify than the current parameters: its
  verification is followed by a dummy one, so an outdated hash is never FASTER than an unknown
  username (FR-9)."""
  current = hasher.time_cost * hasher.memory_cost

  def cheaper(encoded: str) -> bool:
    p = _parameters(encoded)
    return p is not None and p.time_cost * p.memory_cost < current

  return cheaper


def _ascii_only(encoded: str) -> bool:
  return encoded.isascii()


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
    hash_ok: Callable[[str], bool] | None = None,
    dummy_hash: str | None = None,
  ) -> None:
    if workers < 1:
      raise ValueError("workers must be >= 1")
    self._hasher = hasher
    self._slot_wait_s = slot_wait_s
    self._sleep = sleep
    if hash_ok is None:
      hash_ok = argon2_hash_check(hasher) if isinstance(hasher, PasswordHasher) else _ascii_only
    self._hash_ok = hash_ok
    self._cheaper = (
      argon2_cheaper(hasher) if isinstance(hasher, PasswordHasher) else (lambda _encoded: False)
    )
    self._sem = asyncio.Semaphore(workers)
    self._executor = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="argon2")
    # Same parameters as real hashes; the password is random and discarded. A caller may pass
    # one made with this hasher in advance (the node makes it at boot off the event loop).
    self.dummy_hash = dummy_hash or hasher.hash(secrets.token_urlsafe(32))

  def close(self) -> None:
    """Stop accepting work and drop queued work; never blocks the caller (a running Argon2
    computation finishes in its thread and then releases its slot)."""
    self._executor.shutdown(wait=False, cancel_futures=True)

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
    the race against the timer or the cancellation), which the caller then owns.

    `asyncio.wait` never raises the child's cancellation, so a cancellation of the CALLER
    during this wait still propagates instead of being swallowed."""
    if not acquire.done():
      acquire.cancel()
      await asyncio.wait({acquire})
    return not acquire.cancelled() and acquire.exception() is None

  @contextlib.asynccontextmanager
  async def slot(self) -> AsyncIterator[None]:
    """Hold one hash slot for in-loop work; raises `HashBusy` if none frees up in time."""
    await self._acquire()
    try:
      yield
    finally:
      self._sem.release()

  async def _run_in_slot[T](
    self, fn: Callable[..., T], *args: object, recheck: Callable[[], object] | None = None
  ) -> T:
    """Run `fn` on the executor inside a slot. Once submitted, the slot belongs to the worker
    and is released by a done-callback when the thread finishes, so cancelling the awaiting
    request neither frees the slot early nor stops the computation."""
    await self._acquire()
    loop = asyncio.get_running_loop()
    try:
      if recheck is not None:
        recheck()
      cf: Future[T] = self._executor.submit(fn, *args)
    except BaseException:
      self._sem.release()
      raise

    def _release(_: Future[T]) -> None:
      with contextlib.suppress(RuntimeError):  # loop already closed: nothing left to guard
        loop.call_soon_threadsafe(self._sem.release)

    cf.add_done_callback(_release)
    return await asyncio.shield(asyncio.wrap_future(cf, loop=loop))

  async def hash(self, password: str) -> str:
    if has_lone_surrogate(password):  # argon2 would echo the password in UnicodeEncodeError
      raise PasswordPolicyError("password must not contain unpaired surrogate code points")
    return await self._run_in_slot(self._hasher.hash, password)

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
    in every case; `encoded=None` (unknown, disabled or pattern-violating username), an
    unusable stored hash and a password with a lone surrogate verify against the dummy hash
    and return False.

    `recheck` runs after the slot is acquired and before any hashing (the login lockout
    re-check, FR-10); if it raises, the slot is released and nothing is verified.
    """
    return await self._run_in_slot(self._verify_sync, encoded, password, recheck=recheck)

  def _verify_sync(self, encoded: str | None, password: str) -> bool:
    use_dummy = encoded is None or has_lone_surrogate(password)
    if not use_dummy:
      assert encoded is not None
      if not self._hash_ok(encoded):
        log.warning("stored password hash is malformed or has unexpected parameters")
      else:
        try:
          matched = self._hasher.verify(encoded, password)
        except VerifyMismatchError:
          matched = False
        except InvalidHashError:
          log.warning("stored password hash could not be parsed")
          matched = None
        # any other exception is a hasher fault (e.g. memory) and propagates
        if matched is not None:
          if self._cheaper(encoded):  # pad an outdated, cheaper hash to the current cost
            with contextlib.suppress(VerifyMismatchError, InvalidHashError):
              self._hasher.verify(self.dummy_hash, password)
          return matched
    # Same cost as a real verification; the result is discarded.
    candidate = password.encode("utf-8", "surrogatepass").decode("utf-8", "replace")
    with contextlib.suppress(VerifyMismatchError, InvalidHashError):
      self._hasher.verify(self.dummy_hash, candidate)
    return False
