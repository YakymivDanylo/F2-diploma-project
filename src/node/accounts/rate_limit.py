"""In-memory login failure limiter per username and per source IP (PRD §3b FR-10).

Sliding window: each key keeps a `deque(maxlen=threshold)` of failure times from an injected
monotonic clock; the key locks when the deque is full and `now - dq[0] < window`. The deque is
cleared when the lockout starts. While a key is locked, failures for it are ignored (refused
attempts never reach `record_failure`; in-flight ones that finish after the lock started do not
extend it). State is bounded by an LRU of `max_tracked` keys per kind and lost on restart.

Eviction never lifts a lock while an unlocked entry can go instead, and a refused (locked) check
refreshes the key's LRU position, so flooding the tracker with new keys cannot unlock a victim
(security review M-4). IPv6 peers are tracked per /64, the unit one client usually controls.

Not thread-safe by design: the node calls it from the event loop only.
"""

from __future__ import annotations

import ipaddress
import logging
import math
import time
from collections import OrderedDict, deque
from collections.abc import Callable
from dataclasses import dataclass

log = logging.getLogger(__name__)
INVALID_USERNAME_KEY = "<invalid>"  # one shared bucket for pattern-violating usernames
UNKNOWN_IP_KEY = "<unknown>"  # no transport address (B-6)


def username_key(normalized: str | None) -> str:
  """Limiter key of a username already normalised by the FR-5 rules (None = invalid)."""
  return INVALID_USERNAME_KEY if normalized is None else normalized


def ip_key(host: str | None) -> str:
  """Limiter key of the transport peer address (never a forwarded header).

  IPv4 is keyed per address, IPv6 per /64 network; a missing or unparseable address shares the
  bounded `"<unknown>"` bucket (B-6)."""
  if not host:
    return UNKNOWN_IP_KEY
  try:
    addr = ipaddress.ip_address(host)
  except ValueError:
    return UNKNOWN_IP_KEY
  if isinstance(addr, ipaddress.IPv6Address):
    if addr.ipv4_mapped is not None:
      return str(addr.ipv4_mapped)
    return str(ipaddress.ip_network(f"{addr}/64", strict=False))
  return str(addr)


@dataclass
class _Entry:
  failures: deque[float]
  locked_until: float | None = None


class _Tracker:
  def __init__(self, threshold: int, max_tracked: int) -> None:
    self.threshold = threshold
    self.max_tracked = max_tracked
    self.entries: OrderedDict[str, _Entry] = OrderedDict()

  def remaining(self, key: str, now: float) -> float | None:
    entry = self.entries.get(key)
    if entry is None or entry.locked_until is None:
      return None
    if now >= entry.locked_until:
      entry.locked_until = None  # lock over; the deque was cleared when it started
      return None
    self.entries.move_to_end(key)  # a refused attempt keeps the lock young in the LRU
    return entry.locked_until - now

  def _evict_one(self, now: float) -> None:
    """Drop the oldest unlocked entry; only if every entry is locked, the one expiring first."""
    for key, entry in self.entries.items():
      if entry.locked_until is None or now >= entry.locked_until:
        del self.entries[key]
        return
    victim = min(self.entries, key=lambda k: self.entries[k].locked_until or 0.0)
    del self.entries[victim]

  def record(self, key: str, now: float, window_s: float, lockout_s: float) -> bool:
    if self.remaining(key, now) is not None:
      return False  # already locked: not counted, lock not extended
    entry = self.entries.get(key)
    if entry is None:
      while len(self.entries) >= self.max_tracked:
        self._evict_one(now)
      entry = _Entry(deque(maxlen=self.threshold))
      self.entries[key] = entry
    else:
      self.entries.move_to_end(key)
    entry.failures.append(now)
    if len(entry.failures) == self.threshold and now - entry.failures[0] < window_s:
      entry.failures.clear()
      entry.locked_until = now + lockout_s
      return True
    return False

  def count(self, key: str) -> int:
    entry = self.entries.get(key)
    return 0 if entry is None else len(entry.failures)


class LoginLimiter:
  """Failure tracker for `/auth/login` and failed change-password (FR-10).

  Contract for callers: `check` BEFORE acquiring a hash slot and AGAIN after it (in-flight
  overshoot is then at most the number of slots); `record_failure` on every failed
  verification; `reset_username` after a successful login.
  """

  def __init__(
    self,
    *,
    per_username: int = 5,
    per_ip: int = 20,
    window_s: float = 300.0,
    lockout_s: float = 900.0,
    max_tracked: int = 10_000,
    mono: Callable[[], float] = time.monotonic,
  ) -> None:
    if per_username < 1 or per_ip < 1 or max_tracked < 1:
      raise ValueError("thresholds and max_tracked must be >= 1")
    if window_s <= 0 or lockout_s <= 0:
      raise ValueError("window_s and lockout_s must be > 0")
    self.per_username = per_username
    self.per_ip = per_ip
    self.window_s = float(window_s)
    self.lockout_s = float(lockout_s)
    self.max_tracked = max_tracked
    self._mono = mono
    self._users = _Tracker(per_username, max_tracked)
    self._ips = _Tracker(per_ip, max_tracked)

  def check(self, user_key: str, ip_key: str) -> int | None:
    """Seconds until both keys are free (`Retry-After`, the larger of the two, >= 1), or
    None when neither is locked. Never creates state."""
    now = self._mono()
    pair = (self._users.remaining(user_key, now), self._ips.remaining(ip_key, now))
    waits = [w for w in pair if w is not None]
    if not waits:
      return None
    return max(1, math.ceil(max(waits)))

  def record_failure(self, user_key: str, ip_key: str) -> bool:
    """Count one failure for both keys; True if a lockout started (for `login_lockout`)."""
    now = self._mono()
    user_started = self._users.record(user_key, now, self.window_s, self.lockout_s)
    ip_started = self._ips.record(ip_key, now, self.window_s, self.lockout_s)
    if ip_started and ip_key == UNKNOWN_IP_KEY:
      log.warning("login lockout of the shared bucket for clients without a transport address")
    return user_started or ip_started

  def reset_username(self, user_key: str) -> None:
    """Forget the username's failures (successful login); the IP counter is kept and an
    active lock is not lifted."""
    entry = self._users.entries.get(user_key)
    if entry is None:
      return
    entry.failures.clear()
    if entry.locked_until is None:
      del self._users.entries[user_key]

  # --- introspection (tests, diagnostics) ---

  def failure_count(self, user_key: str) -> int:
    return self._users.count(user_key)

  def ip_failure_count(self, ip_key: str) -> int:
    return self._ips.count(ip_key)

  def tracked_usernames(self) -> int:
    return len(self._users.entries)

  def tracked_ips(self) -> int:
    return len(self._ips.entries)
