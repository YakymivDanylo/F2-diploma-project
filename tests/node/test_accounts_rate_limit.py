"""Slice 3b-2: in-memory login failure limiter (sliding window, lockout, bounded LRU).

Unit groundwork for TC-AC-6.1-6.22 (closed at HTTP level in 3b-8); TC-AC-6.7, 6.11, 6.14 and
6.22 are pure limiter rows. The monotonic clock is injected (B-9): no test sleeps.
"""

from __future__ import annotations

import pytest

from node.accounts.rate_limit import (
  INVALID_USERNAME_KEY,
  UNKNOWN_IP_KEY,
  LoginLimiter,
  ip_key,
  username_key,
)


class Mono:
  def __init__(self, t: float = 1000.0) -> None:
    self.t = t

  def __call__(self) -> float:
    return self.t


def _limiter(mono: Mono, **kw: float | int) -> LoginLimiter:
  args: dict[str, float | int] = {
    "per_username": 5,
    "per_ip": 20,
    "window_s": 300,
    "lockout_s": 900,
    "max_tracked": 10_000,
  }
  args.update(kw)
  return LoginLimiter(
    per_username=int(args["per_username"]),
    per_ip=int(args["per_ip"]),
    window_s=float(args["window_s"]),
    lockout_s=float(args["lockout_s"]),
    max_tracked=int(args["max_tracked"]),
    mono=mono,
  )


def _fail_n(lim: LoginLimiter, n: int, user: str = "reg1", ip: str = "10.0.0.1") -> list[bool]:
  return [lim.record_failure(user, ip) for _ in range(n)]


def test_defaults_match_prd() -> None:
  lim = LoginLimiter()
  assert (lim.per_username, lim.per_ip, lim.window_s, lim.lockout_s, lim.max_tracked) == (
    5,
    20,
    300.0,
    900.0,
    10_000,
  )


def test_username_threshold_five_locks_on_fifth_failure() -> None:
  mono = Mono()
  lim = _limiter(mono)
  assert _fail_n(lim, 4) == [False] * 4
  assert lim.check("reg1", "10.0.0.1") is None
  assert lim.record_failure("reg1", "10.0.0.1") is True  # lockout started
  assert lim.check("reg1", "10.0.0.1") == 900
  assert lim.check("reg1", "10.0.0.2") == 900  # username lock applies from any IP
  assert lim.check("other", "10.0.0.1") is None  # IP not locked (5 < 20)


def test_ip_threshold_twenty_across_usernames() -> None:
  mono = Mono()
  lim = _limiter(mono)
  for i in range(19):
    assert lim.record_failure(f"user{i}", "10.0.0.9") is False
  assert lim.check("valid", "10.0.0.9") is None
  assert lim.record_failure("user19", "10.0.0.9") is True
  assert lim.check("valid", "10.0.0.9") == 900
  assert lim.check("valid", "10.0.0.8") is None  # other IP unaffected


@pytest.mark.parametrize(
  ("times", "locks_at"),
  [
    ([0, 100, 200, 250, 299], 4),
    ([0, 100, 200, 250, 300, 301], 5),
    ([0, 100, 200, 250, 300], None),
    ([0, 0, 0, 0, 301], None),
  ],
)
def test_sliding_window_timelines_tc_ac_6_11(times: list[float], locks_at: int | None) -> None:
  mono = Mono(0.0)
  lim = _limiter(mono)
  started = []
  for t in times:
    mono.t = t
    started.append(lim.record_failure("reg1", "ip"))
  expected = [i == locks_at for i in range(len(times))]
  assert started == expected


@pytest.mark.parametrize(("delta", "locked"), [(299.999, True), (300.0, False), (300.001, False)])
def test_window_edges_at_millisecond_resolution(delta: float, locked: bool) -> None:
  mono = Mono(0.0)
  lim = _limiter(mono)
  _fail_n(lim, 4)
  mono.t = delta
  assert lim.record_failure("reg1", "ip") is locked
  assert (lim.check("reg1", "ip") is not None) is locked


def test_deque_cleared_at_lockout_start_and_lock_ends_after_lockout_tc_ac_6_7() -> None:
  mono = Mono(0.0)
  lim = _limiter(mono)
  _fail_n(lim, 5)
  lock_start = mono.t
  assert lim.failure_count("reg1") == 0
  mono.t = lock_start + 899
  assert lim.check("reg1", "ip") == 1
  mono.t = lock_start + 899.5
  assert lim.check("reg1", "ip") == 1  # never 0 while locked
  mono.t = lock_start + 900
  assert lim.check("reg1", "ip") is None
  # counting restarts from an empty deque: 4 more failures do not lock
  assert _fail_n(lim, 4, ip="ip") == [False] * 4
  assert lim.record_failure("reg1", "ip") is True


def test_retry_after_decreases_and_is_never_zero_tc_ac_6_10() -> None:
  mono = Mono(0.0)
  lim = _limiter(mono)
  _fail_n(lim, 5)
  values = []
  for dt in (10, 100, 899, 899.999):
    mono.t = dt
    values.append(lim.check("reg1", "ip"))
  assert values == [890, 800, 1, 1]


def test_refused_attempts_do_not_count_or_extend_lock_tc_ac_6_12_6_22() -> None:
  mono = Mono(0.0)
  lim = _limiter(mono, per_ip=10_000)
  _fail_n(lim, 5)
  # failures that slip in while locked (in-flight overshoot) are ignored
  for i in range(100):
    mono.t = i
    assert lim.record_failure("reg1", "ip") is False
  assert lim.failure_count("reg1") == 0
  mono.t = 899
  assert lim.check("reg1", "ip") == 1  # lock end unchanged
  mono.t = 900
  assert lim.check("reg1", "ip") is None
  assert _fail_n(lim, 4) == [False] * 4
  assert lim.record_failure("reg1", "ip") is True  # exactly 5 new failures


def test_retry_after_is_the_larger_of_both_keys() -> None:
  mono = Mono(0.0)
  lim = _limiter(mono, per_username=1, per_ip=2)
  lim.record_failure("a", "ip")  # locks username a at t=0
  mono.t = 100
  lim.record_failure("b", "ip")  # locks b and ip (2 failures) at t=100
  assert lim.check("a", "other-ip") == 800
  assert lim.check("c", "ip") == 900
  assert lim.check("a", "ip") == 900


def test_lockout_started_reported_once_per_lockout() -> None:
  mono = Mono(0.0)
  lim = _limiter(mono, per_ip=10_000)
  starts = sum(_fail_n(lim, 25))
  assert starts == 1


def test_invalid_username_bucket_is_shared() -> None:
  mono = Mono()
  lim = _limiter(mono)
  raws = ["x" * 200, "with space", "Keg1", "reg1\n", "a"]
  for raw in raws:
    lim.record_failure(username_key(None), f"ip-{len(raw)}")
  assert lim.tracked_usernames() == 1
  assert lim.check(INVALID_USERNAME_KEY, "fresh-ip") == 900
  assert lim.check("reg1", "fresh-ip") is None
  assert username_key(None) == INVALID_USERNAME_KEY == "<invalid>"
  assert username_key("reg1") == "reg1"


def test_unknown_ip_key() -> None:
  """Traceability: TC-AC-25.8."""
  assert ip_key(None) == UNKNOWN_IP_KEY == "<unknown>"
  assert ip_key("") == UNKNOWN_IP_KEY
  assert ip_key("10.1.2.3") == "10.1.2.3"
  mono = Mono()
  lim = _limiter(mono, per_ip=2)
  lim.record_failure("a", ip_key(None))
  lim.record_failure("b", ip_key(None))
  assert lim.check("c", ip_key(None)) == 900


def test_reset_username_keeps_ip_counter_tc_ac_6_2() -> None:
  mono = Mono()
  lim = _limiter(mono, per_ip=5)
  _fail_n(lim, 4, user="reg1", ip="A")
  lim.reset_username("reg1")
  assert lim.failure_count("reg1") == 0
  assert lim.ip_failure_count("A") == 4
  assert lim.record_failure("reg1", "B") is False
  assert lim.failure_count("reg1") == 1
  assert lim.record_failure("other", "A") is True  # IP A reaches 5


def test_reset_username_does_not_lift_an_active_lock() -> None:
  mono = Mono()
  lim = _limiter(mono)
  _fail_n(lim, 5)
  lim.reset_username("reg1")
  assert lim.check("reg1", "ip") == 900


def test_reset_unknown_username_is_a_noop() -> None:
  lim = _limiter(Mono())
  lim.reset_username("nobody")
  assert lim.tracked_usernames() == 0


def test_check_does_not_create_state() -> None:
  lim = _limiter(Mono())
  for i in range(50):
    assert lim.check(f"u{i}", f"ip{i}") is None
  assert lim.tracked_usernames() == 0 and lim.tracked_ips() == 0


def test_lru_bounded_and_oldest_evicted_tc_ac_6_14() -> None:
  mono = Mono()
  lim = _limiter(mono, max_tracked=100)
  for i in range(101):
    lim.record_failure(f"user{i}", "ip")
    assert lim.tracked_usernames() <= 100
  assert lim.failure_count("user0") == 0  # evicted
  assert lim.failure_count("user100") == 1


def test_lru_bounded_under_ten_thousand_distinct_usernames() -> None:
  mono = Mono()
  lim = _limiter(mono)
  for i in range(10_001):
    lim.record_failure(f"user{i}", f"ip{i}")
  assert lim.tracked_usernames() == 10_000
  assert lim.tracked_ips() == 10_000
  assert lim.failure_count("user0") == 0
  assert lim.ip_failure_count("ip0") == 0


def test_recent_failure_refreshes_lru_position() -> None:
  lim = _limiter(Mono(), max_tracked=100)
  lim.record_failure("keep", "ip")
  for i in range(99):
    lim.record_failure(f"u{i}", "ip")
  lim.record_failure("keep", "ip")  # touch: now most recent
  lim.record_failure("new", "ip")  # evicts u0, not keep
  assert lim.failure_count("keep") == 2
  assert lim.failure_count("u0") == 0


def test_locked_key_survives_a_flood_of_new_keys() -> None:
  # TC-AC-6.14 amended by the wave-1 security review (M-4); doc sync in D3b.
  mono = Mono()
  lim = _limiter(mono, max_tracked=100, per_ip=10_000)
  _fail_n(lim, 5, user="victim")
  assert lim.check("victim", "ip") == 900
  for i in range(1000):
    lim.record_failure(f"filler{i}", "ip")
  assert lim.check("victim", "ip") == 900
  assert lim.tracked_usernames() == 100


def test_when_every_entry_is_locked_the_earliest_expiry_is_evicted() -> None:
  mono = Mono()
  lim = _limiter(mono, max_tracked=2, per_username=1, per_ip=10_000)
  lim.record_failure("first", "ip")
  mono.t += 10
  lim.record_failure("second", "ip")
  mono.t += 10
  lim.record_failure("third", "ip")  # both tracked keys locked: "first" expires first
  assert lim.check("first", "ip") is None
  assert lim.check("second", "ip") is not None
  assert lim.check("third", "ip") is not None


def test_refused_check_keeps_a_locked_key_young() -> None:
  mono = Mono()
  lim = _limiter(mono, max_tracked=3, per_username=1, per_ip=10_000)
  lim.record_failure("victim", "ip")  # locked
  lim.record_failure("a", "ip")  # locked too (threshold 1)
  assert lim.check("victim", "ip") is not None  # refreshes victim: "a" is now oldest
  lim.record_failure("b", "ip")  # order now: a, victim, b (all locked, equal expiry)
  lim.record_failure("c", "ip")  # tie on expiry: the least recently used ("a") goes
  assert lim.check("a", "ip") is None
  assert lim.check("victim", "ip") is not None
  assert lim.tracked_usernames() == 3


@pytest.mark.parametrize(
  ("host", "key"),
  [
    ("2001:db8:1:2:aaaa::1", "2001:db8:1:2::/64"),
    ("2001:db8:1:2:ffff:ffff:ffff:ffff", "2001:db8:1:2::/64"),
    ("2001:db8:1:3::1", "2001:db8:1:3::/64"),
    ("::ffff:10.0.0.7", "10.0.0.7"),
    ("10.0.0.7", "10.0.0.7"),
    ("not-an-ip", "<unknown>"),
  ],
)
def test_ip_key_aggregates_ipv6_per_64(host: str, key: str) -> None:
  assert ip_key(host) == key


def test_rotating_ipv6_within_a_64_hits_the_same_ip_lock() -> None:
  lim = _limiter(Mono(), per_ip=3, per_username=10_000)
  for i in range(3):
    lim.record_failure(f"u{i}", ip_key(f"2001:db8::{i + 1}"))
  assert lim.check("fresh", ip_key("2001:db8::ffff")) == 900


def test_threshold_one_locks_on_first_failure_tc_ac_6_18() -> None:
  lim = _limiter(Mono(), per_username=1)
  assert lim.record_failure("reg1", "ip") is True
  assert lim.check("reg1", "ip") == 900


@pytest.mark.parametrize(
  "kw",
  [
    {"per_username": 0},
    {"per_ip": 0},
    {"window_s": 0},
    {"lockout_s": 0},
    {"max_tracked": 0},
  ],
)
def test_rejects_invalid_parameters(kw: dict[str, float | int]) -> None:
  with pytest.raises(ValueError):
    _limiter(Mono(), **kw)
