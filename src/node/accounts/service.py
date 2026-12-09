"""The accounts service of a running node (PRD §3b FR-6, FR-11, FR-17, FR-22).

Boot never fails because of the store (auth-degraded mode, FR-22); the only boot failure is a
`node.lock` held by another node (`NodeLockTaken` -> `BootError`). Every store operation runs
on ONE dedicated thread (`auth-io`): the in-memory state is only touched there, so it needs no
lock of its own, and a stalled `auth.lock` can never block the default executor that the chain
store uses (TC-AC-24.8).

Degraded mode is re-evaluated on every request that needs the store and clears without a
restart once the cause is fixed (D-2). Exception: an audit head regression stays until restart
(B-5). A corrupt `accounts.json` at runtime fails CLOSED: there is no last-good cache.
"""

from __future__ import annotations

import asyncio
import logging
import sys
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, ParamSpec, Protocol, TypeVar

from node.accounts.audit import AuditLog, HeadRegression
from node.accounts.errors import AuditUnavailable, StoreUnavailable, Unauthenticated
from node.accounts.fileio import (
  FileLock,
  LockTimeout,
  check_permissions,
  ensure_dir_0700,
)
from node.accounts.model import Account, Principal, Role, Status
from node.accounts.sessions import SessionIndex, session_valid, token_hash
from node.accounts.store import AccountStore, SessionFile, StoreProblem

log = logging.getLogger("node.auth")

NODE_LOCK_FILE = "node.lock"
AUDIT_FILE = "audit.log"
NODE_LOCK_WAIT_S = 2.0  # FR-6(d): the node waits at most 2 s for auth.lock
STORE_RETRY_AFTER = 5
WINDOWS_WARNING = (
  "file permissions of the accounts store are not checked on Windows; restrict access to the "
  "accounts directory with icacls (see README)"
)
NO_OPERATOR_WARNING = (
  "no active operator account exists; create one with "
  "python -m node.accounts create --role operator"
)

P = ParamSpec("P")
T = TypeVar("T")


class AuthSettings(Protocol):
  """The FR-18 settings the service needs (`node.config.AuthConfig` satisfies it; the package
  must not import `node.config`)."""

  @property
  def session_ttl_s(self) -> int: ...
  @property
  def max_sessions_per_account(self) -> int: ...
  @property
  def login_max_failures_per_username(self) -> int: ...
  @property
  def login_max_failures_per_ip(self) -> int: ...
  @property
  def login_failure_window_s(self) -> int: ...
  @property
  def login_lockout_s(self) -> int: ...
  @property
  def login_max_tracked_keys(self) -> int: ...
  @property
  def login_max_concurrent_hashes(self) -> int: ...


class NodeLockTaken(Exception):
  """Another node process holds `node.lock` of this accounts directory (deployment error)."""


@dataclass(frozen=True, slots=True)
class Cause:
  kind: Literal["store", "audit"]
  code: str
  message: str  # safe to log: paths and reasons only, never file content


class AccountService:
  """Use `AccountService.open(...)`; implements the `Authenticator` protocol of the API."""

  def __init__(
    self,
    directory: Path,
    config: AuthSettings,
    *,
    wall_ms: Callable[[], int],
    mono: Callable[[], float] = time.monotonic,
    lock_clock: Callable[[], float] | None = None,
    lock_sleep: Callable[[float], None] | None = None,
    platform: str = sys.platform,
  ) -> None:
    self.directory = Path(directory)
    self.config = config
    self._wall_ms = wall_ms
    self._mono = mono
    self._platform = platform
    self.store = AccountStore(
      self.directory, NODE_LOCK_WAIT_S, wall_ms, lock_clock=lock_clock, lock_sleep=lock_sleep
    )
    self.audit = AuditLog(self.directory / AUDIT_FILE, self.store.lock, wall_ms)
    self.sessions = SessionIndex(
      SessionFile(self.directory, NODE_LOCK_WAIT_S),
      ttl_s=config.session_ttl_s,
      max_per_account=config.max_sessions_per_account,
      wall_ms=wall_ms,
    )
    self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="auth-io")
    self._node_lock: FileLock | None = None
    self._accounts: dict[str, Account] | None = None  # None = not validated (fail closed)
    self._key: object = None
    self._sessions_loaded = False
    self._store_cause: Cause | None = None
    self._audit_cause: Cause | None = None
    self._audit_checked = False  # the boot check is skipped while the store is unusable
    self._closed = False

  # --- lifecycle ---------------------------------------------------------------------------

  @classmethod
  def open(
    cls,
    directory: Path,
    config: AuthSettings,
    *,
    wall_ms: Callable[[], int],
    **kwargs: object,
  ) -> AccountService:
    service = cls(directory, config, wall_ms=wall_ms, **kwargs)  # type: ignore[arg-type]
    try:
      service._boot()
    except BaseException:
      service.close()
      raise
    return service

  def _boot(self) -> None:
    try:
      ensure_dir_0700(self.directory)
    except OSError as exc:
      reason = exc.strerror or type(exc).__name__
      self._degrade_store(
        "directory",
        f"accounts directory {self.directory} is unusable ({reason}); fix ACCOUNTS_DIR",
      )
    if self.directory.is_dir():
      self._take_node_lock(at_boot=True)
    if self._platform == "win32":
      log.warning(WINDOWS_WARNING)
    try:
      self._refresh()
      self.store.cleanup_temp_files()
      self._evaluate_audit()
    except (StoreUnavailable, AuditUnavailable, StoreProblem, LockTimeout, OSError):
      pass  # recorded as a degraded cause (or transient); boot goes on (FR-22)
    if self._accounts is not None and not any(
      a.role is Role.OPERATOR and a.status is Status.ACTIVE for a in self._accounts.values()
    ):
      log.warning(NO_OPERATOR_WARNING)
    c = self.config
    log.info(
      "accounts: dir=%s session_ttl_s=%d max_sessions_per_account=%d "
      "login_max_failures_per_username=%d login_max_failures_per_ip=%d "
      "login_failure_window_s=%d login_lockout_s=%d login_max_tracked_keys=%d "
      "login_max_concurrent_hashes=%d degraded=%s",
      self.directory,
      c.session_ttl_s,
      c.max_sessions_per_account,
      c.login_max_failures_per_username,
      c.login_max_failures_per_ip,
      c.login_failure_window_s,
      c.login_lockout_s,
      c.login_max_tracked_keys,
      c.login_max_concurrent_hashes,
      [cause.code for cause in self.causes] or "no",
    )

  def _take_node_lock(self, *, at_boot: bool) -> None:
    if self._node_lock is not None:
      return
    lock = FileLock(self.directory / NODE_LOCK_FILE, 0.0)
    try:
      lock.acquire()
    except LockTimeout:
      message = f"{self.directory / NODE_LOCK_FILE} is held by another node process"
      if at_boot:
        raise NodeLockTaken(
          f"{message}: two nodes cannot share one ACCOUNTS_DIR (run uvicorn with --workers 1)"
        ) from None
      self._degrade_store("node_lock", message)
      raise StoreUnavailable(STORE_RETRY_AFTER) from None
    except OSError as exc:
      self._degrade_store(
        "node_lock", f"cannot open {self.directory / NODE_LOCK_FILE} ({exc.strerror})"
      )
      raise StoreUnavailable(STORE_RETRY_AFTER) from None
    self._node_lock = lock

  def close(self) -> None:
    """Idempotent: stop the auth-io thread and release `node.lock`."""
    if self._closed:
      return
    self._closed = True
    self._executor.shutdown(wait=True, cancel_futures=True)
    if self._node_lock is not None:
      self._node_lock.release()
      self._node_lock = None

  # --- degraded mode -------------------------------------------------------------------------

  @property
  def causes(self) -> tuple[Cause, ...]:
    return tuple(c for c in (self._store_cause, self._audit_cause) if c is not None)

  def _degrade_store(self, code: str, message: str) -> None:
    self._accounts = None
    cause = Cause("store", code, message)
    if cause != self._store_cause:  # one ERROR per cause, not per request (TC-AC-20.3)
      log.error("auth-degraded: %s", message)
    self._store_cause = cause

  def _degrade_audit(self, code: str, message: str) -> None:
    cause = Cause("audit", code, message)
    if cause != self._audit_cause:
      log.error("audit-degraded: %s", message)
    self._audit_cause = cause

  def mark_uncertain(self) -> None:
    """D-10: audit append AND rollback failed; fail closed until a fresh read validates."""
    self._degrade_store(
      "state_uncertain", "account state uncertain after a failed audit append and rollback"
    )

  # --- re-evaluation (auth-io thread only) ---------------------------------------------------

  def _refresh(self) -> dict[str, Account]:
    """The validated accounts, re-read when the change key moved; raises `StoreUnavailable`
    (retry after 5 s; 2 s on a lock timeout, which is transient and not a degraded cause)."""
    if not self.directory.is_dir():
      self._degrade_store(
        "directory", f"accounts directory {self.directory} is missing; fix ACCOUNTS_DIR"
      )
      raise StoreUnavailable(STORE_RETRY_AFTER)
    self._take_node_lock(at_boot=False)
    report = check_permissions(self.directory)
    if report.status == "insecure":
      self._degrade_store("permissions", "insecure accounts store: " + "; ".join(report.problems))
      raise StoreUnavailable(STORE_RETRY_AFTER)
    try:
      key = self.store.current_key()
    except OSError as exc:
      self._degrade_store("unreadable", f"accounts.json cannot be inspected ({exc.strerror})")
      raise StoreUnavailable(STORE_RETRY_AFTER) from None
    if self._accounts is not None and key == self._key:
      return self._accounts
    try:
      snapshot = self.store.read()
    except LockTimeout:
      raise StoreUnavailable(2) from None
    except StoreProblem as exc:
      self._degrade_store(
        exc.cause, f"{exc}; fix or restore accounts.json (python -m node.accounts list)"
      )
      raise StoreUnavailable(STORE_RETRY_AFTER) from None
    self._accounts = {a.account_id: a for a in snapshot.accounts}
    self._key = snapshot.change_key
    if self._store_cause is not None:
      log.info("accounts store available again (was: %s)", self._store_cause.code)
      self._store_cause = None
    if not self._sessions_loaded:
      self.sessions.load()
      self._sessions_loaded = True
    return self._accounts

  def _evaluate_audit(self) -> None:
    """Raises `AuditUnavailable` while the audit log cannot take a fail-closed entry."""
    if self.audit.regressed:  # sticky until restart (B-5)
      self._degrade_audit("head_regression", "audit.log head regressed; restart the node")
      raise AuditUnavailable()
    try:
      check = self.audit.open_check()
    except LockTimeout:
      raise StoreUnavailable(2) from None
    except (OSError, HeadRegression) as exc:
      self._degrade_audit("unreadable", f"audit.log cannot be read ({type(exc).__name__})")
      raise AuditUnavailable() from None
    if check.state == "torn_tail":
      self._degrade_audit(
        "torn_tail",
        f"audit.log line {check.line_no} is an incomplete fragment; run "
        "python -m node.accounts audit-repair",
      )
      raise AuditUnavailable()
    if check.state == "invalid_last_line":
      self._degrade_audit(
        "invalid_last_line",
        f"audit.log line {check.line_no} is invalid; run python -m node.accounts audit-verify "
        "and archive the log (README)",
      )
      raise AuditUnavailable()
    self._audit_checked = True
    if self._audit_cause is not None:
      log.info("audit log available again (was: %s)", self._audit_cause.code)
      self._audit_cause = None

  def ensure_audit(self) -> None:
    """Before a fail-closed audited action: the store AND the audit log must be usable."""
    self._refresh()
    if not self._audit_checked or self._audit_cause is not None or self.audit.regressed:
      self._evaluate_audit()

  # --- requests ---------------------------------------------------------------------------------

  async def run_io(self, fn: Callable[P, T], *args: P.args, **kwargs: P.kwargs) -> T:
    """Run `fn` on the auth-io thread."""
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(self._executor, lambda: fn(*args, **kwargs))

  async def authenticate(self, token: str) -> Principal:
    return await self.run_io(self.authenticate_sync, token_hash(token))

  def authenticate_sync(self, hashed: str) -> Principal:
    accounts = self._refresh()
    session = self.sessions.find(hashed)
    if session is None:
      raise Unauthenticated()
    account = accounts.get(session.account_id)
    if account is None or not session_valid(session, account, self._wall_ms()):
      raise Unauthenticated()
    return Principal(
      account_id=account.account_id,
      username=account.username,
      role=account.role,
      must_change_password=account.must_change_password,
      session_id=session.session_id,
    )
