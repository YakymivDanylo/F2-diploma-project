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
import secrets
import sys
import time
from collections.abc import Awaitable, Callable
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, ParamSpec, Protocol, TypeVar

from node.accounts.audit import (
  AuditError,
  AuditLog,
  Event,
  HeadRegression,
  Page,
  make_entry,
  outcome_for_status,
)
from node.accounts.errors import (
  AccountMissing,
  AuditUnavailable,
  InvalidCredentials,
  InvalidCurrentPassword,
  InvalidInput,
  OperatorProtected,
  PasswordRejected,
  RateLimited,
  StoreUnavailable,
  Unauthenticated,
  UsernameUnavailable,
)
from node.accounts.fileio import (
  FileLock,
  LockTimeout,
  check_permissions,
  ensure_dir_0700,
)
from node.accounts.model import (
  Account,
  InvalidUsernameError,
  PasswordPolicyError,
  Principal,
  Role,
  Session,
  Status,
  check_password,
  has_lone_surrogate,
  is_valid_username,
  normalize_username,
)
from node.accounts.passwords import DEFAULT_SLOT_WAIT_S, Hasher, HashPool, make_hasher
from node.accounts.rate_limit import LoginLimiter, ip_key, username_key
from node.accounts.sessions import SessionIndex, session_valid, token_hash
from node.accounts.store import (
  AccountNotFound,
  AccountStore,
  AuditFailed,
  SessionFile,
  StateUncertain,
  StoreProblem,
  UsernameTaken,
  change_password,
  create_account,
  reset_password,
  set_hash,
  set_status,
)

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


class _Protected(Exception):
  """The target of an admin action is an operator (raised inside the locked mutation)."""


class _HashChanged(Exception):
  """The stored hash changed between verification and rehash (nothing is written)."""


@dataclass(frozen=True, slots=True)
class LoginResult:
  token: str  # handed out once, never stored or logged
  session: Session
  account: Account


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
    hasher: Hasher | None = None,
    slot_wait_s: float = DEFAULT_SLOT_WAIT_S,
    slot_sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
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
    self._hasher: Hasher = hasher or make_hasher()
    self._slot_wait_s = slot_wait_s
    self._slot_sleep = slot_sleep
    self._dummy: Future[str] | None = None
    self._pool: HashPool | None = None
    # in-memory login failure tracker (FR-10); used on the event loop only
    self.limiter = LoginLimiter(
      per_username=config.login_max_failures_per_username,
      per_ip=config.login_max_failures_per_ip,
      window_s=config.login_failure_window_s,
      lockout_s=config.login_lockout_s,
      max_tracked=config.login_max_tracked_keys,
      mono=mono,
    )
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
    # the dummy hash of FR-9 (same parameters as real hashes) is made at boot, off the caller
    self._dummy = self._executor.submit(self._hasher.hash, secrets.token_urlsafe(32))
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
    if self._pool is not None:
      self._pool.close()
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

  # --- login, logout, me, change password (FR-8 to FR-12) ------------------------------------

  async def hash_pool(self) -> HashPool:
    """The Argon2id slots (`LOGIN_MAX_CONCURRENT_HASHES`), made with the boot-time dummy."""
    if self._pool is None:
      assert self._dummy is not None
      dummy = await asyncio.wrap_future(self._dummy)
      if self._pool is None:
        self._pool = HashPool(
          self._hasher,
          self.config.login_max_concurrent_hashes,
          slot_wait_s=self._slot_wait_s,
          sleep=self._slot_sleep,
          dummy_hash=dummy,
        )
    return self._pool

  def _locked_out(self, user_key: str, address_key: str) -> None:
    wait = self.limiter.check(user_key, address_key)
    if wait is not None:
      raise RateLimited(wait)

  def _best_effort(self, entry: dict[str, object]) -> None:
    """FR-15.7(c): a failed append is logged at ERROR and changes nothing else."""
    try:
      self.audit.append(entry)
    except Exception as exc:  # noqa: BLE001 - any audit fault, the response stays the same
      log.error("audit append failed for %s (%s)", entry.get("event"), type(exc).__name__)

  def _login_account(self, username: str | None) -> Account | None:
    """auth-io: the store and the audit log must be usable; the active account or None."""
    self.ensure_audit()
    if username is None:
      return None
    accounts = self._refresh()
    for account in accounts.values():
      if account.username == username:
        return account if account.status is Status.ACTIVE else None
    return None

  async def login(self, username: object, password: str, source_ip: str | None) -> LoginResult:
    """Order (FR-9, FR-10): limiter -> store/audit usable -> slot -> limiter again -> one
    Argon2id verification (dummy for unknown/disabled/invalid) -> session -> fail-closed
    `login_success`. Every failure is the same `InvalidCredentials`."""
    valid = isinstance(username, str) and is_valid_username(username)
    user = normalize_username(username) if valid else None  # type: ignore[arg-type]
    ukey, ikey = username_key(user), ip_key(source_ip)
    self._locked_out(ukey, ikey)
    account = await self.run_io(self._login_account, user)
    pool = await self.hash_pool()
    encoded = None if account is None else account.password_hash
    ok = await pool.verify_or_dummy(encoded, password, recheck=lambda: self._locked_out(ukey, ikey))
    if not ok or account is None:
      started = self.limiter.record_failure(ukey, ikey)
      await self.run_io(self._log_failure, username, source_ip, started, "invalid_credentials")
      raise InvalidCredentials()
    self.limiter.reset_username(ukey)
    verified = {account.password_hash}
    if await pool.needs_rehash(account.password_hash):
      try:
        new_hash = await pool.hash(password)
        await self.run_io(self._store_rehash, account.account_id, account.password_hash, new_hash)
        verified.add(new_hash)
      except Exception as exc:  # noqa: BLE001 - FR-7: the login still succeeds
        log.warning("password rehash could not be stored (%s)", type(exc).__name__)
    return await self.run_io(self._open_session, account.account_id, verified, source_ip)

  def _log_failure(
    self, username: object, source_ip: str | None, lockout: bool, error_code: str
  ) -> None:
    # only a username matching the FR-5 pattern is stored (FR-15.4), for both events
    valid = isinstance(username, str) and is_valid_username(username)
    name = normalize_username(username) if valid else None  # type: ignore[arg-type]
    for event in (Event.LOGIN_FAILURE, Event.LOGIN_LOCKOUT) if lockout else (Event.LOGIN_FAILURE,):
      self._best_effort(
        make_entry(
          event=event,
          ts=self._wall_ms(),
          outcome="failure",
          username=name,
          source_ip=source_ip,
          status=401 if error_code == "invalid_credentials" else 403,
          error_code=error_code,
        )
      )

  def _store_rehash(self, account_id: str, old_hash: str, new_hash: str) -> None:
    """Compare-and-set: the rehash is written only if the stored hash is still the verified
    one, so a password changed meanwhile (CLI, another request) is never overwritten."""

    def apply(accounts: tuple[Account, ...]) -> tuple[tuple[Account, ...], Account]:
      current = next((a for a in accounts if a.account_id == account_id), None)
      if current is None or current.password_hash != old_hash:
        raise _HashChanged()
      return set_hash(accounts, account_id, new_hash, now_ms=self._wall_ms())

    try:
      self.store.mutate(apply, lambda _account: None)  # same password: no audited change
    except _HashChanged:
      log.info("password rehash skipped: the stored hash changed meanwhile")

  def _open_session(
    self, account_id: str, verified: set[str], source_ip: str | None
  ) -> LoginResult:
    """auth-io: re-check the FRESH account (it may have been disabled or its password changed
    while hashing), issue and persist the session, then append `login_success` (fail closed:
    on failure the session is discarded, D-6)."""
    account = self._refresh().get(account_id)
    if account is None or account.status is not Status.ACTIVE:
      raise InvalidCredentials()
    if account.password_hash not in verified:
      raise InvalidCredentials()
    try:
      issued = self.sessions.issue(account.account_id)
    except LockTimeout:
      raise StoreUnavailable(2) from None
    except OSError:
      raise StoreUnavailable(STORE_RETRY_AFTER) from None
    try:
      self.audit.append(
        make_entry(
          event=Event.LOGIN_SUCCESS,
          ts=self._wall_ms(),
          outcome="success",
          account_id=account.account_id,
          username=account.username,
          role=account.role,
          source_ip=source_ip,
          status=200,
        )
      )
    except Exception as exc:  # noqa: BLE001 - any audit fault fails the login closed
      try:
        self.sessions.revoke(issued.session.session_id)
      except Exception:  # noqa: BLE001 - the orphan session expires by TTL (D-6)
        log.error("could not discard the session of a login whose audit entry failed")
      self._audit_checked = False  # re-check the file (torn tail?) before the next action
      log.error("login_success could not be audited (%s); no token issued", type(exc).__name__)
      raise AuditUnavailable() from None
    return LoginResult(issued.token, issued.session, account)

  async def logout(self, principal: Principal, source_ip: str | None) -> None:
    await self.run_io(self._logout, principal, source_ip)

  def _logout(self, principal: Principal, source_ip: str | None) -> None:
    try:
      self.sessions.revoke(principal.session_id)  # in memory first: always effective
    except LockTimeout:
      raise StoreUnavailable(2) from None
    except OSError:
      raise StoreUnavailable(STORE_RETRY_AFTER) from None  # L9
    finally:
      self._best_effort(
        make_entry(
          event=Event.LOGOUT,
          ts=self._wall_ms(),
          outcome="success",
          account_id=principal.account_id,
          username=principal.username,
          role=principal.role,
          source_ip=source_ip,
          status=204,
        )
      )

  async def session_expiry(self, principal: Principal) -> int:
    session = await self.run_io(self.sessions.get, principal.session_id)
    if session is None:
      raise Unauthenticated()
    return session.expires_at

  async def change_password(
    self, principal: Principal, current: str, new: str, source_ip: str | None
  ) -> None:
    """FR-12: wrong current password -> counted failure + `InvalidCurrentPassword`; policy
    or equal -> `PasswordRejected`; atomic with `password_changed`; revokes every session."""
    # policy first (TC-AC-9.6): a lone surrogate in either field or a weak new password is a
    # `422` that is never counted and costs no hash
    try:
      if has_lone_surrogate(current):
        raise PasswordPolicyError("password must not contain unpaired surrogate code points")
      check_password(new, principal.username)
    except PasswordPolicyError as exc:
      raise PasswordRejected(str(exc)) from None
    ukey, ikey = username_key(principal.username), ip_key(source_ip)
    self._locked_out(ukey, ikey)
    account = await self.run_io(self._current_account, principal.account_id)
    pool = await self.hash_pool()
    ok = await pool.verify_or_dummy(
      account.password_hash, current, recheck=lambda: self._locked_out(ukey, ikey)
    )
    if not ok:
      started = self.limiter.record_failure(ukey, ikey)
      await self.run_io(
        self._log_failure, principal.username, source_ip, started, "invalid_current_password"
      )
      raise InvalidCurrentPassword()
    if new == current:  # after verification, not counted (TC-AC-9.12)
      raise PasswordRejected("the new password must differ from the current one")
    try:
      new_hash = await pool.hash(new)
    except PasswordPolicyError as exc:
      raise PasswordRejected(str(exc)) from None
    await self.run_io(self._apply_change, principal, new_hash, source_ip)

  def _current_account(self, account_id: str) -> Account:
    self.ensure_audit()
    account = self._refresh().get(account_id)
    if account is None or account.status is not Status.ACTIVE:
      raise Unauthenticated()
    return account

  def _apply_change(self, principal: Principal, new_hash: str, source_ip: str | None) -> None:
    def append(account: Account) -> object:
      return self.audit.append_locked(
        make_entry(
          event=Event.PASSWORD_CHANGED,
          ts=self._wall_ms(),
          outcome="success",
          account_id=principal.account_id,
          username=principal.username,
          role=principal.role,
          target_account_id=account.account_id,
          source_ip=source_ip,
          status=204,
        )
      )

    self.audited_mutate(
      lambda accounts: change_password(
        accounts, principal.account_id, new_hash, now_ms=self._wall_ms()
      ),
      append,
    )
    self.sessions.drop_account(principal.account_id)  # in-memory effect AFTER the commit

  def audited_mutate(
    self,
    fn: Callable[[tuple[Account, ...]], tuple[tuple[Account, ...], T]],
    append: Callable[[T], object],
  ) -> T:
    """auth-io: an atomic state change with its audit entry (FR-15.7(a)), mapped to the
    service errors; the cache is refreshed from the new file afterwards."""
    try:
      result = self.store.mutate(fn, append)
    except LockTimeout:
      raise StoreUnavailable(2) from None
    except AuditFailed:
      self._audit_checked = False  # re-check the file (torn tail?) before the next action
      raise AuditUnavailable() from None
    except StateUncertain:
      self.mark_uncertain()
      log.error("audit append and rollback both failed: account state uncertain")
      raise AuditUnavailable() from None
    except StoreProblem as exc:
      self._degrade_store(exc.cause, str(exc))
      raise StoreUnavailable(STORE_RETRY_AFTER) from None
    self._accounts = None  # re-read (and re-key) on the next access
    return result

  # --- authorization denials and issuance audit (FR-15.1, FR-15.2, FR-15.7) -----------------

  def _acting(self, principal: Principal) -> dict[str, object]:
    return {
      "account_id": principal.account_id,
      "username": principal.username,
      "role": principal.role,
    }

  async def audit_denied(
    self,
    principal: Principal,
    code: str,
    source_ip: str | None,
    target_account_id: str | None = None,
  ) -> None:
    """`authz_denied` is best effort (FR-15.7(c)): a failure is logged, the 403 stays."""
    entry = make_entry(
      event=Event.AUTHZ_DENIED,
      ts=self._wall_ms(),
      outcome="denied",
      target_account_id=target_account_id,
      source_ip=source_ip,
      status=403,
      error_code=code,
      **self._acting(principal),  # type: ignore[arg-type]
    )
    await self.run_io(self._best_effort, entry)

  async def issue_requested(
    self, principal: Principal, document_hash: str, request_id: str, source_ip: str | None
  ) -> None:
    """Fail closed BEFORE anything is signed: raises `AuditUnavailable` if not durable."""
    entry = make_entry(
      event=Event.ISSUE_REQUESTED,
      ts=self._wall_ms(),
      outcome="requested",
      request_id=request_id,
      document_hash=document_hash,
      source_ip=source_ip,
      **self._acting(principal),  # type: ignore[arg-type]
    )
    await self.run_io(self._append_fail_closed, entry)

  def _append_fail_closed(self, entry: dict[str, object]) -> None:
    self.ensure_audit()
    try:
      self.audit.append(entry)
    except LockTimeout:
      raise StoreUnavailable(2) from None
    except Exception as exc:  # noqa: BLE001 - any audit fault fails the action closed
      self._audit_checked = False  # re-check the file (torn tail?) at the next action
      log.error("audit append failed for %s (%s)", entry.get("event"), type(exc).__name__)
      raise AuditUnavailable() from None

  async def issue_result(
    self,
    principal: Principal,
    document_hash: str,
    request_id: str,
    source_ip: str | None,
    status: int,
    error_code: str | None,
  ) -> None:
    """Best effort, and shielded: a cancelled request (client gone) still records it."""
    entry = make_entry(
      event=Event.ISSUE_RESULT,
      ts=self._wall_ms(),
      outcome=outcome_for_status(status),
      request_id=request_id,
      document_hash=document_hash,
      source_ip=source_ip,
      status=status,
      error_code=error_code,
      **self._acting(principal),  # type: ignore[arg-type]
    )
    loop = asyncio.get_running_loop()
    await asyncio.shield(loop.run_in_executor(self._executor, self._best_effort, entry))

  # --- operator management of issuer accounts (FR-4) ---------------------------------------

  def _audited(
    self, event: Event, operator: Principal, source_ip: str | None
  ) -> Callable[[Account], object]:
    def append(account: Account) -> object:
      return self.audit.append_locked(
        make_entry(
          event=event,
          ts=self._wall_ms(),
          outcome="success",
          target_account_id=account.account_id,
          source_ip=source_ip,
          status=201 if event is Event.ACCOUNT_CREATED else 200,
          **self._acting(operator),  # type: ignore[arg-type]
        )
      )

    return append

  async def admin_create(
    self, operator: Principal, username: str, password: str, source_ip: str | None
  ) -> Account:
    try:
      name = normalize_username(username)
      check_password(password, name)
    except (InvalidUsernameError, PasswordPolicyError) as exc:
      raise InvalidInput(str(exc)) from None
    await self.run_io(self.ensure_audit)  # no hash work while the action cannot succeed
    pool = await self.hash_pool()
    password_hash = await pool.hash(password)
    return await self.run_io(self._admin_create, operator, name, password_hash, source_ip)

  def _admin_create(
    self, operator: Principal, username: str, password_hash: str, source_ip: str | None
  ) -> Account:
    self.ensure_audit()
    try:
      return self.audited_mutate(
        lambda accounts: create_account(
          accounts,
          username=username,
          role=Role.ISSUER,  # HTTP never creates an operator (FR-4)
          password_hash=password_hash,
          must_change_password=True,
          created_by=operator.account_id,
          now_ms=self._wall_ms(),
        ),
        self._audited(Event.ACCOUNT_CREATED, operator, source_ip),
      )
    except UsernameTaken:
      raise UsernameUnavailable("username already exists") from None

  async def admin_list(self, limit: int, offset: int) -> tuple[list[Account], int]:
    return await self.run_io(self._admin_list, limit, offset)

  def _admin_list(self, limit: int, offset: int) -> tuple[list[Account], int]:
    accounts = list(self._refresh().values())
    return accounts[offset : offset + limit], len(accounts)

  async def admin_target(
    self, operator: Principal, account_id: str, source_ip: str | None
  ) -> Account:
    """The issuer an action may change; `AccountMissing`, or `OperatorProtected` after a
    best-effort `authz_denied` entry carrying the target."""
    return await self.run_io(self._admin_target, operator, account_id, source_ip)

  def _admin_target(self, operator: Principal, account_id: str, source_ip: str | None) -> Account:
    self.ensure_audit()
    target = self._refresh().get(account_id)
    if target is None:
      raise AccountMissing("unknown account")
    if target.role is not Role.ISSUER:
      self._deny_protected(operator, account_id, source_ip)
    return target

  def _deny_protected(self, operator: Principal, account_id: str, source_ip: str | None) -> None:
    self._best_effort(
      make_entry(
        event=Event.AUTHZ_DENIED,
        ts=self._wall_ms(),
        outcome="denied",
        target_account_id=account_id,
        source_ip=source_ip,
        status=403,
        error_code="operator_account_protected",
        **self._acting(operator),  # type: ignore[arg-type]
      )
    )
    raise OperatorProtected("operator accounts cannot be changed over HTTP")

  def _admin_change(
    self,
    operator: Principal,
    account_id: str,
    event: Event,
    apply: Callable[[tuple[Account, ...]], tuple[tuple[Account, ...], Account]],
    source_ip: str | None,
  ) -> Account:
    self.ensure_audit()

    def guarded(accounts: tuple[Account, ...]) -> tuple[tuple[Account, ...], Account]:
      target = next((a for a in accounts if a.account_id == account_id), None)
      if target is None:
        raise AccountNotFound("unknown account")
      if target.role is not Role.ISSUER:  # re-checked on the fresh read under the lock
        raise _Protected()
      return apply(accounts)

    try:
      return self.audited_mutate(guarded, self._audited(event, operator, source_ip))
    except AccountNotFound:
      raise AccountMissing("unknown account") from None
    except _Protected:
      self._deny_protected(operator, account_id, source_ip)
      raise  # unreachable: _deny_protected raises

  async def admin_set_status(
    self, operator: Principal, account_id: str, status: Status, source_ip: str | None
  ) -> Account:
    """Idempotent disable / enable; a disable always bumps `sessions_valid_after`."""
    await self.admin_target(operator, account_id, source_ip)
    event = Event.ACCOUNT_DISABLED if status is Status.DISABLED else Event.ACCOUNT_ENABLED
    return await self.run_io(
      self._admin_change,
      operator,
      account_id,
      event,
      lambda accounts: set_status(accounts, account_id, status, now_ms=self._wall_ms()),
      source_ip,
    )

  async def admin_reset_password(
    self, operator: Principal, account_id: str, new_password: str, source_ip: str | None
  ) -> Account:
    target = await self.admin_target(operator, account_id, source_ip)
    try:
      check_password(new_password, target.username)
    except PasswordPolicyError as exc:
      raise InvalidInput(str(exc)) from None
    pool = await self.hash_pool()
    password_hash = await pool.hash(new_password)
    return await self.run_io(
      self._admin_change,
      operator,
      account_id,
      Event.PASSWORD_RESET,
      lambda accounts: reset_password(accounts, account_id, password_hash, now_ms=self._wall_ms()),
      source_ip,
    )

  async def admin_audit(
    self, *, limit: int, offset: int, event: Event | None, account_id: str | None
  ) -> Page:
    return await self.run_io(self._admin_audit, limit, offset, event, account_id)

  def _admin_audit(
    self, limit: int, offset: int, event: Event | None, account_id: str | None
  ) -> Page:
    self.ensure_audit()
    try:
      return self.audit.read_page(limit=limit, offset=offset, event=event, account_id=account_id)
    except (AuditError, OSError) as exc:
      self._audit_checked = False
      log.error("audit.log cannot be read (%s)", type(exc).__name__)
      raise AuditUnavailable() from None
