"""`accounts.json` and `sessions.json` (PRD §3b FR-6, FR-11, FR-15.7, Schema changes).

Every read and every read-modify-write takes `auth.lock` and reads the file FRESH, so a change
made by another process (the CLI) is never lost (OQ-10). A state change is atomic with its
audit entry: write `accounts.json`, append the entry; if the append fails, restore the old
bytes (`AuditFailed`), and if even that fails, report `StateUncertain` (D-10).

This module never decides about boot or degraded mode: it raises `StoreProblem(cause)` and
lets the accounts service decide (FR-22). Standard library only.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, TypeVar

from blockchain_core import canonicalize
from node.accounts.fileio import (
  ChangeKey,
  DurabilityUnknown,
  FileLock,
  LockTimeout,
  SymlinkRefusedError,
  atomic_write,
  change_key,
  read_bytes_nofollow,
)
from node.accounts.model import Account, Role, Session, Status, is_valid_username, is_valid_uuid

log = logging.getLogger(__name__)
T = TypeVar("T")

FORMAT_VERSION = 1
ACCOUNTS_FILE = "accounts.json"
SESSIONS_FILE = "sessions.json"
LOCK_FILE = "auth.lock"
_TEMP_PREFIXES = (f".{ACCOUNTS_FILE}.", f".{SESSIONS_FILE}.")
_ACCOUNT_KEYS = frozenset(Account.__dataclass_fields__)
_SESSION_KEYS = frozenset(Session.__dataclass_fields__)


class StoreProblem(Exception):
  """The store cannot be used; `cause` is a stable code, the message never holds secrets."""

  def __init__(self, cause: str, detail: str) -> None:
    super().__init__(f"accounts store {cause}: {detail}")
    self.cause = cause


class AuditFailed(Exception):
  """The audit append failed; the previous `accounts.json` bytes were restored."""


class StateUncertain(Exception):
  """The audit append AND the restore failed: the on-disk state is unknown (D-10)."""


class UsernameTaken(ValueError):
  pass


class AccountNotFound(LookupError):
  pass


@dataclass(frozen=True, slots=True)
class Snapshot:
  accounts: tuple[Account, ...]
  change_key: ChangeKey | None  # None = no accounts.json


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
  keys = [k for k, _ in pairs]
  if len(keys) != len(set(keys)):
    raise ValueError("duplicate key")
  return dict(pairs)


def _is_ms(value: object) -> bool:
  return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _parse_document(raw: bytes, list_key: str) -> list[Any]:
  try:
    data = json.loads(raw, object_pairs_hook=_no_duplicate_keys)
  except ValueError as exc:
    cause = "schema" if "duplicate key" in str(exc) else "not_json"
    raise StoreProblem(cause, "cannot parse the file") from None
  if not isinstance(data, dict):
    raise StoreProblem("schema", "top level is not an object")
  version = data.get("format_version")
  if type(version) is not int or version != FORMAT_VERSION:
    raise StoreProblem("format_version", "unknown format_version")
  if set(data) != {"format_version", list_key} or not isinstance(data[list_key], list):
    raise StoreProblem("schema", f"expected exactly format_version and {list_key}")
  items: list[Any] = data[list_key]
  return items


def _account_from(item: object) -> Account:
  if not isinstance(item, dict) or set(item) != _ACCOUNT_KEYS:
    raise StoreProblem("schema", "account record has wrong fields")
  ok = (
    is_valid_uuid(item["account_id"])
    and is_valid_username(item["username"])
    and item["username"] == item["username"].lower()
    and item["role"] in {r.value for r in Role}
    and item["status"] in {s.value for s in Status}
    and isinstance(item["password_hash"], str)
    and item["password_hash"].isascii()
    and type(item["must_change_password"]) is bool
    and all(_is_ms(item[k]) for k in ("sessions_valid_after", "created_at", "updated_at"))
    and (item["created_by"] == "cli" or is_valid_uuid(item["created_by"]))
  )
  if not ok:
    raise StoreProblem("schema", "account record has an invalid value")
  return Account(**{**item, "role": Role(item["role"]), "status": Status(item["status"])})


def _session_from(item: object) -> Session:
  if not isinstance(item, dict) or set(item) != _SESSION_KEYS:
    raise ValueError("session record has wrong fields")
  token_hash = item["token_hash"]
  ok = (
    is_valid_uuid(item["session_id"])
    and is_valid_uuid(item["account_id"])
    and isinstance(token_hash, str)
    and len(token_hash) == 64
    and all(c in "0123456789abcdef" for c in token_hash)
    and _is_ms(item["created_at"])
    and _is_ms(item["expires_at"])
  )
  if not ok:
    raise ValueError("session record has an invalid value")
  return Session(**item)


def _record(obj: Account | Session) -> dict[str, Any]:
  out: dict[str, Any] = {}
  for name in type(obj).__dataclass_fields__:
    value = getattr(obj, name)
    out[name] = value.value if isinstance(value, Role | Status) else value
  return out


def _serialize(list_key: str, items: list[dict[str, Any]]) -> bytes:
  data = {"format_version": FORMAT_VERSION, list_key: items}
  return canonicalize(data) + b"\n"  # the project's one JSON encoder (sorted keys, UTF-8)


def parse_accounts(raw: bytes) -> tuple[Account, ...]:
  accounts = tuple(_account_from(item) for item in _parse_document(raw, "accounts"))
  if len({a.username for a in accounts}) != len(accounts) or len(
    {a.account_id for a in accounts}
  ) != len(accounts):
    raise StoreProblem("duplicate", "duplicate username or account_id")
  return accounts


class AccountStore:
  """`accounts.json` in `directory`; every operation holds `auth.lock` (bounded wait)."""

  def __init__(
    self,
    directory: Path,
    lock_timeout_s: float,
    wall_ms: Callable[[], int],
    lock_clock: Callable[[], float] | None = None,
    lock_sleep: Callable[[float], None] | None = None,
  ) -> None:
    self.directory = Path(directory)
    self.path = self.directory / ACCOUNTS_FILE
    self._timeout = lock_timeout_s
    self._wall_ms = wall_ms
    self._clock = lock_clock
    self._sleep = lock_sleep

  def lock(self) -> FileLock:
    """A fresh `auth.lock` (also handed to the audit log); `LockTimeout` propagates."""
    kwargs: dict[str, Any] = {}
    if self._clock is not None:
      kwargs["clock"] = self._clock
    if self._sleep is not None:
      kwargs["sleep"] = self._sleep
    return FileLock(self.directory / LOCK_FILE, self._timeout, **kwargs)

  def _load_locked(self) -> tuple[bytes | None, Snapshot]:
    try:
      raw = read_bytes_nofollow(self.path)
      key = change_key(self.path) if raw is not None else None
    except SymlinkRefusedError:
      raise StoreProblem("symlink", "accounts.json is a symbolic link") from None
    except OSError as exc:
      raise StoreProblem("unreadable", f"cannot read accounts.json ({exc.strerror})") from None
    accounts = () if raw is None else parse_accounts(raw)
    return raw, Snapshot(accounts, key)

  def read(self) -> Snapshot:
    with self._lock_or_problem():
      return self._load_locked()[1]

  def current_key(self) -> ChangeKey | None:
    """Cheap staleness probe for the service cache (no lock, no parse)."""
    try:
      return change_key(self.path)
    except FileNotFoundError:
      return None

  def mutate(
    self,
    fn: Callable[[tuple[Account, ...]], tuple[tuple[Account, ...], T]],
    audit_append: Callable[[T], object],
  ) -> T:
    """Fresh read → `fn` → atomic write → `audit_append(result)`, all under `auth.lock`."""
    with self._lock_or_problem():
      previous, snapshot = self._load_locked()
      accounts, result = fn(snapshot.accounts)  # a domain error here writes nothing
      data = _serialize("accounts", [_record(a) for a in accounts])
      try:
        atomic_write(self.path, data)
      except DurabilityUnknown:
        log.warning("accounts.json replaced but the directory fsync failed")
      except OSError as exc:
        raise StoreProblem("write_failed", f"cannot write accounts.json ({exc.strerror})") from None
      try:
        audit_append(result)
      except Exception as exc:
        self._restore(previous)
        raise AuditFailed("audit append failed; accounts.json restored") from exc
      return result

  def _restore(self, previous: bytes | None) -> None:
    try:
      if previous is None:
        os.unlink(self.path)
      else:
        atomic_write(self.path, previous)
    except DurabilityUnknown:
      pass  # the old bytes are in place
    except OSError as exc:
      log.error("accounts.json could not be restored after an audit failure")
      raise StateUncertain("audit append and restore both failed") from exc

  def cleanup_temp_files(self) -> int:
    """Remove temp files left by a crash between `mkstemp` and `os.replace`."""
    removed = 0
    with self._lock_or_problem():
      for entry in self.directory.iterdir():
        if entry.name.startswith(_TEMP_PREFIXES) and entry.name.endswith(".tmp"):
          with contextlib.suppress(FileNotFoundError):
            entry.unlink()
            removed += 1
    return removed

  @contextlib.contextmanager
  def _lock_or_problem(self) -> Iterator[None]:
    if not self.directory.is_dir():
      raise StoreProblem("unavailable", "accounts directory is missing")
    try:
      lock = self.lock()
      lock.acquire()
    except FileNotFoundError:
      raise StoreProblem("unavailable", "accounts directory is missing") from None
    try:
      yield
    finally:
      lock.release()


# --- pure operations: each returns (new accounts, the changed account) -------------------


def _find(accounts: tuple[Account, ...], account_id: str) -> int:
  for i, account in enumerate(accounts):
    if account.account_id == account_id:
      return i
  raise AccountNotFound("unknown account")


def _swap(
  accounts: tuple[Account, ...], i: int, new: Account
) -> tuple[tuple[Account, ...], Account]:
  return accounts[:i] + (new,) + accounts[i + 1 :], new


def create_account(
  accounts: tuple[Account, ...],
  *,
  username: str,
  role: Role,
  password_hash: str,
  must_change_password: bool,
  created_by: str,
  now_ms: int,
) -> tuple[tuple[Account, ...], Account]:
  if any(a.username == username for a in accounts):
    raise UsernameTaken("username already exists")
  new = Account(
    account_id=str(uuid.uuid4()),
    username=username,
    role=role,
    password_hash=password_hash,
    status=Status.ACTIVE,
    must_change_password=must_change_password,
    sessions_valid_after=now_ms,
    created_at=now_ms,
    created_by=created_by,
    updated_at=now_ms,
  )
  return accounts + (new,), new


def set_status(
  accounts: tuple[Account, ...], account_id: str, status: Status, *, now_ms: int
) -> tuple[tuple[Account, ...], Account]:
  """Idempotent; a disable ALWAYS revokes sessions (`sessions_valid_after = now + 1`, OQ-11)."""
  i = _find(accounts, account_id)
  new = replace(accounts[i], status=status, updated_at=now_ms)
  if status is Status.DISABLED:
    new = replace(new, sessions_valid_after=now_ms + 1)
  return _swap(accounts, i, new)


def reset_password(
  accounts: tuple[Account, ...], account_id: str, password_hash: str, *, now_ms: int
) -> tuple[tuple[Account, ...], Account]:
  i = _find(accounts, account_id)
  new = replace(
    accounts[i],
    password_hash=password_hash,
    must_change_password=True,
    sessions_valid_after=now_ms + 1,
    updated_at=now_ms,
  )
  return _swap(accounts, i, new)


def change_password(
  accounts: tuple[Account, ...], account_id: str, password_hash: str, *, now_ms: int
) -> tuple[tuple[Account, ...], Account]:
  i = _find(accounts, account_id)
  new = replace(
    accounts[i],
    password_hash=password_hash,
    must_change_password=False,
    sessions_valid_after=now_ms + 1,
    updated_at=now_ms,
  )
  return _swap(accounts, i, new)


def set_hash(
  accounts: tuple[Account, ...], account_id: str, password_hash: str, *, now_ms: int
) -> tuple[tuple[Account, ...], Account]:
  """Transparent rehash after login: same password, sessions untouched."""
  i = _find(accounts, account_id)
  return _swap(accounts, i, replace(accounts[i], password_hash=password_hash, updated_at=now_ms))


class SessionFile:
  """`sessions.json`, written by the node only. A bad file never degrades the node (B-2)."""

  def __init__(self, directory: Path, lock_timeout_s: float) -> None:
    self.directory = Path(directory)
    self.path = self.directory / SESSIONS_FILE
    self._timeout = lock_timeout_s

  def load(self) -> list[Session]:
    try:
      with FileLock(self.directory / LOCK_FILE, self._timeout):
        raw = read_bytes_nofollow(self.path)
      if raw is None:
        return []
      return [_session_from(item) for item in _parse_document(raw, "sessions")]
    except (StoreProblem, ValueError, OSError, LockTimeout) as exc:
      log.error("sessions.json is unusable (%s); starting with no sessions", type(exc).__name__)
      return []

  def save(self, sessions: list[Session]) -> None:
    data = _serialize("sessions", [_record(s) for s in sessions])
    with FileLock(self.directory / LOCK_FILE, self._timeout):
      try:
        atomic_write(self.path, data)
      except DurabilityUnknown:
        log.warning("sessions.json replaced but the directory fsync failed")
