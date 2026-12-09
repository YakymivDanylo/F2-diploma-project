"""Local append-only, hash-chained audit log `audit.log` (PRD §3b FR-15, Schema changes).

Each entry is ONE line: `canonicalize(entry) + b"\\n"`, where `entry_hash` is the SHA-256 of the
canonical entry without `entry_hash` and `prev_hash` links to the previous line (64 zeros
first). An entry is written with a single `os.write` on an `O_APPEND` descriptor plus `fsync`,
under `auth.lock` (by the node and the CLI alike), after re-reading the on-disk head.

Detection guarantee: any edit, deletion, insertion or reordering of a line, EXCEPT removal of a
tail suffix or of the whole file (limitation L6), fails `verify_file`. While running, an
on-disk head BELOW the remembered one is truncation: `HeadRegression`, sticky for the lifetime
of this object (D-5; `repair_tail` never clears it, B-5). Entries never carry secrets.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
from collections import deque
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any, Literal

from blockchain_core import canonicalize, sha256_hex
from node.accounts.fileio import open_append_fd
from node.accounts.model import InvalidUsernameError, normalize_username

log = logging.getLogger(__name__)

GENESIS_PREV_HASH = "0" * 64
READ_CHUNK = 64 * 1024
TAIL_WINDOW = 64 * 1024  # an entry is far below this; the head is found in the last window
FIELDS = (
  "seq",
  "ts",
  "event",
  "request_id",
  "account_id",
  "username",
  "role",
  "cli_user",
  "target_account_id",
  "document_hash",
  "removed_bytes",
  "outcome",
  "status",
  "error_code",
  "source_ip",
  "prev_hash",
  "entry_hash",
)
OUTCOMES = frozenset({"success", "failure", "denied", "requested", "accepted", "rejected", "error"})


class Event(StrEnum):
  LOGIN_SUCCESS = "login_success"
  LOGIN_FAILURE = "login_failure"
  LOGIN_LOCKOUT = "login_lockout"
  LOGOUT = "logout"
  PASSWORD_CHANGED = "password_changed"
  ISSUE_REQUESTED = "issue_requested"
  ISSUE_RESULT = "issue_result"
  AUTHZ_DENIED = "authz_denied"
  ACCOUNT_CREATED = "account_created"
  ACCOUNT_DISABLED = "account_disabled"
  ACCOUNT_ENABLED = "account_enabled"
  PASSWORD_RESET = "password_reset"
  AUDIT_TAIL_REPAIRED = "audit_tail_repaired"


class AuditError(Exception):
  """Base of every audit-log failure; the API maps it to `503 audit_unavailable`."""


class _LineError(AuditError):
  def __init__(self, line_no: int, message: str) -> None:
    super().__init__(f"audit.log line {line_no}: {message}")
    self.line_no = line_no


class TornTail(_LineError):
  """The file ends with a fragment without `\\n` (a torn write); `audit-repair` cuts it."""


class InvalidLastLine(_LineError):
  """The last complete line is not a valid entry: tampering, never repaired automatically."""


class TamperedLine(_LineError):
  """`repair_tail` refuses: a complete line is invalid (evidence, archive the file)."""


class HeadRegression(AuditError):
  """The on-disk head `seq` is below the remembered one: truncation while running (D-5)."""


class ShortWrite(AuditError, OSError):
  """`os.write` wrote fewer bytes than the line; the file now ends with a fragment."""


class MarkerMissing(AuditError):
  """`repair_tail` cut the fragment but could not append its `audit_tail_repaired` marker."""

  def __init__(self, removed_bytes: int) -> None:
    super().__init__(f"fragment of {removed_bytes} bytes removed, marker missing")
    self.removed_bytes = removed_bytes


@dataclass(frozen=True, slots=True)
class VerifyResult:
  ok: bool
  line_no: int  # last good line when ok, else the first bad line
  reason: str = ""
  head_hash: str = GENESIS_PREV_HASH  # `entry_hash` of the last good line
  fragment: int = 0  # torn tail only: bytes after the last newline


@dataclass(frozen=True, slots=True)
class OpenCheck:
  state: Literal["ok", "torn_tail", "invalid_last_line"]
  head_seq: int = 0
  line_no: int = 0


@dataclass(frozen=True, slots=True)
class Page:
  entries: list[dict[str, Any]]
  total: int


def outcome_for_status(status: int) -> str:
  """D-3: the `issue_result` outcome of a final HTTP status."""
  if 200 <= status < 300:
    return "accepted"
  if 400 <= status < 500:
    return "rejected"
  if 500 <= status < 600:
    return "error"
  raise ValueError(f"not a final status: {status}")


def make_entry(
  *,
  event: Event,
  ts: int,
  outcome: str,
  request_id: str | None = None,
  account_id: str | None = None,
  username: str | None = None,
  role: str | None = None,
  cli_user: str | None = None,
  target_account_id: str | None = None,
  document_hash: str | None = None,
  removed_bytes: int | None = None,
  status: int | None = None,
  error_code: str | None = None,
  source_ip: str | None = None,
) -> dict[str, Any]:
  """The entry without `seq`/`prev_hash`/`entry_hash`. Deliberately has no parameter that
  could carry a password, token or hash (FR-15.4)."""
  if event not in set(Event):
    raise ValueError("unknown audit event")
  if outcome not in OUTCOMES:
    raise ValueError("unknown audit outcome")
  if event is Event.LOGIN_FAILURE and username is not None:
    try:  # a password typed into the username field must never be stored
      username = normalize_username(username)
    except InvalidUsernameError:
      username = None
  return {
    "ts": ts,
    "event": Event(event).value,
    "request_id": request_id,
    "account_id": account_id,
    "username": username,
    "role": role,
    "cli_user": cli_user,
    "target_account_id": target_account_id,
    "document_hash": document_hash,
    "removed_bytes": removed_bytes,
    "outcome": outcome,
    "status": status,
    "error_code": error_code,
    "source_ip": source_ip,
  }


def _hash_of(entry: dict[str, Any]) -> str:
  body = {k: v for k, v in entry.items() if k != "entry_hash"}
  return sha256_hex(canonicalize(body))


def _check_line(raw: bytes) -> tuple[dict[str, Any] | None, str]:
  """Parse one line (without `\\n`) and check it on its own: shape, canonical bytes, hash."""
  try:
    entry = json.loads(raw)
  except (UnicodeDecodeError, ValueError):
    return None, "not canonical"
  if not isinstance(entry, dict) or set(entry) != set(FIELDS):
    return None, "not canonical"
  try:
    if canonicalize(entry) != raw:
      return None, "not canonical"
  except Exception:  # canonicalize rejects e.g. floats: still "not canonical"
    return None, "not canonical"
  if not isinstance(entry["seq"], int) or entry["seq"] < 1:
    return None, "not canonical"
  if entry["entry_hash"] != _hash_of(entry):
    return None, "entry_hash mismatch"
  return entry, ""


def _iter_lines(path: Path) -> Iterator[bytes]:
  """Stream the file line by line (keeping `\\n`); never loads it whole."""
  with open(path, "rb", buffering=READ_CHUNK) as handle:
    yield from handle


def verify_file(path: Path) -> VerifyResult:
  """Verify the whole chain; reasons are stable substrings for the CLI and tests."""
  expected_seq, prev, line_no = 1, GENESIS_PREV_HASH, 0
  try:
    lines = _iter_lines(Path(path))
    for raw in lines:
      line_no += 1
      if not raw.endswith(b"\n"):
        return VerifyResult(False, line_no, "torn tail", prev, len(raw))
      entry, reason = _check_line(raw[:-1])
      if entry is None:
        return VerifyResult(False, line_no, reason, prev)
      if entry["seq"] != expected_seq:
        return VerifyResult(False, line_no, "seq gap", prev)
      if entry["prev_hash"] != prev:
        return VerifyResult(False, line_no, "prev_hash mismatch", prev)
      expected_seq, prev = expected_seq + 1, entry["entry_hash"]
  except FileNotFoundError:
    return VerifyResult(True, 0)
  return VerifyResult(True, line_no, "", prev)


@dataclass(frozen=True, slots=True)
class _Tail:
  seq: int  # 0 = empty log
  entry_hash: str
  last_line_no: int  # number of complete lines
  fragment: int  # bytes after the last "\n"
  last_valid: bool


def _count_newlines(path: Path) -> int:
  count = 0
  with open(path, "rb") as handle:
    while chunk := handle.read(READ_CHUNK):
      count += chunk.count(b"\n")
  return count


def _read_tail(path: Path) -> _Tail:
  try:
    size = path.stat().st_size
  except FileNotFoundError:
    return _Tail(0, GENESIS_PREV_HASH, 0, 0, True)
  with open(path, "rb") as handle:
    handle.seek(max(0, size - TAIL_WINDOW))
    window = handle.read()
  cut = window.rfind(b"\n")
  fragment = len(window) - cut - 1 if cut >= 0 else len(window)
  complete = window[: cut + 1] if cut >= 0 else b""
  lines = complete.splitlines()
  if not lines:  # no complete line in the window (only possible for a tiny log)
    return _Tail(0, GENESIS_PREV_HASH, 0, fragment, True)
  entry, _ = _check_line(lines[-1])
  if entry is None:
    return _Tail(-1, "", _count_newlines(path), fragment, False)
  return _Tail(entry["seq"], entry["entry_hash"], entry["seq"], fragment, True)


class AuditLog:
  """One `audit.log`. `lock` builds a fresh `auth.lock` context (not re-entrant: callers that
  already hold it, such as the store's atomic state change, use `append_locked`)."""

  def __init__(
    self,
    path: Path,
    lock: Callable[[], contextlib.AbstractContextManager[object]],
    wall_ms: Callable[[], int],
  ) -> None:
    self.path = Path(path)
    self._lock = lock
    self._wall_ms = wall_ms
    self._remembered: int | None = None
    self.regressed = False

  def open_check(self) -> OpenCheck:
    """Boot check of the last entry; remembers the head for the regression check."""
    with self._lock():
      tail = _read_tail(self.path)
    if not tail.last_valid:
      return OpenCheck("invalid_last_line", line_no=tail.last_line_no)
    self._remembered = tail.seq
    if tail.fragment:
      return OpenCheck("torn_tail", tail.seq, tail.last_line_no + 1)
    return OpenCheck("ok", tail.seq)

  def append(self, fields: dict[str, Any]) -> dict[str, Any]:
    with self._lock():
      return self.append_locked(fields)

  def append_locked(self, fields: dict[str, Any]) -> dict[str, Any]:
    """Append one entry; the caller holds `auth.lock`."""
    if self.regressed:
      raise HeadRegression("audit head regressed earlier in this process")
    tail = _read_tail(self.path)
    if tail.last_valid and self._remembered is not None and tail.seq < self._remembered:
      self.regressed = True
      log.error(
        "audit.log head seq %d is below %d: suspected truncation", tail.seq, self._remembered
      )
      raise HeadRegression("audit head regressed: suspected truncation")
    return self._write(tail, fields)

  def _write(self, tail: _Tail, fields: dict[str, Any]) -> dict[str, Any]:
    if not tail.last_valid:
      raise InvalidLastLine(tail.last_line_no, "invalid entry")
    if tail.fragment:
      raise TornTail(tail.last_line_no + 1, "unterminated fragment")
    entry = {**fields, "seq": tail.seq + 1, "prev_hash": tail.entry_hash}
    entry["entry_hash"] = _hash_of(entry)
    line = canonicalize(entry) + b"\n"
    fd = open_append_fd(self.path)
    try:
      if os.write(fd, line) != len(line):
        raise ShortWrite("short write to audit.log")
      os.fsync(fd)
    finally:
      os.close(fd)
    self._remembered = max(self._remembered or 0, entry["seq"])
    return entry

  def read_page(
    self,
    *,
    limit: int,
    offset: int,
    event: Event | None = None,
    account_id: str | None = None,
  ) -> Page:
    """Newest first, streaming with a bounded deque; `total` counts the filtered entries.
    A damaged line raises `InvalidLastLine` (mapped to `503 audit_unavailable`)."""
    window: deque[dict[str, Any]] = deque(maxlen=offset + limit)
    total, line_no = 0, 0
    try:
      for raw in _iter_lines(self.path):
        line_no += 1
        if not raw.endswith(b"\n"):
          raise TornTail(line_no, "unterminated fragment")
        entry = json.loads(raw)
        if event is not None and entry.get("event") != event.value:
          continue
        if account_id is not None and account_id not in (
          entry.get("account_id"),
          entry.get("target_account_id"),
        ):
          continue
        total += 1
        window.append(entry)
    except FileNotFoundError:
      return Page([], 0)
    except (UnicodeDecodeError, ValueError) as exc:
      raise InvalidLastLine(line_no, "unreadable entry") from exc
    newest_first = list(reversed(window))
    return Page(newest_first[offset : offset + limit], total)

  def repair_tail(self, cli_user: str) -> int:
    """Cut ONLY an unterminated final fragment and append the `audit_tail_repaired` marker.

    Returns the number of bytes removed (0 = nothing to repair, nothing written). A complete
    invalid line is tampering and is refused with `TamperedLine`."""
    with self._lock():
      tail = _read_tail(self.path)
      if not tail.last_valid:
        raise TamperedLine(tail.last_line_no, "complete invalid line, refusing to repair")
      if not tail.fragment:
        return 0
      checked = verify_file(self.path)  # the WHOLE prefix, under the same lock
      if not checked.ok and checked.reason != "torn tail":
        raise TamperedLine(checked.line_no, f"{checked.reason}, refusing to repair")
      size = self.path.stat().st_size
      with open(self.path, "r+b") as handle:
        handle.truncate(size - tail.fragment)
        handle.flush()
        os.fsync(handle.fileno())
      marker = make_entry(
        event=Event.AUDIT_TAIL_REPAIRED,
        ts=self._wall_ms(),
        cli_user=cli_user,
        removed_bytes=tail.fragment,
        outcome="success",
      )
      try:  # the regression flag is NOT consulted and NOT cleared (B-5)
        self._write(_read_tail(self.path), marker)
      except OSError as exc:
        raise MarkerMissing(tail.fragment) from exc
      return tail.fragment
