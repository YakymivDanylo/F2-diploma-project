"""File primitives of the accounts store (PRD §3b FR-6, FR-17): lock, atomic write, append.

Standard library only. It deliberately does NOT reuse the private lock helper of
`blockchain_core`: the accounts lock needs a bounded wait with an injectable clock (B-9).

Locks use `fcntl.flock` on POSIX. `lockf`/`fcntl` record locks are per process, so a second
lock taken inside the same process would silently succeed and hide a double boot in tests;
`flock` locks belong to the open file description, so a separate `open` contends. On Windows
`msvcrt.locking` locks byte 0 of the handle; a non-blocking attempt is retried in a loop.
The OS releases both kinds of lock when the holder dies.
"""

from __future__ import annotations

import contextlib
import errno
import os
import stat
import sys
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from types import TracebackType
from typing import Literal

if sys.platform == "win32":
  import msvcrt
else:
  import fcntl

STORE_FILES = ("accounts.json", "sessions.json", "audit.log", "auth.lock", "node.lock")
FILE_MODE = 0o600
DIR_MODE = 0o700
LOCK_POLL_S = 0.05

_BINARY = getattr(os, "O_BINARY", 0)
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
# errno values that mean "somebody else holds the lock" (flock: EWOULDBLOCK; msvcrt: EACCES
# or EDEADLOCK depending on the C runtime).
_CONTENDED = frozenset(
  code
  for code in (
    errno.EACCES,
    errno.EAGAIN,
    errno.EWOULDBLOCK,
    getattr(errno, "EDEADLOCK", None),
    getattr(errno, "EDEADLK", None),
  )
  if code is not None
)
_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)

ChangeKey = tuple[int, int, int]


class LockTimeout(Exception):
  """The lock was not acquired within the configured wait."""


class SymlinkRefusedError(OSError):
  """A path of the accounts store is a symbolic link (or a Windows reparse point)."""


class NotRegularFileError(OSError):
  """A store file is not a regular file (FIFO, device) or was swapped while being opened."""


class DurabilityUnknown(OSError):
  """`atomic_write` replaced the file but could not fsync the directory: the NEW bytes are in
  place and visible, only their survival of a power loss is unknown. Callers that pair a write
  with an audit entry must treat the write as committed (e.g. restore the old bytes)."""


def _is_link(st: os.stat_result) -> bool:
  if stat.S_ISLNK(st.st_mode):
    return True
  # Windows junctions and other reparse points are not reported by S_ISLNK.
  return bool(getattr(st, "st_file_attributes", 0) & _REPARSE_POINT)


def _symlink_error(path: Path) -> SymlinkRefusedError:
  return SymlinkRefusedError(
    errno.ELOOP, "symbolic links are refused in the accounts store", str(path)
  )


def refuse_symlink(path: Path) -> None:
  """Raise `SymlinkRefusedError` if `path` is a link; a missing path is accepted."""
  try:
    st = os.lstat(path)
  except FileNotFoundError:
    return
  if _is_link(st):
    raise _symlink_error(path)


def _open_nofollow(path: Path, flags: int) -> int:
  """Open a regular store file without following links.

  POSIX: `O_NOFOLLOW` makes the link check atomic and `O_NONBLOCK` keeps a FIFO planted in
  place of the file from blocking the open (the flag is cleared again afterwards). Everywhere,
  `fstat` of the opened descriptor must be a regular file and, if the path existed before,
  the same file (`st_dev`, `st_ino`) as the pre-open `lstat` (narrows the Windows TOCTOU).
  """
  refuse_symlink(path)
  try:
    before: os.stat_result | None = os.lstat(path)
  except FileNotFoundError:
    before = None
  try:
    fd = os.open(path, flags | _BINARY | _NOFOLLOW | _NONBLOCK, FILE_MODE)
  except OSError as exc:
    if exc.errno == errno.ELOOP:
      raise _symlink_error(path) from exc
    if exc.errno == errno.ENXIO:  # write-open of a FIFO with no reader under O_NONBLOCK
      raise NotRegularFileError(errno.EINVAL, "not a regular file", str(path)) from exc
    raise
  try:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
      raise NotRegularFileError(errno.EINVAL, "not a regular file", str(path))
    if before is not None and (before.st_dev, before.st_ino) != (st.st_dev, st.st_ino):
      raise NotRegularFileError(errno.EINVAL, "file was replaced while opening", str(path))
    if _NONBLOCK:
      os.set_blocking(fd, True)
  except BaseException:
    os.close(fd)
    raise
  return fd


class FileLock:
  """Exclusive OS lock on `path` with a bounded, clock-injectable wait.

  `timeout_s=0` tries exactly once. The lock file is created with mode 0600 and is never
  written; an existing file's mode is left alone so that the permission check can report it.
  """

  def __init__(
    self,
    path: Path,
    timeout_s: float,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
    poll_s: float = LOCK_POLL_S,
  ) -> None:
    if timeout_s < 0:
      raise ValueError("timeout_s must be >= 0")
    if poll_s <= 0:
      raise ValueError("poll_s must be > 0")
    self.path = Path(path)
    self.timeout_s = timeout_s
    self._clock = clock
    self._sleep = sleep
    self._poll_s = poll_s
    self._fd: int | None = None

  @property
  def locked(self) -> bool:
    return self._fd is not None

  def acquire(self) -> None:
    if self._fd is not None:
      raise RuntimeError(f"lock {self.path} is already held by this object")
    fd = _open_nofollow(self.path, os.O_RDWR | os.O_CREAT)
    try:
      deadline = self._clock() + self.timeout_s
      while not _try_lock(fd):
        remaining = deadline - self._clock()
        if remaining <= 0:
          raise LockTimeout(f"timed out after {self.timeout_s:g} s waiting for {self.path}")
        self._sleep(min(self._poll_s, remaining))
    except BaseException:
      os.close(fd)
      raise
    self._fd = fd

  def release(self) -> None:
    fd, self._fd = self._fd, None
    if fd is None:
      return
    try:
      _unlock(fd)
    finally:
      os.close(fd)

  def __enter__(self) -> FileLock:
    self.acquire()
    return self

  def __exit__(
    self,
    exc_type: type[BaseException] | None,
    exc: BaseException | None,
    tb: TracebackType | None,
  ) -> None:
    self.release()


def _try_lock(fd: int) -> bool:
  """One non-blocking attempt; False only when another holder has the lock."""
  try:
    if sys.platform == "win32":
      os.lseek(fd, 0, os.SEEK_SET)
      msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
    else:
      fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
  except OSError as exc:
    if exc.errno in _CONTENDED:
      return False
    raise
  return True


def _unlock(fd: int) -> None:
  if sys.platform == "win32":
    os.lseek(fd, 0, os.SEEK_SET)
    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
  else:
    fcntl.flock(fd, fcntl.LOCK_UN)


def fsync_dir(directory: Path) -> None:
  """Persist a rename in `directory`; skipped on Windows (directories cannot be opened)."""
  if sys.platform == "win32":
    return
  fd = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
  try:
    os.fsync(fd)
  finally:
    os.close(fd)


def atomic_write(path: Path, data: bytes) -> None:
  """Replace `path` with `data`: same-directory temp file, fsync, `os.replace`, dir fsync.

  A crash at any point leaves either the old or the new bytes, never a partial file; a
  failure before the replace removes the temp file and leaves the old bytes. A failure of the
  directory fsync AFTER the replace raises `DurabilityUnknown`: the new bytes are in place.
  The temp file is created 0600.
  """
  path = Path(path)
  refuse_symlink(path)
  directory = path.parent
  fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=directory)
  try:
    with os.fdopen(fd, "wb") as handle:
      handle.write(data)
      handle.flush()
      os.fsync(handle.fileno())
    os.replace(tmp_name, path)
  except BaseException:
    with contextlib.suppress(OSError):
      os.unlink(tmp_name)
    raise
  try:
    fsync_dir(directory)
  except OSError as exc:
    raise DurabilityUnknown(exc.errno, "replaced, directory fsync failed", str(path)) from exc


def read_bytes_nofollow(path: Path) -> bytes | None:
  """Read a whole small store file (`accounts.json`, `sessions.json`) without following links;
  None when it does not exist."""
  try:
    fd = _open_nofollow(Path(path), os.O_RDONLY)
  except FileNotFoundError:
    return None
  with os.fdopen(fd, "rb") as handle:
    return handle.read()


def open_append_fd(path: Path) -> int:
  """Open `path` for appending (`O_APPEND | O_CREAT`, mode 0600 on creation); the caller closes."""
  return _open_nofollow(Path(path), os.O_WRONLY | os.O_APPEND | os.O_CREAT)


def ensure_dir_0700(directory: Path) -> None:
  """Create a missing directory with mode 0700; an existing one is checked, never chmod-ed."""
  directory = Path(directory)
  refuse_symlink(directory)
  try:
    os.mkdir(directory, DIR_MODE)
  except FileExistsError:
    if not stat.S_ISDIR(os.lstat(directory).st_mode):
      raise NotADirectoryError(errno.ENOTDIR, "not a directory", str(directory)) from None


@dataclass(frozen=True, slots=True)
class PermissionReport:
  status: Literal["ok", "insecure", "unchecked"]
  problems: tuple[str, ...] = ()


def _mode_problem(path: Path, expect_dir: bool) -> str | None:
  try:
    st = os.lstat(path)
  except FileNotFoundError:
    return None
  except PermissionError:  # a directory without search permission (e.g. mode 0000)
    return f"{path} cannot be inspected; fix with: chmod {DIR_MODE:o} {path.parent}"
  if _is_link(st):
    return f"{path} is a symlink; symbolic links are refused in the accounts store"
  wanted = DIR_MODE if expect_dir else FILE_MODE
  kind_ok = stat.S_ISDIR(st.st_mode) if expect_dir else stat.S_ISREG(st.st_mode)
  if not kind_ok:
    kind = "directory" if expect_dir else "regular file"
    return f"{path} is not a {kind}"
  if sys.platform != "win32" and st.st_uid != os.geteuid():
    return f"{path} is owned by uid {st.st_uid}, not by the node user (uid {os.geteuid()})"
  mode = stat.S_IMODE(st.st_mode)
  if mode & 0o077:
    return f"{path} has mode {mode:04o} (group/other access); fix with: chmod {wanted:o} {path}"
  return None


def check_permissions(directory: Path, files: tuple[str, ...] = STORE_FILES) -> PermissionReport:
  """POSIX: the directory must be 0700-like and each existing file 0600-like, none a symlink,
  all owned by the effective uid of the process (like OpenSSH `StrictModes`).

  "Like" means no group/other bits (a stricter mode such as 0400 passes). Missing files are
  not a problem here. On Windows POSIX modes do not apply and the result is `unchecked`.
  """
  if sys.platform == "win32":
    return PermissionReport("unchecked")
  directory = Path(directory)
  problems = [_mode_problem(directory, expect_dir=True)]
  problems.extend(_mode_problem(directory / name, expect_dir=False) for name in files)
  found = tuple(p for p in problems if p is not None)
  return PermissionReport("insecure" if found else "ok", found)


def change_key(path: Path) -> ChangeKey:
  """`(st_ino, st_mtime_ns, st_size)` without following links; `os.replace` changes `st_ino`."""
  path = Path(path)
  st = os.lstat(path)
  if _is_link(st):
    raise _symlink_error(path)
  return (st.st_ino, st.st_mtime_ns, st.st_size)
