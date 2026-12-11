"""Slice 3b-1: lock, atomic write, append, permission and symlink primitives (PRD §3b FR-6)."""

from __future__ import annotations

import os
import stat
import subprocess
import sys
import threading
from pathlib import Path
from typing import IO

import pytest

from node.accounts import fileio
from node.accounts.fileio import (
  STORE_FILES,
  DurabilityUnknown,
  FileLock,
  LockTimeout,
  NotRegularFileError,
  SymlinkRefusedError,
  atomic_write,
  change_key,
  check_permissions,
  ensure_dir_0700,
  fsync_dir,
  open_append_fd,
  refuse_symlink,
)

POSIX = pytest.mark.skipif(sys.platform == "win32", reason="POSIX modes and symlinks")
WIN = pytest.mark.skipif(sys.platform != "win32", reason="msvcrt lock loop")
SRC = Path(__file__).resolve().parents[2] / "src"


class FakeClock:
  """Monotonic clock whose `sleep` advances time instead of blocking."""

  def __init__(self) -> None:
    self.now = 1000.0
    self.sleeps: list[float] = []

  def clock(self) -> float:
    return self.now

  def sleep(self, seconds: float) -> None:
    self.sleeps.append(seconds)
    self.now += seconds


def _mode(path: Path) -> int:
  return stat.S_IMODE(os.lstat(path).st_mode)


# ------------------------------------------------------------------ FileLock


def test_store_files_are_the_five_fr6_files() -> None:
  assert STORE_FILES == ("accounts.json", "sessions.json", "audit.log", "auth.lock", "node.lock")


def test_lock_acquire_and_release(tmp_path: Path) -> None:
  path = tmp_path / "auth.lock"
  lock = FileLock(path, timeout_s=2.0)
  with lock:
    assert lock.locked
    assert path.exists()
  assert not lock.locked
  # Re-acquirable after release.
  with FileLock(path, timeout_s=2.0):
    pass
  assert path.stat().st_size == 0


def test_second_lock_in_same_process_times_out_under_a_fake_clock(tmp_path: Path) -> None:
  path = tmp_path / "auth.lock"
  fake = FakeClock()
  with FileLock(path, timeout_s=2.0):
    contender = FileLock(path, timeout_s=2.0, clock=fake.clock, sleep=fake.sleep)
    with pytest.raises(LockTimeout) as info:
      contender.acquire()
  assert not contender.locked
  assert fake.sleeps, "the loop must wait through the injected sleep"
  assert sum(fake.sleeps) >= 2.0
  assert sum(fake.sleeps) < 2.0 + 0.5
  assert "auth.lock" in str(info.value)


def test_lock_is_acquired_once_the_holder_releases_during_the_wait(tmp_path: Path) -> None:
  path = tmp_path / "auth.lock"
  holder = FileLock(path, timeout_s=2.0)
  holder.acquire()
  fake = FakeClock()

  def sleep_then_release(seconds: float) -> None:
    fake.sleep(seconds)
    if holder.locked and len(fake.sleeps) == 3:
      holder.release()

  contender = FileLock(path, timeout_s=2.0, clock=fake.clock, sleep=sleep_then_release)
  contender.acquire()
  try:
    assert contender.locked
    assert len(fake.sleeps) == 3
  finally:
    contender.release()


def test_zero_timeout_tries_exactly_once(tmp_path: Path) -> None:
  path = tmp_path / "auth.lock"
  fake = FakeClock()
  with FileLock(path, timeout_s=2.0), pytest.raises(LockTimeout):
    FileLock(path, timeout_s=0.0, clock=fake.clock, sleep=fake.sleep).acquire()
  assert fake.sleeps == []


def test_negative_timeout_is_rejected(tmp_path: Path) -> None:
  with pytest.raises(ValueError):
    FileLock(tmp_path / "auth.lock", timeout_s=-1.0)


def test_double_acquire_on_the_same_object_is_an_error(tmp_path: Path) -> None:
  lock = FileLock(tmp_path / "auth.lock", timeout_s=1.0)
  with lock, pytest.raises(RuntimeError):
    lock.acquire()


def test_release_without_acquire_is_a_no_op(tmp_path: Path) -> None:
  FileLock(tmp_path / "auth.lock", timeout_s=1.0).release()


def _readline_within(stream: IO[str], timeout_s: float) -> str:
  """`readline` that fails the test instead of hanging the suite."""
  result: list[str] = []
  reader = threading.Thread(target=lambda: result.append(stream.readline()), daemon=True)
  reader.start()
  reader.join(timeout_s)
  assert result, f"child printed nothing within {timeout_s} s"
  return result[0]


_HOLDER = """
import sys, time
from pathlib import Path
from node.accounts.fileio import FileLock
lock = FileLock(Path(sys.argv[1]), timeout_s=5.0)
lock.acquire()
print("locked", flush=True)
time.sleep(120)
"""


def test_crashed_holder_releases_the_lock(tmp_path: Path) -> None:
  path = tmp_path / "auth.lock"
  env = dict(os.environ, PYTHONPATH=str(SRC))
  child = subprocess.Popen(
    [sys.executable, "-c", _HOLDER, str(path)],
    stdout=subprocess.PIPE,
    text=True,
    env=env,
  )
  try:
    assert child.stdout is not None
    assert _readline_within(child.stdout, 30).strip() == "locked"
    fake = FakeClock()
    with pytest.raises(LockTimeout):
      FileLock(path, timeout_s=1.0, clock=fake.clock, sleep=fake.sleep).acquire()
    child.kill()  # SIGKILL on POSIX, TerminateProcess on Windows: no cleanup runs
    child.wait(timeout=30)
    lock = FileLock(path, timeout_s=10.0)
    lock.acquire()  # real clock: the OS must have released the dead holder's lock
    assert lock.locked
    lock.release()
  finally:
    if child.poll() is None:
      child.kill()
      child.wait(timeout=30)
    if child.stdout is not None:
      child.stdout.close()


@WIN
def test_windows_lock_loop_uses_msvcrt_and_times_out(tmp_path: Path) -> None:
  import msvcrt

  path = tmp_path / "auth.lock"
  calls: list[int] = []
  real_locking = msvcrt.locking

  def spy(fd: int, mode: int, nbytes: int) -> None:
    calls.append(mode)
    real_locking(fd, mode, nbytes)

  fake = FakeClock()
  with FileLock(path, timeout_s=2.0):
    original = msvcrt.locking
    msvcrt.locking = spy
    try:
      with pytest.raises(LockTimeout):
        FileLock(path, timeout_s=2.0, clock=fake.clock, sleep=fake.sleep).acquire()
    finally:
      msvcrt.locking = original
  assert calls, "the Windows path must go through msvcrt.locking"
  assert set(calls) == {msvcrt.LK_NBLCK}, "non-blocking attempts only"
  assert len(calls) >= 2, "the lock is retried in a loop"
  # Release unlocks the same byte range, so a new holder gets it immediately.
  with FileLock(path, timeout_s=0.0):
    pass


@POSIX
def test_posix_lock_uses_flock_not_lockf(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
  import fcntl

  used: list[str] = []
  real_flock = fcntl.flock

  def spy_flock(fd: int, op: int) -> None:
    used.append("flock")
    real_flock(fd, op)

  def fail_lockf(*_args: object) -> None:
    raise AssertionError("lockf is per-process and must not be used")

  monkeypatch.setattr(fcntl, "flock", spy_flock)
  monkeypatch.setattr(fcntl, "lockf", fail_lockf)
  with FileLock(tmp_path / "auth.lock", timeout_s=1.0):
    pass
  assert "flock" in used


@POSIX
def test_lock_file_is_created_0600(tmp_path: Path) -> None:
  path = tmp_path / "node.lock"
  with FileLock(path, timeout_s=1.0):
    assert _mode(path) == 0o600


@POSIX
def test_lock_refuses_a_symlink(tmp_path: Path) -> None:
  target = tmp_path / "elsewhere"
  target.write_bytes(b"")
  link = tmp_path / "auth.lock"
  link.symlink_to(target)
  with pytest.raises(SymlinkRefusedError):
    FileLock(link, timeout_s=1.0).acquire()


# ------------------------------------------------------------------ atomic_write


def test_atomic_write_creates_and_replaces(tmp_path: Path) -> None:
  path = tmp_path / "accounts.json"
  atomic_write(path, b"old")
  assert path.read_bytes() == b"old"
  atomic_write(path, b"new-content")
  assert path.read_bytes() == b"new-content"
  assert sorted(p.name for p in tmp_path.iterdir()) == ["accounts.json"]


def test_atomic_write_fault_before_replace_keeps_old_bytes(
  tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
  path = tmp_path / "accounts.json"
  atomic_write(path, b'{"format_version": 1, "accounts": []}')

  def boom(_src: object, _dst: object) -> None:
    raise OSError("simulated crash before os.replace")

  monkeypatch.setattr(fileio.os, "replace", boom)
  with pytest.raises(OSError, match="simulated crash"):
    atomic_write(path, b'{"format_version": 1, "accounts": [1, 2, 3]}')
  monkeypatch.undo()
  assert path.read_bytes() == b'{"format_version": 1, "accounts": []}'
  assert sorted(p.name for p in tmp_path.iterdir()) == ["accounts.json"], "temp file removed"


def test_atomic_write_fault_on_first_write_leaves_no_file(
  tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
  path = tmp_path / "accounts.json"

  def boom(_src: object, _dst: object) -> None:
    raise OSError("simulated crash before os.replace")

  monkeypatch.setattr(fileio.os, "replace", boom)
  with pytest.raises(OSError):
    atomic_write(path, b"data")
  monkeypatch.undo()
  assert list(tmp_path.iterdir()) == []


def test_atomic_write_fsyncs_file_then_directory(
  tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
  """Traceability: TC-AC-1.34."""
  events: list[str] = []
  real_fsync = fileio.os.fsync
  real_replace = fileio.os.replace

  def spy_fsync(fd: int) -> None:
    events.append("fsync")
    real_fsync(fd)

  def spy_replace(src: str | os.PathLike[str], dst: str | os.PathLike[str]) -> None:
    events.append("replace")
    real_replace(src, dst)

  def spy_dir(directory: Path) -> None:
    events.append("fsync_dir")

  monkeypatch.setattr(fileio.os, "fsync", spy_fsync)
  monkeypatch.setattr(fileio.os, "replace", spy_replace)
  monkeypatch.setattr(fileio, "fsync_dir", spy_dir)
  atomic_write(tmp_path / "accounts.json", b"x")
  assert events == ["fsync", "replace", "fsync_dir"]


def test_atomic_write_dir_fsync_failure_after_replace_reports_durability_unknown(
  tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
  """Security review M-5: the replace already happened, so callers must not assume the
  old bytes are still in place."""
  path = tmp_path / "accounts.json"
  path.write_bytes(b"old")

  def failing_dir_fsync(directory: Path) -> None:
    raise OSError(5, "EIO")

  monkeypatch.setattr(fileio, "fsync_dir", failing_dir_fsync)
  with pytest.raises(DurabilityUnknown):
    atomic_write(path, b"new")
  assert path.read_bytes() == b"new"
  assert isinstance(DurabilityUnknown(5, "x"), OSError)


@POSIX
def test_append_open_refuses_a_fifo_without_blocking(tmp_path: Path) -> None:
  path = tmp_path / "audit.log"
  os.mkfifo(path, 0o600)
  with pytest.raises(NotRegularFileError):
    open_append_fd(path)  # would block forever without O_NONBLOCK (no reader)


@POSIX
def test_lock_open_refuses_a_fifo(tmp_path: Path) -> None:
  path = tmp_path / "auth.lock"
  os.mkfifo(path, 0o600)
  with pytest.raises(NotRegularFileError):
    FileLock(path, timeout_s=0.0).acquire()


@POSIX
def test_append_fd_is_blocking_after_open(tmp_path: Path) -> None:
  fd = open_append_fd(tmp_path / "audit.log")
  try:
    assert os.get_blocking(fd)
  finally:
    os.close(fd)


@POSIX
def test_permission_check_reports_a_foreign_owner(
  tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
  store = tmp_path / "accounts"
  ensure_dir_0700(store)
  (store / "accounts.json").write_bytes(b"{}")
  os.chmod(store / "accounts.json", 0o600)
  real = os.geteuid()
  monkeypatch.setattr(fileio.os, "geteuid", lambda: real + 1)
  report = check_permissions(store)
  assert report.status == "insecure"
  assert any("owned by uid" in p for p in report.problems)


def test_fsync_dir_runs_on_every_platform(tmp_path: Path) -> None:
  fsync_dir(tmp_path)  # no-op on Windows, real directory fsync on POSIX


@POSIX
def test_atomic_write_creates_0600(tmp_path: Path) -> None:
  path = tmp_path / "accounts.json"
  atomic_write(path, b"x")
  assert _mode(path) == 0o600


@POSIX
def test_atomic_write_refuses_a_symlink(tmp_path: Path) -> None:
  target = tmp_path / "victim"
  target.write_bytes(b"keep")
  link = tmp_path / "accounts.json"
  link.symlink_to(target)
  with pytest.raises(SymlinkRefusedError):
    atomic_write(link, b"x")
  assert target.read_bytes() == b"keep"
  assert link.is_symlink()


# ------------------------------------------------------------------ append fd


def test_open_append_fd_appends(tmp_path: Path) -> None:
  path = tmp_path / "audit.log"
  for line in (b"one\n", b"two\n"):
    fd = open_append_fd(path)
    try:
      os.write(fd, line)
    finally:
      os.close(fd)
  assert path.read_bytes() == b"one\ntwo\n"


def test_open_append_fd_writes_at_end_after_seek(tmp_path: Path) -> None:
  """Traceability: TC-AC-11.2."""
  path = tmp_path / "audit.log"
  path.write_bytes(b"head\n")
  fd = open_append_fd(path)
  try:
    os.lseek(fd, 0, os.SEEK_SET)
    os.write(fd, b"tail\n")
  finally:
    os.close(fd)
  assert path.read_bytes() == b"head\ntail\n"


@POSIX
def test_open_append_fd_creates_0600(tmp_path: Path) -> None:
  path = tmp_path / "audit.log"
  os.close(open_append_fd(path))
  assert _mode(path) == 0o600


@POSIX
def test_open_append_fd_refuses_a_symlink(tmp_path: Path) -> None:
  target = tmp_path / "victim"
  target.write_bytes(b"")
  link = tmp_path / "audit.log"
  link.symlink_to(target)
  with pytest.raises(SymlinkRefusedError):
    open_append_fd(link)
  assert target.read_bytes() == b""


# ------------------------------------------------------------------ directory


def test_ensure_dir_creates_a_missing_directory(tmp_path: Path) -> None:
  directory = tmp_path / "accounts"
  ensure_dir_0700(directory)
  assert directory.is_dir()
  ensure_dir_0700(directory)  # idempotent


def test_ensure_dir_rejects_a_regular_file(tmp_path: Path) -> None:
  path = tmp_path / "accounts"
  path.write_bytes(b"")
  with pytest.raises(NotADirectoryError):
    ensure_dir_0700(path)


@POSIX
def test_ensure_dir_creates_0700(tmp_path: Path) -> None:
  directory = tmp_path / "accounts"
  ensure_dir_0700(directory)
  assert _mode(directory) == 0o700


@POSIX
def test_ensure_dir_does_not_silently_repair_an_existing_mode(tmp_path: Path) -> None:
  directory = tmp_path / "accounts"
  directory.mkdir()
  directory.chmod(0o755)
  ensure_dir_0700(directory)
  assert _mode(directory) == 0o755, "the permission check, not ensure_dir, reports it"


@POSIX
def test_ensure_dir_refuses_a_symlink(tmp_path: Path) -> None:
  real = tmp_path / "real"
  real.mkdir(mode=0o700)
  link = tmp_path / "accounts"
  link.symlink_to(real, target_is_directory=True)
  with pytest.raises(SymlinkRefusedError):
    ensure_dir_0700(link)


# ------------------------------------------------------------------ refuse_symlink


def test_refuse_symlink_accepts_missing_and_regular_paths(tmp_path: Path) -> None:
  refuse_symlink(tmp_path / "missing")
  regular = tmp_path / "accounts.json"
  regular.write_bytes(b"")
  refuse_symlink(regular)
  refuse_symlink(tmp_path)


@POSIX
def test_refuse_symlink_rejects_dangling_and_live_links(tmp_path: Path) -> None:
  live_target = tmp_path / "target"
  live_target.write_bytes(b"")
  live = tmp_path / "live"
  live.symlink_to(live_target)
  dangling = tmp_path / "dangling"
  dangling.symlink_to(tmp_path / "nowhere")
  for link in (live, dangling):
    with pytest.raises(SymlinkRefusedError) as info:
      refuse_symlink(link)
    assert str(link) in str(info.value)


# ------------------------------------------------------------------ permission check


def _populate(directory: Path) -> None:
  ensure_dir_0700(directory)
  for name in STORE_FILES:
    os.close(open_append_fd(directory / name))


@WIN
def test_permission_check_is_unchecked_on_windows(tmp_path: Path) -> None:
  directory = tmp_path / "accounts"
  _populate(directory)
  report = check_permissions(directory, STORE_FILES)
  assert report.status == "unchecked"
  assert report.problems == ()


@POSIX
def test_permission_check_passes_for_0700_and_0600(tmp_path: Path) -> None:
  directory = tmp_path / "accounts"
  _populate(directory)
  report = check_permissions(directory, STORE_FILES)
  assert report.status == "ok"
  assert report.problems == ()


@POSIX
def test_permission_check_skips_missing_files(tmp_path: Path) -> None:
  directory = tmp_path / "accounts"
  ensure_dir_0700(directory)
  assert check_permissions(directory, STORE_FILES).status == "ok"


@POSIX
@pytest.mark.parametrize(
  ("name", "mode"),
  [
    (None, 0o755),
    ("accounts.json", 0o644),
    ("sessions.json", 0o640),
    ("audit.log", 0o666),
    ("auth.lock", 0o644),
    ("node.lock", 0o644),
  ],
)
def test_permission_check_flags_group_or_other_access(
  tmp_path: Path, name: str | None, mode: int
) -> None:
  directory = tmp_path / "accounts"
  _populate(directory)
  target = directory if name is None else directory / name
  target.chmod(mode)
  report = check_permissions(directory, STORE_FILES)
  assert report.status == "insecure"
  assert len(report.problems) == 1
  assert str(target) in report.problems[0]
  assert "chmod" in report.problems[0]


@POSIX
def test_permission_check_accepts_stricter_modes(tmp_path: Path) -> None:
  directory = tmp_path / "accounts"
  _populate(directory)
  (directory / "accounts.json").chmod(0o400)
  assert check_permissions(directory, STORE_FILES).status == "ok"


@POSIX
@pytest.mark.parametrize("name", [None, *STORE_FILES])
def test_permission_check_flags_symlinks(tmp_path: Path, name: str | None) -> None:
  if name is None:
    real = tmp_path / "real"
    _populate(real)
    directory = tmp_path / "accounts"
    directory.symlink_to(real, target_is_directory=True)
    flagged = directory
  else:
    directory = tmp_path / "accounts"
    _populate(directory)
    target = tmp_path / "outside"
    target.write_bytes(b"")
    target.chmod(0o600)
    flagged = directory / name
    flagged.unlink()
    flagged.symlink_to(target)
  report = check_permissions(directory, STORE_FILES)
  assert report.status == "insecure"
  assert any(str(flagged) in p and "symlink" in p for p in report.problems)


@POSIX
def test_permission_check_flags_a_non_regular_file(tmp_path: Path) -> None:
  directory = tmp_path / "accounts"
  ensure_dir_0700(directory)
  (directory / "accounts.json").mkdir(mode=0o700)
  report = check_permissions(directory, STORE_FILES)
  assert report.status == "insecure"


# ------------------------------------------------------------------ change key


def test_change_key_is_ino_mtime_size(tmp_path: Path) -> None:
  path = tmp_path / "accounts.json"
  atomic_write(path, b"abc")
  st = os.lstat(path)
  assert change_key(path) == (st.st_ino, st.st_mtime_ns, st.st_size)


def test_change_key_differs_after_replace_with_equal_mtime_and_size(tmp_path: Path) -> None:
  path = tmp_path / "accounts.json"
  atomic_write(path, b'{"v": "aaaa"}')
  before = os.lstat(path)
  key_before = change_key(path)
  atomic_write(path, b'{"v": "bbbb"}')  # same size, different content
  os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
  after = os.lstat(path)
  assert after.st_mtime_ns == before.st_mtime_ns
  assert after.st_size == before.st_size
  assert change_key(path) != key_before, "os.replace gives a new inode / file id"


def test_change_key_of_a_missing_file_raises(tmp_path: Path) -> None:
  with pytest.raises(FileNotFoundError):
    change_key(tmp_path / "missing")


@POSIX
def test_change_key_does_not_follow_symlinks(tmp_path: Path) -> None:
  target = tmp_path / "target"
  target.write_bytes(b"abc")
  link = tmp_path / "accounts.json"
  link.symlink_to(target)
  with pytest.raises(SymlinkRefusedError):
    change_key(link)
