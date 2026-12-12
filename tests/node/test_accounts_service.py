"""Slice 3b-7: `AccountService` boot, degraded mode, re-evaluation, node wiring (PRD §3b FR-6,
FR-11, FR-17, FR-22; TC-AC-4.x, 20.x, 24.x, 14.15)."""

from __future__ import annotations

import asyncio
import io
import json
import logging
import os
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from argon2 import PasswordHasher
from fastapi.testclient import TestClient
from node_helpers import NodeEnv

from node.accounts import (
  AccountService,
  AuditUnavailable,
  NodeLockTaken,
  StoreUnavailable,
  Unauthenticated,
  cli,
)
from node.accounts.audit import Event, make_entry
from node.accounts.fileio import FileLock
from node.config import AuthConfig, load_config
from node.context import BootError, build_node_context
from node.main import create_app

FAST = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)
POSIX = pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
SRC = Path(__file__).resolve().parents[2] / "src"
T0 = 1_800_000_000_000


class Wall:
  def __init__(self) -> None:
    self.now = T0

  def __call__(self) -> int:
    return self.now


@pytest.fixture
def wall() -> Wall:
  return Wall()


@pytest.fixture
def services() -> Iterator[list[AccountService]]:
  opened: list[AccountService] = []
  yield opened
  for service in opened:
    service.close()


def _open(
  directory: Path, wall: Wall, opened: list[AccountService], **kwargs: Any
) -> AccountService:
  service = AccountService.open(directory, AuthConfig(), wall_ms=wall, **kwargs)
  opened.append(service)
  return service


def _cli(directory: Path, *argv: str, stdin: bytes = b"") -> int:
  return cli.main(
    ["--accounts-dir", str(directory), *argv],
    stdin=io.BytesIO(stdin),
    stdout=io.StringIO(),
    stderr=io.StringIO(),
    env={},
    hasher=FAST,
    cli_user=lambda: "tester",
    platform="linux",
  )


def _create(directory: Path, username: str, role: str = "issuer") -> None:
  args = ("create", "--role", role, "--username", username, "--password-stdin")
  assert _cli(directory, *args, stdin=b"a-long-enough-password\n") == 0


def _account_id(directory: Path, username: str) -> str:
  data = json.loads((directory / "accounts.json").read_bytes())
  return next(a["account_id"] for a in data["accounts"] if a["username"] == username)


def _login(service: AccountService, username: str) -> str:
  """A session as the login of Slice 3b-8 will create it (token handed out once)."""
  return service.sessions.issue(_account_id(service.directory, username)).token


def auth(service: AccountService, token: str) -> Any:
  return asyncio.run(service.authenticate(token))


# --- boot ---


def test_fresh_boot_creates_the_directory_and_holds_node_lock_tc_ac_4_8(
  tmp_path: Path, wall: Wall, services: list[AccountService], caplog: pytest.LogCaptureFixture
) -> None:
  """Traceability: TC-AC-4.1, TC-AC-24.2."""
  directory = tmp_path / "missing" / "accounts"
  (tmp_path / "missing").mkdir()
  with caplog.at_level(logging.INFO, logger="node.auth"):
    service = _open(directory, wall, services)
  assert directory.is_dir() and (directory / "node.lock").exists()
  assert service.causes == ()
  if sys.platform != "win32":
    assert directory.stat().st_mode & 0o777 == 0o700
    assert (directory / "node.lock").stat().st_mode & 0o777 == 0o600
  messages = [r.getMessage() for r in caplog.records]
  assert any("create --role operator" in m for m in messages)  # zero operators (B-3)
  assert any("session_ttl_s=3600" in m for m in messages)  # effective config logged


def test_second_service_on_the_same_directory_is_refused_tc_ac_4_16(
  tmp_path: Path, wall: Wall, services: list[AccountService]
) -> None:
  _open(tmp_path / "acc", wall, services)

  def data() -> list[tuple[str, bytes]]:  # lock files are not readable while held (Windows)
    return sorted(
      (p.name, p.read_bytes()) for p in (tmp_path / "acc").iterdir() if p.suffix != ".lock"
    )

  before = data()
  with pytest.raises(NodeLockTaken, match="node.lock"):
    AccountService.open(tmp_path / "acc", AuthConfig(), wall_ms=wall)
  assert data() == before


def test_close_releases_node_lock_and_is_idempotent(
  tmp_path: Path, wall: Wall, services: list[AccountService]
) -> None:
  first = AccountService.open(tmp_path / "acc", AuthConfig(), wall_ms=wall)
  first.close()
  first.close()
  _open(tmp_path / "acc", wall, services)


def test_a_killed_holder_releases_node_lock_tc_ac_14_15_24_9(
  tmp_path: Path, wall: Wall, services: list[AccountService]
) -> None:
  directory = tmp_path / "acc"
  directory.mkdir(mode=0o700)
  child = subprocess.Popen(
    [
      sys.executable,
      "-c",
      "import sys,time; from node.accounts.fileio import FileLock; "
      "FileLock(sys.argv[1], 0).acquire(); print('locked', flush=True); time.sleep(120)",
      str(directory / "node.lock"),
    ],
    stdout=subprocess.PIPE,
    env={**os.environ, "PYTHONPATH": str(SRC)},
  )
  try:
    assert child.stdout is not None and child.stdout.readline().strip() == b"locked"
    with pytest.raises(NodeLockTaken):
      AccountService.open(directory, AuthConfig(), wall_ms=wall)
  finally:
    child.kill()
    child.wait(timeout=30)
  # the OS releases the lock of the killed process (Windows may take a moment to do so)
  deadline = time.monotonic() + 10
  while True:
    try:
      _open(directory, wall, services)
      break
    except NodeLockTaken:
      if time.monotonic() > deadline:
        raise
      time.sleep(0.1)


def test_no_warning_with_an_active_operator_tc_ac_4_18(
  tmp_path: Path, wall: Wall, services: list[AccountService], caplog: pytest.LogCaptureFixture
) -> None:
  """Traceability: TC-AC-20.7."""
  directory = tmp_path / "acc"
  _create(directory, "op1", "operator")
  _open(directory, wall, services)
  assert not any("create --role operator" in r.getMessage() for r in caplog.records)
  services.pop().close()
  assert _cli(directory, "disable", "--username", "op1") == 0
  _open(directory, wall, services)
  assert any("create --role operator" in r.getMessage() for r in caplog.records)


def test_windows_warning_once_tc_ac_4_22(
  tmp_path: Path, wall: Wall, services: list[AccountService], caplog: pytest.LogCaptureFixture
) -> None:
  _open(tmp_path / "acc", wall, services, platform="win32")
  assert sum("icacls" in r.getMessage() for r in caplog.records) == 1


# --- degraded mode ---


@pytest.mark.parametrize(
  ("content", "code"),
  [(b"{not json", "not_json"), (b'{"format_version": 2, "accounts": []}', "format_version")],
)
def test_bad_accounts_file_degrades_but_boots_tc_ac_4_10_4_11(
  tmp_path: Path,
  wall: Wall,
  services: list[AccountService],
  caplog: pytest.LogCaptureFixture,
  content: bytes,
  code: str,
) -> None:
  directory = tmp_path / "acc"
  directory.mkdir(mode=0o700)
  (directory / "accounts.json").write_bytes(content)
  if sys.platform != "win32":
    os.chmod(directory / "accounts.json", 0o600)
  service = _open(directory, wall, services)
  assert [c.code for c in service.causes] == [code]
  for _ in range(20):
    with pytest.raises(StoreUnavailable) as info:
      auth(service, "A" * 43)
    assert info.value.retry_after == 5
  errors = [r for r in caplog.records if r.levelname == "ERROR"]
  assert len(errors) == 1 and "accounts.json" in errors[0].getMessage()  # once, not per request
  assert b"not json" not in errors[0].getMessage().encode()


def test_bad_sessions_file_does_not_degrade_tc_ac_4_15(
  tmp_path: Path, wall: Wall, services: list[AccountService]
) -> None:
  """Traceability: TC-AC-20.13."""
  directory = tmp_path / "acc"
  _create(directory, "reg1")
  (directory / "sessions.json").write_bytes(b"{garbage")
  os.chmod(directory / "sessions.json", 0o600)  # a store file must be private (POSIX)
  service = _open(directory, wall, services)
  assert service.causes == ()
  assert len(service.sessions) == 0
  token = _login(service, "reg1")
  assert auth(service, token).username == "reg1"


@pytest.mark.parametrize(
  ("tail", "code"),
  [(b'{"seq":9,"torn', "torn_tail"), (b'{"not": "an entry"}\n', "invalid_last_line")],
)
def test_damaged_audit_tail_degrades_only_audited_actions_tc_ac_4_13_20_2(
  tmp_path: Path, wall: Wall, services: list[AccountService], tail: bytes, code: str
) -> None:
  """Traceability: TC-AC-22.2."""
  directory = tmp_path / "acc"
  _create(directory, "reg1")
  with open(directory / "audit.log", "ab") as handle:
    handle.write(tail)
  service = _open(directory, wall, services)
  assert [c.code for c in service.causes] == [code]
  token = _login(service, "reg1")
  assert auth(service, token).username == "reg1"  # `/auth/me` keeps working
  with pytest.raises(AuditUnavailable):
    service.ensure_audit()
  if code == "torn_tail":  # D-2: audit-repair clears it without a restart (TC-AC-20.4)
    assert _cli(directory, "audit-repair") == 0
    service.ensure_audit()
    assert service.causes == ()


@POSIX
@pytest.mark.parametrize(
  ("target", "mode"),
  [(".", 0o755), ("accounts.json", 0o644), ("sessions.json", 0o640), ("audit.log", 0o666),
   ("auth.lock", 0o644), ("node.lock", 0o644)],
)  # fmt: skip
def test_insecure_permissions_degrade_and_a_chmod_fix_clears_tc_ac_4_12_20_4_24_7(
  tmp_path: Path, wall: Wall, services: list[AccountService], target: str, mode: int
) -> None:
  directory = tmp_path / "acc"
  _create(directory, "reg1")
  service = _open(directory, wall, services)
  token = _login(service, "reg1")
  services.pop().close()
  os.chmod(directory / target, mode)
  service = _open(directory, wall, services)
  assert [c.code for c in service.causes] == ["permissions"]
  with pytest.raises(StoreUnavailable):
    auth(service, token)
  os.chmod(directory / target, 0o700 if target == "." else 0o600)
  assert auth(service, token).username == "reg1"  # same process, no restart
  assert service.causes == ()


def test_missing_directory_at_runtime_and_back_tc_ac_20_4(
  tmp_path: Path, wall: Wall, services: list[AccountService]
) -> None:
  """Traceability: TC-AC-20.5."""
  parent = tmp_path / "parent"
  parent.mkdir()
  directory = parent / "acc"
  service = _open(directory, wall, services)
  service.close()
  services.clear()
  # unusable parent: the node boots degraded (TC-AC-4.17)
  blocker = tmp_path / "file-parent"
  blocker.write_text("x", encoding="utf-8")
  degraded = _open(blocker / "acc", wall, services)
  assert [c.code for c in degraded.causes] == ["directory"]
  with pytest.raises(StoreUnavailable):
    auth(degraded, "A" * 43)


# --- authentication ---


def test_authenticate_valid_expired_and_unknown_tokens(
  tmp_path: Path, wall: Wall, services: list[AccountService]
) -> None:
  directory = tmp_path / "acc"
  _create(directory, "reg1")
  service = _open(directory, wall, services)
  token = _login(service, "reg1")
  principal = auth(service, token)
  assert (principal.username, principal.role, principal.must_change_password) == (
    "reg1",
    "issuer",
    False,
  )
  with pytest.raises(Unauthenticated):
    auth(service, "B" * 43)
  wall.now += 3600 * 1000
  with pytest.raises(Unauthenticated):
    auth(service, token)


def test_cli_change_is_seen_without_restart_tc_ac_4_9_2_6(
  tmp_path: Path, wall: Wall, services: list[AccountService]
) -> None:
  """Traceability: TC-AC-24.1."""
  directory = tmp_path / "acc"
  _create(directory, "reg1")
  service = _open(directory, wall, services)
  token = _login(service, "reg1")
  wall.now += 1
  assert auth(service, token).username == "reg1"
  assert _cli(directory, "disable", "--username", "reg1") == 0  # another "process"
  with pytest.raises(Unauthenticated):
    auth(service, token)
  _create(directory, "reg2")
  assert auth(service, _login(service, "reg2")).username == "reg2"


def test_runtime_corruption_fails_closed_then_recovers_tc_ac_20_8_20_4(
  tmp_path: Path, wall: Wall, services: list[AccountService]
) -> None:
  """Traceability: TC-AC-11.12."""
  directory = tmp_path / "acc"
  _create(directory, "reg1")
  service = _open(directory, wall, services)
  token = _login(service, "reg1")
  good = (directory / "accounts.json").read_bytes()
  (directory / "accounts.json").write_bytes(b"garbage!")
  with pytest.raises(StoreUnavailable):  # never the cached "last good" accounts
    auth(service, token)
  (directory / "accounts.json").write_bytes(good)
  assert auth(service, token).username == "reg1"
  assert service.causes == ()


def test_state_uncertain_clears_on_a_fresh_valid_read_d_10(
  tmp_path: Path, wall: Wall, services: list[AccountService]
) -> None:
  directory = tmp_path / "acc"
  _create(directory, "reg1")
  service = _open(directory, wall, services)
  token = _login(service, "reg1")
  asyncio.run(service.run_io(service.mark_uncertain))
  assert [c.code for c in service.causes] == ["state_uncertain"]
  assert auth(service, token).username == "reg1"  # fresh read validated accounts.json
  assert service.causes == ()


def test_lock_timeout_is_a_transient_503_with_retry_after_2_tc_ac_20_9(
  tmp_path: Path, wall: Wall, services: list[AccountService]
) -> None:
  directory = tmp_path / "acc"
  _create(directory, "reg1")
  now = [0.0]

  def sleep(seconds: float) -> None:
    now[0] += seconds

  service = _open(directory, wall, services, lock_clock=lambda: now[0], lock_sleep=sleep)
  token = _login(service, "reg1")
  _create(directory, "reg2")  # the change key moved: the next request must re-read
  before = (directory / "accounts.json").read_bytes()
  with FileLock(directory / "auth.lock", 1):
    with pytest.raises(StoreUnavailable) as info:
      auth(service, token)
  assert info.value.retry_after == 2 and now[0] >= 2.0
  assert service.causes == ()  # transient, not a degraded cause
  assert (directory / "accounts.json").read_bytes() == before
  assert auth(service, token).username == "reg1"


def test_audit_head_regression_is_sticky_until_a_new_instance_b_5(
  tmp_path: Path, wall: Wall, services: list[AccountService]
) -> None:
  """Traceability: TC-AC-14.11."""
  directory = tmp_path / "acc"
  for name in ("reg1", "reg2", "reg3"):
    _create(directory, name)
  service = _open(directory, wall, services)
  lines = (directory / "audit.log").read_bytes().splitlines(keepends=True)
  (directory / "audit.log").write_bytes(b"".join(lines[:1]))  # truncated while running
  entry = make_entry(event=Event.LOGOUT, ts=wall(), outcome="success")
  with pytest.raises(Exception, match="regress"):
    service.audit.append(entry)
  with pytest.raises(AuditUnavailable):
    service.ensure_audit()
  with pytest.raises(AuditUnavailable):  # audit-repair does not clear it (nothing to repair)
    assert _cli(directory, "audit-repair") == 0
    service.ensure_audit()
  services.pop().close()
  fresh = _open(directory, wall, services)
  fresh.ensure_audit()


def test_store_io_runs_on_the_dedicated_auth_io_thread_tc_ac_24_8(
  tmp_path: Path, wall: Wall, services: list[AccountService]
) -> None:
  service = _open(tmp_path / "acc", wall, services)
  release = threading.Event()

  async def scenario() -> tuple[str, int]:
    name = await service.run_io(lambda: threading.current_thread().name)
    blocked = asyncio.ensure_future(service.run_io(release.wait, 30))
    # the default executor (chain store saves) is not stalled by a blocked auth-io thread
    done = await asyncio.wait_for(asyncio.to_thread(lambda: 42), timeout=5)
    release.set()
    await blocked
    return name, done

  name, done = asyncio.run(scenario())
  assert name.startswith("auth-io") and done == 42


# --- node wiring ---


def test_node_boots_and_serves_with_a_corrupt_store_tc_ac_4_3_4_23(node_env: NodeEnv) -> None:
  directory = Path(node_env.env["CHAIN_PATH"]).parent / "accounts"
  directory.mkdir(mode=0o700)
  (directory / "accounts.json").write_bytes(b"{not json")
  if sys.platform != "win32":
    os.chmod(directory / "accounts.json", 0o600)
  app = create_app(load_config(node_env.env), mine=False)
  with TestClient(app) as client:
    assert client.get("/node/info").status_code == 200
    assert client.get("/chain").status_code == 200
    assert app.state.authenticator is app.state.context.accounts
    assert [c.code for c in app.state.context.accounts.causes] == ["not_json"]


def test_two_nodes_on_one_accounts_dir_boot_error_tc_ac_4_16(node_env: NodeEnv) -> None:
  first = build_node_context(load_config(node_env.env))
  try:
    other = {
      **node_env.env,
      "CHAIN_PATH": str(Path(node_env.env["CHAIN_PATH"]).with_name("other-chain.json")),
    }
    with pytest.raises(BootError, match="node.lock"):
      build_node_context(load_config(other))
    # the failed boot released its chain store (a retry with its own dir works)
    retry = build_node_context(
      load_config({**other, "ACCOUNTS_DIR": str(Path(other["CHAIN_PATH"]).parent / "acc2")})
    )
    retry.close()
  finally:
    first.close()
  first.close()  # idempotent


def test_lifespan_end_releases_node_lock(node_env: NodeEnv) -> None:
  for _ in range(2):  # the second app would get BootError if the first kept node.lock
    app = create_app(load_config(node_env.env), mine=False)
    with TestClient(app) as client:
      assert client.get("/node/info").status_code == 200


def test_accounts_dir_from_env_tc_ac_18_3(node_env: NodeEnv, tmp_path: Path) -> None:
  chosen = tmp_path / "chosen-accounts"
  context = build_node_context(load_config({**node_env.env, "ACCOUNTS_DIR": str(chosen)}))
  try:
    assert context.accounts.directory == chosen and (chosen / "node.lock").exists()
  finally:
    context.close()


def test_uvicorn_with_two_workers_second_is_refused_at_boot_tc_ac_24_4(node_env: NodeEnv) -> None:
  """Both workers share CHAIN_PATH, so the second one is refused by the chain store lock,
  which is taken before node.lock (a second node with its OWN chain but the same accounts dir
  gets the node.lock `BootError`: test_two_nodes_on_one_accounts_dir_boot_error_tc_ac_4_16)."""
  import urllib.request

  from uvicorn_helpers import free_port

  port = free_port()
  env = {**os.environ, **node_env.env, "PYTHONPATH": str(SRC), "NODE_PORT": str(port)}
  proc = subprocess.Popen(
    [sys.executable, "-m", "uvicorn", "node.main:app_from_env", "--factory", "--host",
     "127.0.0.1", "--port", str(port), "--workers", "2", "--no-proxy-headers"],
    stderr=subprocess.PIPE,
    env=env,
  )  # fmt: skip
  lines: list[str] = []
  refused = ("ChainStoreLockedError", "node.lock")

  def drain() -> None:
    assert proc.stderr is not None
    for raw in proc.stderr:
      lines.append(raw.decode("utf-8", "replace"))

  reader = threading.Thread(target=drain, daemon=True)
  reader.start()
  try:
    deadline = time.monotonic() + 60
    served = False
    while time.monotonic() < deadline and not (
      served and any(word in ln for ln in lines for word in refused)
    ):
      try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/node/info", timeout=2) as reply:
          served = reply.status == 200
      except OSError:
        pass
      time.sleep(0.2)
    assert served, "".join(lines)[-2000:]
    assert any(word in ln for ln in lines for word in refused), "".join(lines)[-2000:]
  finally:
    proc.terminate()
    try:
      proc.wait(timeout=30)
    except subprocess.TimeoutExpired:
      proc.kill()


def test_audit_is_checked_once_the_store_recovers(
  tmp_path: Path, wall: Wall, services: list[AccountService]
) -> None:
  directory = tmp_path / "acc"
  _create(directory, "reg1")
  good = (directory / "accounts.json").read_bytes()
  (directory / "accounts.json").write_bytes(b"{bad")
  with open(directory / "audit.log", "ab") as handle:
    handle.write(b"torn")
  service = _open(directory, wall, services)
  assert [c.code for c in service.causes] == ["not_json"]  # the audit was not read yet
  (directory / "accounts.json").write_bytes(good)
  with pytest.raises(AuditUnavailable):
    asyncio.run(service.run_io(service.ensure_audit))
  assert [c.code for c in service.causes] == ["torn_tail"]
