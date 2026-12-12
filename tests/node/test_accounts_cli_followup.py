# ruff: noqa: F811 - `run` and `wall` are pytest fixtures imported from test_accounts_cli
"""CLI and audit-log follow-ups of the Epic 3b traceability audit (PRD §3b FR-4 to FR-6,
FR-15; QA TC-AC-1.2, 1.7, 2.1, 2.9, 2.11, 2.21, 2.24, 2.25, 3.5, 3.6, 3.11, 3.12, 3.20,
13.14, 13.15, 21.12, 21.13, 22.9, 22.15, 22.17, 23.7, 24.3)."""

from __future__ import annotations

import ast
import io
import json
import os
import re
import select
import subprocess
import sys
import textwrap
import threading
import time
import tracemalloc
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from auth_helpers import (
  Clock,
  Node,
  accounts_dir,
  add_account,
  audit_entries,
  bearer,
  password,
  run_cli,
  running_node,
)
from fastapi.testclient import TestClient
from node_helpers import NodeEnv
from test_accounts_cli import Run, accounts, audit, create, pw, run, wall  # noqa: F401

from blockchain_core import canonicalize, sha256_hex
from node.accounts.audit import GENESIS_PREV_HASH, verify_file
from node.accounts.fileio import FileLock
from node.config import load_config
from node.main import create_app

POSIX = pytest.mark.skipif(sys.platform == "win32", reason="POSIX tty / permissions")
ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"


def _subprocess(args: list[str], stdin: bytes = b"", **kwargs: Any) -> Any:
  return subprocess.run(
    [sys.executable, "-m", "node.accounts", *args],
    input=stdin,
    capture_output=True,
    timeout=120,
    env={**os.environ, "PYTHONPATH": str(SRC)},
    **kwargs,
  )


# --- create, disable, reset --------------------------------------------------------------------


@POSIX
def test_prompt_path_on_a_real_pty_never_echoes_tc_ac_1_2(tmp_path: Path) -> None:
  """A child attached to a pseudo-terminal: the password typed at both prompts is never
  echoed back to the terminal; exit 0 and the operator is stored."""
  import pty

  secret = pw()
  directory = tmp_path / "acc"
  argv = [
    sys.executable,
    "-m",
    "node.accounts",
    "--accounts-dir",
    str(directory),
    "create",
    "--role",
    "operator",
    "--username",
    "op1",
  ]
  pid, fd = pty.fork()
  if pid == 0:  # pragma: no cover - the child
    os.execvpe(sys.executable, argv, {**os.environ, "PYTHONPATH": str(SRC)})
  seen = b""

  def read_until(marker: bytes, count: int, deadline: float) -> None:
    """Read (with a timeout, never blocking) until `marker` was seen `count` times."""
    nonlocal seen
    while seen.lower().count(marker) < count:
      assert time.monotonic() < deadline, seen
      ready, _, _ = select.select([fd], [], [], 0.5)
      if not ready:
        continue
      try:
        chunk = os.read(fd, 1024)
      except OSError:
        return
      if not chunk:
        return
      seen += chunk

  deadline = time.monotonic() + 60
  read_until(b"password:", 1, deadline)  # "New password: "
  os.write(fd, secret.encode() + b"\n")
  read_until(b"password:", 2, deadline)  # "Repeat password: "
  os.write(fd, secret.encode() + b"\n")
  status: int | None = None
  while status is None and time.monotonic() < deadline:
    ready, _, _ = select.select([fd], [], [], 0.5)
    if ready:
      try:
        chunk = os.read(fd, 1024)
      except OSError:
        chunk = b""
      seen += chunk
      if chunk:
        continue
    reaped, code = os.waitpid(pid, os.WNOHANG)
    if reaped:
      status = code
  assert status is not None, seen
  assert os.waitstatus_to_exitcode(status) == 0, seen
  assert secret.encode() not in seen
  assert [a["username"] for a in accounts(directory)] == ["op1"]


def test_create_issuer_is_audited_tc_ac_1_7(run: Callable[..., Run], tmp_path: Path) -> None:
  assert create(run, "registrar1").code == 0
  [account] = accounts(tmp_path / "acc")
  assert account["role"] == "issuer" and account["status"] == "active"
  [entry] = audit(tmp_path / "acc")
  assert entry["event"] == "account_created" and entry["outcome"] == "success"
  assert entry["target_account_id"] == account["account_id"] and entry["cli_user"] == "alice"


def test_subprocess_create_of_an_issuer_tc_ac_2_1(tmp_path: Path) -> None:
  directory = tmp_path / "acc"
  secret = pw()
  done = _subprocess(
    [
      "--accounts-dir",
      str(directory),
      "create",
      "--role",
      "issuer",
      "--username",
      "registrar1",
      "--password-stdin",
    ],
    secret.encode() + b"\n",
  )
  assert done.returncode == 0, done.stderr
  assert secret.encode() not in done.stdout + done.stderr
  [account] = accounts(directory)
  [entry] = audit(directory)
  assert account["role"] == "issuer"
  assert entry["event"] == "account_created" and entry["target_account_id"] == account["account_id"]


def test_disable_then_reset_keeps_the_account_disabled_tc_ac_2_9(auth_node: Node) -> None:
  add_account(auth_node.env, "reg1")
  fresh = password()
  assert run_cli(auth_node.env, "disable", "--username", "reg1") == 0
  assert (
    run_cli(
      auth_node.env,
      "reset-password",
      "--username",
      "reg1",
      "--password-stdin",
      stdin=fresh.encode() + b"\n",
    )
    == 0
  )
  events = [e["event"] for e in audit_entries(auth_node.env)][-2:]
  assert events == ["account_disabled", "password_reset"]
  [record] = [a for a in _accounts(auth_node) if a["username"] == "reg1"]
  assert record["status"] == "disabled" and record["must_change_password"] is True
  login = auth_node.login("reg1", fresh)
  assert login.status_code == 401 and login.json()["error"]["code"] == "invalid_credentials"


def _accounts(node: Node) -> list[dict[str, Any]]:
  raw = json.loads((accounts_dir(node.env) / "accounts.json").read_bytes())
  result: list[dict[str, Any]] = raw["accounts"]
  return result


def test_cli_reset_does_not_lift_a_running_lockout_tc_ac_2_24(auth_node: Node) -> None:
  """Pins limitation L10: the lockout lives in the running node's memory, so a CLI reset of
  the password does not lift it; it ends when the lockout expires."""
  mono = Clock(1000.0)
  auth_node.service.limiter._mono = mono
  secret = add_account(auth_node.env, "reg1")
  for _ in range(5):
    assert auth_node.login("reg1", "wrong-" + secret).status_code == 401
  fresh = password()
  assert (
    run_cli(
      auth_node.env,
      "reset-password",
      "--username",
      "reg1",
      "--password-stdin",
      stdin=fresh.encode() + b"\n",
    )
    == 0
  )
  assert auth_node.login("reg1", fresh).status_code == 429
  mono.advance(900)
  assert auth_node.login("reg1", fresh).status_code == 200


@pytest.mark.slow
def test_concurrent_disable_and_reset_are_serialised_tc_ac_2_25(tmp_path: Path) -> None:
  directory = tmp_path / "acc"
  assert (
    _subprocess(
      [
        "--accounts-dir",
        str(directory),
        "create",
        "--role",
        "issuer",
        "--username",
        "reg1",
        "--password-stdin",
      ],
      pw().encode() + b"\n",
    ).returncode
    == 0
  )
  base = [sys.executable, "-m", "node.accounts", "--accounts-dir", str(directory)]
  env = {**os.environ, "PYTHONPATH": str(SRC)}
  for _ in range(10):
    before = len(audit(directory))
    procs = [
      subprocess.Popen(
        [*base, "disable", "--username", "reg1"],
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
      ),
      subprocess.Popen(
        [*base, "reset-password", "--username", "reg1", "--password-stdin"],
        env=env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
      ),
    ]
    procs[1].communicate(pw().encode() + b"\n", timeout=60)
    procs[0].communicate(timeout=60)
    assert [p.returncode for p in procs] == [0, 0]
    entries = audit(directory)[before:]
    assert sorted(e["event"] for e in entries) == ["account_disabled", "password_reset"]
    [record] = accounts(directory)
    assert record["status"] == "disabled" and record["must_change_password"] is True
  assert verify_file(directory / "audit.log").ok


def test_every_subcommand_honours_the_directory_flag_first_tc_ac_2_11(
  run: Callable[..., Run], tmp_path: Path
) -> None:
  flag, env_dir = tmp_path / "flag", tmp_path / "env"
  env = {"ACCOUNTS_DIR": str(env_dir), "CHAIN_PATH": str(tmp_path / "chain" / "chain.json")}
  stdin = (pw() + "\n").encode()
  steps = [
    ("create", "--role", "issuer", "--username", "reg1", "--password-stdin"),
    ("list",),
    ("disable", "--username", "reg1"),
    ("enable", "--username", "reg1"),
    ("reset-password", "--username", "reg1", "--password-stdin"),
    ("audit-verify",),
  ]
  for argv in steps:
    assert run(*argv, stdin=stdin, directory=flag, env=env).code == 0, argv
  assert not env_dir.exists() and not (tmp_path / "chain").exists()
  events = [e["event"] for e in audit(flag)]
  assert events == ["account_created", "account_disabled", "account_enabled", "password_reset"]


def test_list_of_three_hundred_accounts_tc_ac_2_21(run: Callable[..., Run], tmp_path: Path) -> None:
  names = [f"User{n:03d}" for n in range(300)]
  for name in names:
    assert create(run, name).code == 0
  listing = run("list")
  assert listing.code == 0
  rows = [line for line in listing.out.splitlines() if re.search(r"\buser\d{3}\b", line)]
  assert len(rows) == 300
  assert {re.search(r"\buser\d{3}\b", r)[0] for r in rows} == {n.lower() for n in names}  # type: ignore[index]
  widths = {len(r.split()) for r in rows}
  assert len(widths) == 1  # one stable column format


# --- audit-verify and audit-repair ------------------------------------------------------------


def _log_of(run: Callable[..., Run], n: int) -> None:
  for i in range(n):
    assert create(run, f"user{i:02d}").code == 0


def test_verify_after_a_legitimate_repair_tc_ac_3_6(
  run: Callable[..., Run], tmp_path: Path
) -> None:
  _log_of(run, 5)
  path = tmp_path / "acc" / "audit.log"
  with open(path, "ab") as handle:
    handle.write(b'{"seq":6,"torn')
  assert run("audit-repair").code == 0
  assert audit(tmp_path / "acc")[-1]["event"] == "audit_tail_repaired"
  assert run("audit-verify").code == 0


@pytest.mark.parametrize(
  "line",
  [
    b"not json at all",
    b"[1,2,3]",
    b'"just a string"',
    b'{"seq":5,"event":"logout"}',
    b'{"seq":"5","entry_hash":"00"}',
  ],
  ids=["not-json", "array", "string", "no-entry-hash", "seq-as-string"],
)
def test_malformed_line_is_named_tc_ac_3_11(
  run: Callable[..., Run], tmp_path: Path, line: bytes
) -> None:
  _log_of(run, 8)
  path = tmp_path / "acc" / "audit.log"
  lines = path.read_bytes().splitlines(keepends=True)
  lines[4] = line + b"\n"
  path.write_bytes(b"".join(lines))
  result = verify_file(path)
  assert not result.ok and result.line_no == 5
  verify = run("audit-verify")
  assert verify.code == 1 and re.search(r"\b5\b", verify.text)


def test_a_full_rewrite_with_recomputed_hashes_passes_limitation_l6_l1_tc_ac_3_12(
  run: Callable[..., Run], tmp_path: Path
) -> None:
  """PINS documented limitations L1/L6, not a defect: whoever controls the host can rewrite
  every entry and recompute the whole chain; the hash chain alone cannot detect that."""
  _log_of(run, 6)
  path = tmp_path / "acc" / "audit.log"
  prev, out = GENESIS_PREV_HASH, []
  for raw in path.read_bytes().splitlines():
    entry = json.loads(raw)
    entry["cli_user"] = "mallory"
    entry["prev_hash"] = prev
    body = {k: v for k, v in entry.items() if k != "entry_hash"}
    entry["entry_hash"] = prev = sha256_hex(canonicalize(body))
    out.append(canonicalize(entry) + b"\n")
  path.write_bytes(b"".join(out))
  assert run("audit-verify").code == 0
  assert {e["cli_user"] for e in audit(tmp_path / "acc")} == {"mallory"}


@POSIX
def test_repair_refuses_insecure_permissions_tc_ac_22_9(
  run: Callable[..., Run], tmp_path: Path
) -> None:
  _log_of(run, 3)
  path = tmp_path / "acc" / "audit.log"
  with open(path, "ab") as handle:
    handle.write(b'{"seq":4,"torn')
  before = path.read_bytes()
  os.chmod(path, 0o644)
  result = run("audit-repair")
  assert result.code == 2 and "chmod" in result.text
  assert path.read_bytes() == before


def test_repair_on_windows_prints_the_permission_warning_tc_ac_22_17(
  run: Callable[..., Run], tmp_path: Path
) -> None:
  _log_of(run, 3)
  path = tmp_path / "acc" / "audit.log"
  for platform in ("win32", "linux"):
    with open(path, "ab") as handle:
      handle.write(b'{"seq":99,"torn')
    result = run("audit-repair", platform=platform)
    assert result.code == 0
    assert ("icacls" in result.err) is (platform == "win32")
  assert [e["event"] for e in audit(tmp_path / "acc")][-2:] == ["audit_tail_repaired"] * 2


def test_repaired_entry_is_listed_by_the_audit_api_tc_ac_22_15(auth_node: Node) -> None:
  op = bearer(auth_node.token("op1", add_account(auth_node.env, "op1", "operator")))
  fragment = b'{"seq":99,"torn'
  with open(accounts_dir(auth_node.env) / "audit.log", "ab") as handle:
    handle.write(fragment)
  assert run_cli(auth_node.env, "audit-repair") == 0
  page = auth_node.client.get("/admin/audit?event=audit_tail_repaired", headers=op)
  assert page.status_code == 200
  [entry] = page.json()["entries"]
  assert entry["removed_bytes"] == len(fragment) and page.json()["total"] == 1
  assert run_cli(auth_node.env, "audit-verify") == 0


def test_offsets_shift_when_entries_are_appended_tc_ac_13_15(auth_node: Node) -> None:
  """Documented: pages are not snapshot-stable; newer entries shift older ones down."""
  op = bearer(auth_node.token("op1", add_account(auth_node.env, "op1", "operator")))
  for n in range(4):
    add_account(auth_node.env, f"reg{n}")
  first = auth_node.client.get("/admin/audit?limit=3&offset=0", headers=op).json()
  add_account(auth_node.env, "reg9")
  second = auth_node.client.get("/admin/audit?limit=3&offset=3", headers=op)
  assert second.status_code == 200
  assert second.json()["total"] == first["total"] + 1
  assert second.json()["entries"][0]["seq"] == first["entries"][-1]["seq"]  # shifted by one


def _big_log(path: Path, n: int) -> None:
  """A valid chain of `n` entries written in one go (no per-entry fsync)."""
  prev, out = GENESIS_PREV_HASH, []
  for seq in range(1, n + 1):
    entry: dict[str, Any] = {
      "seq": seq,
      "ts": 1_765_000_000_000 + seq,
      "event": "login_failure",
      "request_id": None,
      "account_id": None,
      "username": f"user{seq % 97:02d}",
      "role": None,
      "cli_user": None,
      "target_account_id": None,
      "document_hash": None,
      "removed_bytes": None,
      "outcome": "failure",
      "status": 401,
      "error_code": "invalid_credentials",
      "source_ip": "192.0.2.1",
      "prev_hash": prev,
    }
    entry["entry_hash"] = prev = sha256_hex(canonicalize(entry))
    out.append(canonicalize(entry) + b"\n")
  path.parent.mkdir(parents=True, exist_ok=True)
  path.write_bytes(b"".join(out))


@pytest.mark.slow
def test_verifier_streams_a_hundred_thousand_entries_tc_ac_3_20(tmp_path: Path) -> None:
  path = tmp_path / "audit.log"
  _big_log(path, 100_000)
  tracemalloc.start()
  result = verify_file(path)
  _, peak = tracemalloc.get_traced_memory()
  tracemalloc.stop()
  assert result.ok and result.line_no == 100_000
  assert peak < 50 * 1024 * 1024, peak
  assert peak < path.stat().st_size  # never the whole file in memory


@pytest.mark.slow
def test_audit_page_of_a_large_log_keeps_the_node_responsive_tc_ac_13_14(
  node_env: NodeEnv,
) -> None:
  directory = Path(node_env.env["CHAIN_PATH"]).parent / "accounts"
  _big_log(directory / "audit.log", 100_000)
  if sys.platform != "win32":
    os.chmod(directory, 0o700)
    os.chmod(directory / "audit.log", 0o600)
  env = {**node_env.env, "CONSENSUS_MODE": "pow", "EXPECTED_DIFFICULTY": "1"}
  secret = add_account(env, "op1", "operator")
  with running_node(env) as node:
    op = bearer(node.token("op1", secret))
    latencies: list[float] = []
    done = threading.Event()

    def poll() -> None:
      probe = TestClient(node.app)
      while not done.is_set():
        start = time.perf_counter()
        assert probe.get("/node/info").status_code == 200
        latencies.append(time.perf_counter() - start)

    poller = threading.Thread(target=poll)
    poller.start()
    tracemalloc.start()
    page = node.client.get("/admin/audit?limit=1", headers=op)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    done.set()
    poller.join(timeout=30)
  assert page.status_code == 200 and page.json()["total"] >= 100_001
  assert len(page.json()["entries"]) == 1
  assert peak < 30 * 1024 * 1024, peak
  assert latencies and max(latencies) < 2.0, max(latencies)


@pytest.mark.slow
def test_verify_during_live_appends_never_sees_a_torn_tail_tc_ac_3_5(auth_node: Node) -> None:
  secret = add_account(auth_node.env, "reg1")
  directory = accounts_dir(auth_node.env)
  stop = threading.Event()

  def appender() -> None:
    n = 0
    while not stop.is_set():
      auth_node.login("reg1", secret if n % 2 else "wrong-" + secret)
      n += 1

  worker = threading.Thread(target=appender)
  worker.start()
  try:
    results = [_cli_verify(directory) for _ in range(20)]
  finally:
    stop.set()
    worker.join(timeout=30)
  for code, text in results:
    assert code == 0, text
    assert "torn" not in text.lower()


def _cli_verify(directory: Path) -> tuple[int, str]:
  from node.accounts import cli

  out = io.StringIO()
  code = cli.main(
    ["--accounts-dir", str(directory), "audit-verify"],
    stdin=io.BytesIO(b""),
    stdout=out,
    stderr=out,
    env={},
    cli_user=lambda: "t",
    platform="linux",
  )
  return code, out.getvalue()


# --- crash residual, fixtures, boot vs CLI, Windows replace -----------------------------------

_CRASH = textwrap.dedent(
  """
  import io, os, sys
  sys.path.insert(0, sys.argv[1])
  from argon2 import PasswordHasher
  from node.accounts import cli
  from node.accounts.audit import AuditLog
  AuditLog.append_locked = lambda self, fields: os._exit(9)  # killed after the file write
  cli.main(["--accounts-dir", sys.argv[2], "create", "--role", "issuer", "--username", "ghost1",
            "--password-stdin"], stdin=io.BytesIO(b"pw-crash-residual-1\\n"),
           stdout=io.StringIO(), stderr=io.StringIO(), env={},
           hasher=PasswordHasher(time_cost=1, memory_cost=8, parallelism=1),
           cli_user=lambda: "proc", platform="linux")
  """
)


@pytest.mark.slow
def test_a_kill_between_write_and_audit_leaves_a_documented_residual_tc_ac_23_7(
  run: Callable[..., Run], tmp_path: Path
) -> None:
  """Documented residual: a process killed after the `accounts.json` write and before its
  audit append leaves the change without an audit entry; nothing repairs it automatically,
  the chain still verifies, and comparing `list` with the audit reveals it."""
  _log_of(run, 2)
  directory = tmp_path / "acc"
  done = subprocess.run([sys.executable, "-c", _CRASH, str(SRC), str(directory)], timeout=60)
  assert done.returncode == 9
  listed = {a["username"] for a in accounts(directory)}
  audited = {e["target_account_id"] for e in audit(directory) if e["event"] == "account_created"}
  ghost = next(a for a in accounts(directory) if a["username"] == "ghost1")
  assert "ghost1" in listed and ghost["account_id"] not in audited
  assert run("audit-verify").code == 0


def test_fixture_passwords_are_random_and_stay_in_tests_tc_ac_21_12() -> None:
  """Test passwords come from `secrets`; the few fixed test literals never appear outside
  `tests/` (source, docker, compose, README, config)."""
  helpers = ast.parse((ROOT / "tests" / "node" / "auth_helpers.py").read_text(encoding="utf-8"))
  [generator] = [
    n for n in ast.walk(helpers) if isinstance(n, ast.FunctionDef) and n.name == "password"
  ]
  assert "secrets.token_urlsafe" in ast.unparse(generator)
  literals = set()
  for path in (ROOT / "tests").rglob("*.py"):
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
      if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant):
        names = [t.id for t in node.targets if isinstance(t, ast.Name)]
        value = node.value.value
        if isinstance(value, str) and any("PASSWORD" in n for n in names) and len(value) >= 12:
          literals.add(value)
  assert literals  # the scan really found the fixed test credential(s)
  outside = [
    ROOT / "README.md",
    ROOT / "docker-compose.yml",
    *(ROOT / "docker").glob("*"),
    *(ROOT / "config").glob("*"),
    *SRC.rglob("*.py"),
  ]
  for path in outside:
    if path.is_file():
      text = path.read_text(encoding="utf-8", errors="replace")
      assert not any(lit in text for lit in literals), path


def test_boot_and_a_cli_create_both_take_the_auth_lock_tc_ac_21_13(
  node_env: NodeEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
  acquired: list[tuple[str, str]] = []
  original = FileLock.acquire

  def spy(self: FileLock) -> None:
    original(self)
    acquired.append((threading.current_thread().name, self.path.name))

  monkeypatch.setattr(FileLock, "acquire", spy)
  env = {**node_env.env, "CONSENSUS_MODE": "pow", "EXPECTED_DIFFICULTY": "1"}
  secret = password()
  result: list[int] = []

  def cli_create() -> None:
    result.append(
      run_cli(
        env,
        "create",
        "--role",
        "issuer",
        "--username",
        "reg1",
        "--password-stdin",
        stdin=secret.encode() + b"\n",
      )
    )

  worker = threading.Thread(target=cli_create, name="cli")
  app = create_app(load_config(env), mine=False)
  worker.start()
  with TestClient(app) as client:
    worker.join(timeout=30)
    assert result == [0]
    login = client.post("/auth/login", json={"username": "reg1", "password": secret})
    assert login.status_code == 200
  assert ("cli", "auth.lock") in acquired
  assert any(name != "cli" and lock == "auth.lock" for name, lock in acquired)


@pytest.mark.slow
def test_cli_replaces_the_store_while_the_node_reads_tc_ac_24_3(auth_node: Node) -> None:
  """200 CLI replaces of `accounts.json` while the node authenticates and logs in: no replace
  ever fails on an open handle (on Windows) and no request ends in a 500."""
  secret = add_account(auth_node.env, "reg1")
  add_account(auth_node.env, "flip1")
  token = auth_node.token("reg1", secret)
  codes: list[int] = []

  def flipper() -> None:
    for n in range(200):
      codes.append(
        run_cli(auth_node.env, "disable" if n % 2 == 0 else "enable", "--username", "flip1")
      )

  worker = threading.Thread(target=flipper)
  worker.start()
  statuses = set()
  while worker.is_alive():  # the newest token: each login may retire the oldest (cap of 5)
    statuses.add(auth_node.client.get("/auth/me", headers=bearer(token)).status_code)
    login = auth_node.login("reg1", secret)
    statuses.add(login.status_code)
    if login.status_code == 200:
      token = login.json()["token"]
  worker.join()
  assert codes == [0] * 200
  assert statuses <= {200, 503}, statuses
  assert verify_file(accounts_dir(auth_node.env) / "audit.log").ok
