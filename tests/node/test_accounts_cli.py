"""Slice 3b-6: `python -m node.accounts` (PRD §3b FR-3; UC-AC-1, 2, 3, 22; TC-AC-1.x, 2.x, 3.x,
22.x). In-process through `cli.main` with injected I/O, plus a few real subprocess runs."""

from __future__ import annotations

import hashlib
import io
import json
import os
import secrets
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from argon2 import PasswordHasher

from blockchain_core import canonicalize
from node.accounts import cli
from node.accounts.audit import AuditLog, verify_file
from node.accounts.fileio import FileLock

FAST = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)
SRC = Path(__file__).resolve().parents[2] / "src"
SENTINEL = "Sentinel9PasswordXyz"
POSIX = pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
T0 = 1_800_000_000_000


def pw() -> str:
  return "pw-" + secrets.token_urlsafe(16)


class Run:
  def __init__(self, code: int, out: str, err: str, getpass_calls: int) -> None:
    self.code, self.out, self.err, self.getpass_calls = code, out, err, getpass_calls

  @property
  def text(self) -> str:
    return self.out + self.err


class Wall:
  def __init__(self) -> None:
    self.now = T0

  def __call__(self) -> int:
    return self.now


@pytest.fixture
def wall() -> Wall:
  return Wall()


@pytest.fixture
def run(tmp_path: Path, wall: Wall) -> Callable[..., Run]:
  default_dir = tmp_path / "acc"

  def call(
    *argv: str,
    stdin: bytes = b"",
    tty: bool = False,
    prompts: tuple[str, ...] = (),
    directory: Path | None = default_dir,
    env: dict[str, str] | None = None,
    **kwargs: Any,
  ) -> Run:
    answers = list(prompts)
    calls = [0]

    def fake_getpass(prompt: str) -> str:
      calls[0] += 1
      return answers.pop(0)

    full = ([] if directory is None else ["--accounts-dir", str(directory)]) + list(argv)
    out, err = io.StringIO(), io.StringIO()
    kwargs.setdefault("platform", "linux")
    code = cli.main(
      full,
      stdin=io.BytesIO(stdin),
      stdout=out,
      stderr=err,
      getpass=fake_getpass,
      isatty=lambda: tty,
      env={} if env is None else env,
      wall_ms=wall,
      hasher=FAST,
      cli_user=lambda: "alice",
      **kwargs,
    )
    return Run(code, out.getvalue(), err.getvalue(), calls[0])

  return call


def create(run: Callable[..., Run], username: str, role: str = "issuer", *extra: str) -> Run:
  return run(
    "create", "--role", role, "--username", username, "--password-stdin", *extra,
    stdin=(pw() + "\n").encode(),
  )  # fmt: skip


def accounts(directory: Path) -> list[dict[str, Any]]:
  data = json.loads((directory / "accounts.json").read_bytes())
  assert data["format_version"] == 1
  result: list[dict[str, Any]] = data["accounts"]
  return result


def audit(directory: Path) -> list[dict[str, Any]]:
  path = directory / "audit.log"
  if not path.exists():
    return []
  return [json.loads(line) for line in path.read_bytes().splitlines()]


def digest(path: Path) -> str | None:
  return hashlib.sha256(path.read_bytes()).hexdigest() if path.exists() else None


def snapshot(directory: Path) -> dict[str, str | None]:
  return {name: digest(directory / name) for name in ("accounts.json", "audit.log")}


# --- create (UC-AC-1) -----------------------------------------------------------------------


def test_create_operator_through_the_prompt_tc_ac_1_1(
  run: Callable[..., Run], tmp_path: Path
) -> None:
  password = pw()
  result = run(
    "create", "--role", "operator", "--username", "op1", tty=True, prompts=(password, password)
  )
  assert result.code == 0, result.err
  assert result.getpass_calls == 2
  directory = tmp_path / "acc"
  [account] = accounts(directory)
  assert account["account_id"] in result.out and "op1" in result.out
  assert account["role"] == "operator" and account["status"] == "active"
  assert account["must_change_password"] is False and account["created_by"] == "cli"
  assert account["sessions_valid_after"] == account["created_at"] == T0
  assert account["password_hash"].startswith("$argon2id$")
  assert FAST.verify(account["password_hash"], password)
  [entry] = audit(directory)
  assert entry["event"] == "account_created" and entry["cli_user"] == "alice"
  assert entry["target_account_id"] == account["account_id"]
  assert entry["account_id"] is entry["username"] is entry["role"] is None
  assert password not in result.text


def test_password_never_leaves_the_hash_tc_ac_1_3(run: Callable[..., Run], tmp_path: Path) -> None:
  password = pw()
  result = run(
    "create", "--role", "issuer", "--username", "reg1", "--password-stdin",
    stdin=password.encode() + b"\n",
  )  # fmt: skip
  assert result.code == 0
  assert password not in result.text
  for item in (tmp_path / "acc").iterdir():
    assert password.encode() not in item.read_bytes(), item.name


def test_stdin_keeps_spaces_strips_only_the_newline_tc_ac_1_4(
  run: Callable[..., Run], tmp_path: Path
) -> None:
  password = "  pw-with-edge-spaces  "
  result = run(
    "create", "--role", "issuer", "--username", "reg1", "--password-stdin",
    stdin=password.encode() + b"\n",
  )  # fmt: skip
  assert result.code == 0 and result.getpass_calls == 0
  stored = accounts(tmp_path / "acc")[0]["password_hash"]
  assert FAST.verify(stored, password)
  with pytest.raises(Exception):  # noqa: B017 - argon2 VerifyMismatchError
    FAST.verify(stored, password.strip())


def test_require_password_change_flag_tc_ac_1_5(run: Callable[..., Run], tmp_path: Path) -> None:
  """Traceability: TC-AC-2.10."""
  assert create(run, "reg1", "issuer", "--require-password-change").code == 0
  assert create(run, "reg2").code == 0
  flags = {a["username"]: a["must_change_password"] for a in accounts(tmp_path / "acc")}
  assert flags == {"reg1": True, "reg2": False}


def test_directory_resolution_order_tc_ac_1_8(run: Callable[..., Run], tmp_path: Path) -> None:
  flag, env_dir, chain = tmp_path / "flag", tmp_path / "env", tmp_path / "chain"
  env = {"ACCOUNTS_DIR": str(env_dir), "CHAIN_PATH": str(chain / "chain.json")}
  stdin = (pw() + "\n").encode()
  args = ("create", "--role", "issuer", "--username", "reg1", "--password-stdin")
  assert run(*args, stdin=stdin, directory=flag, env=env).code == 0
  assert (flag / "accounts.json").exists() and not env_dir.exists()
  assert run(*args, stdin=stdin, directory=None, env=env).code == 0
  assert (env_dir / "accounts.json").exists() and not chain.exists()
  chain.mkdir()
  assert run(*args, stdin=stdin, directory=None, env={"CHAIN_PATH": env["CHAIN_PATH"]}).code == 0
  assert (chain / "accounts" / "accounts.json").exists()


def test_no_directory_source_is_a_usage_error_tc_ac_1_20(
  run: Callable[..., Run], tmp_path: Path
) -> None:
  before = sorted(tmp_path.iterdir())
  result = run(
    "create", "--role", "issuer", "--username", "reg1", "--password-stdin",
    stdin=b"x" * 20 + b"\n", directory=None,
  )  # fmt: skip
  assert result.code == 2 and "--accounts-dir" in result.err
  assert sorted(tmp_path.iterdir()) == before


@pytest.mark.parametrize(
  "argv",
  [
    ["create", "--role", "issuer", "--username", "reg1", "--password", SENTINEL],
    ["create", "--role", "issuer", "--username", "reg1", "-p", SENTINEL],
    ["create", "--role", "issuer", "--username", "reg1", SENTINEL],
    ["create", "--role", "issuer", "--username", "reg1", "--pass", SENTINEL],
    ["create", "--role", "issuer", "--user", "reg1", "--password-stdin"],
    ["create", "--ro", "issuer", "--username", "reg1", "--password-stdin"],
    ["create", "--role", "issuer", "--username", "reg1", "--password-s"],
    ["create", "--role", "issuer", "--username", "reg1", "--req", "--password-stdin"],
    ["reset-password", "--username", "reg1", "--password", SENTINEL],
    ["audit-repair", "--foo", SENTINEL],
    ["audit-repair", "--acc", SENTINEL],
    ["audit-repair", SENTINEL],
    ["create", "--username", "reg1", "--password-stdin"],
    ["create", "--role", "admin", "--username", SENTINEL, "--password-stdin"],
    ["delete", "--username", SENTINEL],
    ["disable"],
  ],
)
def test_bad_arguments_exit_2_without_echo_tc_ac_1_9_1_14_1_21_2_16_22_11(
  run: Callable[..., Run], tmp_path: Path, argv: list[str]
) -> None:
  """Traceability: TC-AC-2.14."""
  result = run(*argv, stdin=(pw() + "\n").encode())
  assert result.code == 2
  assert SENTINEL not in result.text
  assert not (tmp_path / "acc").exists()


def test_username_taken_any_case_tc_ac_1_10_1_23(run: Callable[..., Run], tmp_path: Path) -> None:
  assert create(run, "Op1", "operator").code == 0
  directory = tmp_path / "acc"
  before = snapshot(directory)
  for name in ("op1", "OP1"):
    result = create(run, name, "operator")
    assert result.code == 1 and "already exists" in result.err
    assert "$argon2" not in result.text
  assert snapshot(directory) == before
  assert [a["username"] for a in accounts(directory)] == ["op1"]


@pytest.mark.parametrize(
  ("password", "ok"),
  [
    ("a" * 11, False),
    ("a" * 12, True),
    ("a" * 128, True),
    ("a" * 129, False),
    ("\U0001f600" * 12, True),
    ("op1op1op1op1", False),
    ("OP1OP1OP1OP1", False),
    ("", False),
  ],
)
def test_password_policy_tc_ac_1_11_1_18_1_24(
  run: Callable[..., Run], tmp_path: Path, password: str, ok: bool
) -> None:
  result = run(
    "create", "--role", "issuer", "--username", "op1op1op1op1", "--password-stdin",
    stdin=password.encode() + b"\n",
  )  # fmt: skip
  assert result.code == (0 if ok else 1)
  if not ok:
    assert not (tmp_path / "acc" / "accounts.json").exists()
    assert password == "" or password not in result.text


def test_invalid_utf8_on_stdin_is_refused_without_echo_tc_ac_1_31(
  run: Callable[..., Run], tmp_path: Path
) -> None:
  result = run(
    "create", "--role", "issuer", "--username", "reg1", "--password-stdin",
    stdin=b"\xff\xfe\xfa-not-utf8-bytes\n",
  )  # fmt: skip
  assert result.code == 1 and "UTF-8" in result.err
  assert "not-utf8-bytes" not in result.text
  assert not (tmp_path / "acc" / "accounts.json").exists()


@pytest.mark.parametrize(
  "username", ["ab", "a" * 65, "-abc", "a b c", "op1\n", "оператор", "", "Kelvin", "bad name!"]
)
def test_invalid_usernames_are_refused_tc_ac_1_12_1_26_1_32(
  run: Callable[..., Run], tmp_path: Path, username: str
) -> None:
  result = run(
    "create", "--role", "issuer", f"--username={username}", "--password-stdin",
    stdin=(pw() + "\n").encode(),
  )  # fmt: skip
  assert result.code == 1
  assert not (tmp_path / "acc" / "accounts.json").exists()


def test_prompt_mismatch_tc_ac_1_13(run: Callable[..., Run], tmp_path: Path) -> None:
  first, second = pw(), pw()
  result = run(
    "create", "--role", "issuer", "--username", "reg1", tty=True, prompts=(first, second)
  )
  assert result.code == 1
  assert first not in result.text and second not in result.text
  assert not (tmp_path / "acc" / "accounts.json").exists()


def test_non_tty_without_flag_never_prompts_tc_ac_1_19(
  run: Callable[..., Run], tmp_path: Path
) -> None:
  stdin = io.BytesIO(b"marker-line\n")
  out, err = io.StringIO(), io.StringIO()
  calls: list[str] = []
  code = cli.main(
    ["--accounts-dir", str(tmp_path / "acc"), "create", "--role", "operator", "--username", "op1"],
    stdin=stdin,
    stdout=out,
    stderr=err,
    getpass=lambda prompt: calls.append(prompt) or "",
    isatty=lambda: False,
    env={},
    hasher=FAST,
    platform="linux",
  )
  assert code == 2 and "--password-stdin" in err.getvalue()
  assert calls == [] and stdin.tell() == 0
  assert not (tmp_path / "acc" / "accounts.json").exists()


@pytest.mark.parametrize("content", [b"{not json", b'{"format_version": 2, "accounts": []}'])
def test_unusable_store_is_exit_2_and_untouched_tc_ac_1_15(
  run: Callable[..., Run], tmp_path: Path, content: bytes
) -> None:
  directory = tmp_path / "acc"
  directory.mkdir(mode=0o700)
  (directory / "accounts.json").write_bytes(content)
  if sys.platform != "win32":
    os.chmod(directory / "accounts.json", 0o600)
  for argv in (["list"], ["disable", "--username", "reg1"]):
    assert run(*argv).code == 2
  assert create(run, "reg1").code == 2
  assert (directory / "accounts.json").read_bytes() == content
  assert sorted(p.name for p in directory.iterdir() if p.name.endswith(".tmp")) == []


def test_lock_timeout_is_exit_2_tc_ac_1_22_2_15_3_17_22_8(
  run: Callable[..., Run], tmp_path: Path
) -> None:
  assert create(run, "reg1").code == 0
  directory = tmp_path / "acc"
  before = snapshot(directory)
  now = [0.0]

  def sleep(seconds: float) -> None:
    now[0] += seconds

  with FileLock(directory / "auth.lock", 30):
    for argv in (
      ["list"],
      ["disable", "--username", "reg1"],
      ["audit-verify"],
      ["audit-repair"],
    ):
      result = run(*argv, clock=lambda: now[0], sleep=sleep)
      assert result.code == 2 and "locked" in result.err, argv
    result = create(run, "reg2")  # the default 10 s wait under the fake clock
  assert snapshot(directory) == before
  assert now[0] >= 10.0


@POSIX
def test_created_modes_tc_ac_1_33(run: Callable[..., Run], tmp_path: Path) -> None:
  assert create(run, "reg1").code == 0
  directory = tmp_path / "acc"
  assert directory.stat().st_mode & 0o777 == 0o700
  for name in ("accounts.json", "audit.log", "auth.lock"):
    assert (directory / name).stat().st_mode & 0o777 == 0o600, name


@POSIX
@pytest.mark.parametrize(
  ("target", "mode"),
  [(".", 0o755), ("accounts.json", 0o644), ("audit.log", 0o666), ("auth.lock", 0o644)],
)
def test_insecure_permissions_exit_2_with_fix_tc_ac_1_17(
  run: Callable[..., Run], tmp_path: Path, target: str, mode: int
) -> None:
  assert create(run, "reg1").code == 0
  directory = tmp_path / "acc"
  os.chmod(directory / target, mode)
  before = snapshot(directory)
  result = create(run, "reg2")
  assert result.code == 2 and "chmod" in result.err
  assert snapshot(directory) == before


@POSIX
def test_symlinked_accounts_file_is_refused_tc_ac_1_17(
  run: Callable[..., Run], tmp_path: Path
) -> None:
  assert create(run, "reg1").code == 0
  directory = tmp_path / "acc"
  real = tmp_path / "elsewhere.json"
  real.write_bytes((directory / "accounts.json").read_bytes())
  (directory / "accounts.json").unlink()
  (directory / "accounts.json").symlink_to(real)
  assert create(run, "reg2").code == 2
  assert real.read_bytes().count(b"reg2") == 0


def test_windows_warning_only_on_windows_tc_ac_1_29_1_30(run: Callable[..., Run]) -> None:
  on_windows = run("list", platform="win32")
  on_posix = run("list", platform="linux")
  assert on_windows.err.count("icacls") == 1
  assert "icacls" not in on_posix.err


def test_audit_failure_rolls_back_tc_ac_1_28_2_17_23_3(
  run: Callable[..., Run], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
  assert create(run, "reg1").code == 0
  directory = tmp_path / "acc"
  before = snapshot(directory)

  def fail(self: AuditLog, fields: dict[str, Any]) -> dict[str, Any]:
    raise OSError(28, "No space left on device")

  monkeypatch.setattr(AuditLog, "append_locked", fail)
  for argv in (
    ["disable", "--username", "reg1"],
    ["enable", "--username", "reg1"],
  ):
    result = run(*argv)
    assert result.code == 2 and "nothing changed" in result.err
  result = run(
    "reset-password", "--username", "reg1", "--password-stdin", stdin=(pw() + "\n").encode()
  )
  assert result.code == 2
  result = create(run, "reg2")
  assert result.code == 2
  assert snapshot(directory) == before


def test_audit_failure_on_first_create_leaves_no_file_tc_ac_1_28(
  run: Callable[..., Run], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
  def fail(self: AuditLog, fields: dict[str, Any]) -> dict[str, Any]:
    raise OSError(5, "I/O error")

  monkeypatch.setattr(AuditLog, "append_locked", fail)
  assert create(run, "reg1").code == 2
  assert not (tmp_path / "acc" / "accounts.json").exists()


# --- list / disable / enable / reset-password (UC-AC-2) ---


def test_list_shows_no_secrets_tc_ac_2_2(run: Callable[..., Run]) -> None:
  for name in ("Reg1", "op1"):
    assert create(run, name).code == 0
  result = run("list")
  assert result.code == 0
  lines = result.out.splitlines()
  assert lines[0] == "account_id\tusername\trole\tstatus\tcreated_at"
  assert [line.split("\t")[1] for line in lines[1:]] == ["reg1", "op1"]
  assert "$argon2" not in result.out and "sessions_valid_after" not in result.out


def test_list_creates_nothing_tc_ac_2_8(run: Callable[..., Run], tmp_path: Path) -> None:
  absent = run("list")
  assert absent.code == 0 and "no accounts" in absent.out
  assert not (tmp_path / "acc").exists()
  (tmp_path / "acc").mkdir(mode=0o700)
  empty = run("list")
  assert empty.code == 0 and list((tmp_path / "acc").iterdir()) == []


def test_disable_bumps_sessions_and_audits_tc_ac_2_3_2_23(
  run: Callable[..., Run], tmp_path: Path, wall: Wall
) -> None:
  assert create(run, "reg1").code == 0
  wall.now = T0 + 5000
  assert run("disable", "--username", "REG1").code == 0
  directory = tmp_path / "acc"
  [account] = accounts(directory)
  assert account["status"] == "disabled"
  assert account["sessions_valid_after"] == T0 + 5001 and account["updated_at"] == T0 + 5000
  entry = audit(directory)[-1]
  assert entry["event"] == "account_disabled" and entry["cli_user"] == "alice"
  assert entry["target_account_id"] == account["account_id"]
  assert entry["account_id"] is None and entry["username"] is None and entry["role"] is None


def test_disable_enable_are_idempotent_and_always_audited_tc_ac_2_19(
  run: Callable[..., Run], tmp_path: Path, wall: Wall
) -> None:
  assert create(run, "reg1").code == 0
  directory = tmp_path / "acc"
  seen = []
  for command in ("disable", "disable", "enable", "enable"):
    wall.now += 1000
    assert run(command, "--username", "reg1").code == 0
    seen.append(accounts(directory)[0]["sessions_valid_after"])
  assert seen[1] > seen[0] and seen[2] == seen[3] == seen[1]
  assert [e["event"] for e in audit(directory)[1:]] == [
    "account_disabled",
    "account_disabled",
    "account_enabled",
    "account_enabled",
  ]
  assert verify_file(directory / "audit.log").ok


def test_disabling_the_last_operator_warns_tc_ac_2_20(run: Callable[..., Run]) -> None:
  assert create(run, "op1", "operator").code == 0
  assert create(run, "op2", "operator").code == 0
  assert "no active operator" not in run("disable", "--username", "op1").err
  result = run("disable", "--username", "op2")
  assert result.code == 0 and "no active operator" in result.err


def test_reset_password_forces_change_and_revokes_tc_ac_2_5(
  run: Callable[..., Run], tmp_path: Path, wall: Wall
) -> None:
  assert create(run, "reg1").code == 0
  directory = tmp_path / "acc"
  old_hash = accounts(directory)[0]["password_hash"]
  wall.now = T0 + 7000
  new_password = pw()
  result = run(
    "reset-password", "--username", "reg1", "--password-stdin",
    stdin=new_password.encode() + b"\n",
  )  # fmt: skip
  assert result.code == 0 and new_password not in result.text
  [account] = accounts(directory)
  assert account["password_hash"] != old_hash and FAST.verify(
    account["password_hash"], new_password
  )
  assert account["must_change_password"] is True
  assert account["sessions_valid_after"] == T0 + 7001
  assert audit(directory)[-1]["event"] == "password_reset"


def test_reset_password_refusals_change_nothing_tc_ac_2_12_2_13_2_18(
  run: Callable[..., Run], tmp_path: Path
) -> None:
  assert create(run, "reg1").code == 0
  directory = tmp_path / "acc"
  before = snapshot(directory)
  weak = run("reset-password", "--username", "reg1", "--password-stdin", stdin=b"short-pw\n")
  assert weak.code == 1
  for name in ("ghost1", "bad name!"):
    for argv in (["disable", "--username", name], ["enable", "--username", name]):
      result = run(*argv)
      assert result.code == 1 and result.err.strip() == "unknown account"
    result = run("reset-password", "--username", name, "--password-stdin", stdin=b"x" * 20)
    assert result.code == 1 and "bad name" not in result.text
  assert snapshot(directory) == before


def test_operators_are_managed_by_the_cli_tc_ac_2_7(run: Callable[..., Run]) -> None:
  assert create(run, "op2", "operator").code == 0
  assert run("disable", "--username", "op2").code == 0
  assert run("enable", "--username", "op2").code == 0
  result = run(
    "reset-password", "--username", "op2", "--password-stdin", stdin=(pw() + "\n").encode()
  )
  assert result.code == 0


def test_disable_on_an_absent_directory_creates_nothing(
  run: Callable[..., Run], tmp_path: Path
) -> None:
  assert run("disable", "--username", "reg1").code == 1
  assert not (tmp_path / "acc").exists()


# --- audit-verify (UC-AC-3) ---------------------------------------------------------------------


def _log_of(run: Callable[..., Run], tmp_path: Path, n: int) -> Path:
  for i in range(n):
    assert create(run, f"user{i:02d}").code == 0
  return tmp_path / "acc" / "audit.log"


def _rewrite_line(path: Path, line_no: int, change: Callable[[dict[str, Any]], None]) -> None:
  lines = path.read_bytes().splitlines(keepends=True)
  entry = json.loads(lines[line_no - 1])
  change(entry)
  lines[line_no - 1] = canonicalize(entry) + b"\n"
  path.write_bytes(b"".join(lines))


def test_verify_counts_and_names_the_head_tc_ac_3_1_3_3(
  run: Callable[..., Run], tmp_path: Path
) -> None:
  """Traceability: TC-AC-13.6."""
  path = _log_of(run, tmp_path, 12)
  before = (digest(path), path.stat().st_mtime_ns)
  result = run("audit-verify")
  assert result.code == 0
  head = json.loads(path.read_bytes().splitlines()[-1])["entry_hash"]
  assert "12 entries" in result.out and head in result.out
  assert (digest(path), path.stat().st_mtime_ns) == before


def test_verify_absent_or_empty_log_tc_ac_3_4(run: Callable[..., Run], tmp_path: Path) -> None:
  assert "0 entries" in run("audit-verify").out
  (tmp_path / "acc").mkdir(mode=0o700)
  (tmp_path / "acc" / "audit.log").write_bytes(b"")
  os.chmod(tmp_path / "acc" / "audit.log", 0o600)  # a store file must be private (POSIX)
  result = run("audit-verify")
  assert result.code == 0 and "0 entries" in result.out


@pytest.mark.parametrize("field", ["username", "outcome", "ts", "status", "source_ip"])
def test_verify_names_an_edited_middle_line_tc_ac_3_7(
  run: Callable[..., Run], tmp_path: Path, field: str
) -> None:
  path = _log_of(run, tmp_path, 12)
  value = {"ts": 1, "status": 200, "outcome": "failure"}.get(field, "forged")
  _rewrite_line(path, 5, lambda entry: entry.__setitem__(field, value))
  result = run("audit-verify")
  assert result.code == 1
  assert "line 5" in result.err and "entry_hash mismatch" in result.err
  assert "audit-repair" not in result.err.replace("do not repair", "")


def test_verify_deleted_and_swapped_lines_tc_ac_3_8_3_9(
  run: Callable[..., Run], tmp_path: Path
) -> None:
  path = _log_of(run, tmp_path, 12)
  lines = path.read_bytes().splitlines(keepends=True)
  path.write_bytes(b"".join(lines[:5] + lines[6:]))
  assert "line 6" in run("audit-verify").err
  lines[3], lines[4] = lines[4], lines[3]
  path.write_bytes(b"".join(lines))
  result = run("audit-verify")
  assert result.code == 1 and "line 4" in result.err


def test_verify_torn_tail_points_to_repair_tc_ac_3_15(
  run: Callable[..., Run], tmp_path: Path
) -> None:
  path = _log_of(run, tmp_path, 3)
  with open(path, "ab") as handle:
    handle.write(b'{"seq":4,"half')
  result = run("audit-verify")
  assert result.code == 1
  assert "line 4" in result.err and "14 bytes" in result.err and "audit-repair" in result.err


def test_verify_bad_last_complete_line_is_tampering_tc_ac_3_16(
  run: Callable[..., Run], tmp_path: Path
) -> None:
  path = _log_of(run, tmp_path, 3)
  _rewrite_line(path, 3, lambda entry: entry.__setitem__("entry_hash", "0" * 64))
  result = run("audit-verify")
  assert result.code == 1 and "line 3" in result.err and "run audit-repair" not in result.err


def test_verify_reports_only_the_first_break_and_blank_lines_tc_ac_3_18_3_21(
  run: Callable[..., Run], tmp_path: Path
) -> None:
  path = _log_of(run, tmp_path, 10)
  for line_no in (3, 7, 9):
    _rewrite_line(path, line_no, lambda entry: entry.__setitem__("ts", 5))
  result = run("audit-verify")
  assert result.code == 1 and "line 3" in result.err and "line 7" not in result.err
  lines = path.read_bytes().splitlines(keepends=True)
  (tmp_path / "acc" / "audit.log").write_bytes(b"".join(lines[:1] + [b"\n"] + lines[1:]))
  assert "line 2" in run("audit-verify").err


@POSIX
def test_verify_unreadable_log_is_exit_2_tc_ac_3_13(
  run: Callable[..., Run], tmp_path: Path
) -> None:
  path = _log_of(run, tmp_path, 2)
  os.chmod(path, 0o000)
  try:
    if os.access(path, os.R_OK):
      pytest.skip("running as root")
    assert run("audit-verify").code == 2
  finally:
    os.chmod(path, 0o600)


# --- audit-repair (UC-AC-22) ---


def test_repair_cuts_only_the_fragment_tc_ac_22_1_22_16(
  run: Callable[..., Run], tmp_path: Path
) -> None:
  path = _log_of(run, tmp_path, 6)
  prefix = path.read_bytes()
  last = json.loads(prefix.splitlines()[-1])
  fragment = b'{"seq":7,"torn-write-fragment-of-a-line-xxxxxxxxxxxxxxxxx'
  with open(path, "ab") as handle:
    handle.write(fragment)
  assert run("audit-verify").code == 1
  result = run("audit-repair")
  assert result.code == 0 and f"{len(fragment)} bytes" in result.out
  data = path.read_bytes()
  assert data.startswith(prefix)
  marker = json.loads(data[len(prefix) :])
  assert marker["event"] == "audit_tail_repaired" and marker["seq"] == 7
  assert marker["prev_hash"] == last["entry_hash"] and marker["removed_bytes"] == len(fragment)
  assert marker["cli_user"] == "alice" and marker["account_id"] is None
  assert run("audit-verify").code == 0
  again = run("audit-repair")  # TC-AC-22.13
  assert again.code == 0 and "no repair needed" in again.out
  assert path.read_bytes() == data


def test_repair_nothing_to_do_tc_ac_22_3(run: Callable[..., Run], tmp_path: Path) -> None:
  assert "no repair needed" in run("audit-repair").out  # absent directory
  path = _log_of(run, tmp_path, 2)
  before = digest(path)
  assert "no repair needed" in run("audit-repair").out
  assert digest(path) == before


def test_repair_of_a_torn_first_entry_tc_ac_22_4(run: Callable[..., Run], tmp_path: Path) -> None:
  directory = tmp_path / "acc"
  directory.mkdir(mode=0o700)
  (directory / "audit.log").write_bytes(b'{"seq":1,"ev')
  os.chmod(directory / "audit.log", 0o600)
  assert run("audit-repair").code == 0
  [marker] = audit(directory)
  assert marker["seq"] == 1 and marker["prev_hash"] == "0" * 64


def test_repair_refuses_tampering_tc_ac_22_6_22_7(run: Callable[..., Run], tmp_path: Path) -> None:
  path = _log_of(run, tmp_path, 6)
  _rewrite_line(path, 6, lambda entry: entry.__setitem__("ts", 9))
  before = digest(path)
  result = run("audit-repair")
  assert result.code == 1 and "archive" in result.err and digest(path) == before

  path.write_bytes(b"")
  for i in range(6):
    assert create(run, f"again{i}").code == 0
  _rewrite_line(path, 3, lambda entry: entry.__setitem__("ts", 9))
  with open(path, "ab") as handle:
    handle.write(b"torn")
  before = digest(path)
  result = run("audit-repair")
  assert result.code == 1 and "line 3" in result.err and digest(path) == before


def test_repair_marker_failure_is_exit_2_tc_ac_22_10(
  run: Callable[..., Run], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
  path = _log_of(run, tmp_path, 2)
  with open(path, "ab") as handle:
    handle.write(b"fragment")

  def fail(self: AuditLog, tail: object, fields: dict[str, Any]) -> dict[str, Any]:
    raise OSError(28, "No space left on device")

  with monkeypatch.context() as patch:
    patch.setattr(AuditLog, "_write", fail)
    result = run("audit-repair")
  assert result.code == 2 and "8 bytes" in result.err and "missing" in result.err
  assert run("audit-verify").code == 0
  assert "no repair needed" in run("audit-repair").out


def test_repair_counts_bytes_of_a_split_character_tc_ac_22_12(
  run: Callable[..., Run], tmp_path: Path
) -> None:
  path = _log_of(run, tmp_path, 1)
  fragment = '{"x":"é'.encode()[:-1]  # cuts the two-byte character in half
  with open(path, "ab") as handle:
    handle.write(fragment)
  assert run("audit-repair").code == 0
  assert audit(tmp_path / "acc")[-1]["removed_bytes"] == len(fragment)


def test_repair_removes_a_complete_entry_without_newline_tc_ac_22_14(
  run: Callable[..., Run], tmp_path: Path
) -> None:
  path = _log_of(run, tmp_path, 2)
  lines = path.read_bytes().splitlines(keepends=True)
  path.write_bytes(lines[0] + lines[1].rstrip(b"\n"))
  assert run("audit-repair").code == 0
  assert audit(tmp_path / "acc")[-1]["removed_bytes"] == len(lines[1]) - 1


# --- real processes ------------------------------------------------------------------------------


def _subprocess(args: list[str], stdin: bytes, env: dict[str, str] | None = None) -> Any:
  return subprocess.run(
    [sys.executable, "-m", "node.accounts", *args],
    input=stdin,
    capture_output=True,
    timeout=120,
    env={**os.environ, "PYTHONPATH": str(SRC), **(env or {})},
  )


def test_subprocess_create_and_argv_password_tc_ac_1_3_1_9(tmp_path: Path) -> None:
  password = pw()
  directory = str(tmp_path / "acc")
  done = _subprocess(
    ["--accounts-dir", directory, "create", "--role", "operator", "--username", "op1",
     "--password-stdin"],
    password.encode() + b"\n",
  )  # fmt: skip
  assert done.returncode == 0, done.stderr
  assert password.encode() not in done.stdout + done.stderr
  listed = _subprocess(["--accounts-dir", directory, "list"], b"")
  assert b"op1" in listed.stdout and b"$argon2" not in listed.stdout
  refused = _subprocess(
    ["--accounts-dir", directory, "create", "--role", "issuer", "--username", "x1y", "--password",
     SENTINEL],
    b"",
  )  # fmt: skip
  assert refused.returncode == 2 and SENTINEL.encode() not in refused.stdout + refused.stderr


def test_subprocess_non_tty_without_flag_exits_2(tmp_path: Path) -> None:
  done = _subprocess(
    ["--accounts-dir", str(tmp_path / "acc"), "create", "--role", "operator", "--username", "op1"],
    b"some-line\n",
  )
  assert done.returncode == 2 and b"--password-stdin" in done.stderr


@pytest.mark.parametrize("same", [True, False])
def test_two_concurrent_creates_lose_nothing_tc_ac_1_27(tmp_path: Path, same: bool) -> None:
  directory = str(tmp_path / "acc")
  names = ["racer1", "racer1" if same else "racer2"]
  results: list[int] = []

  def go(name: str) -> None:
    done = _subprocess(
      ["--accounts-dir", directory, "create", "--role", "issuer", "--username", name,
       "--password-stdin"],
      (pw() + "\n").encode(),
    )  # fmt: skip
    results.append(done.returncode)

  threads = [threading.Thread(target=go, args=(name,)) for name in names]
  for thread in threads:
    thread.start()
  for thread in threads:
    thread.join(timeout=150)
  assert sorted(results) == ([0, 1] if same else [0, 0])
  assert len(accounts(Path(directory))) == (1 if same else 2)
  assert verify_file(Path(directory) / "audit.log").ok


@pytest.mark.slow
def test_real_lock_wait_is_ten_seconds_tc_ac_1_22(tmp_path: Path) -> None:
  directory = tmp_path / "acc"
  directory.mkdir(mode=0o700)
  with FileLock(directory / "auth.lock", 1):
    start = time.monotonic()
    done = _subprocess(["--accounts-dir", str(directory), "audit-verify"], b"")
    elapsed = time.monotonic() - start
  assert done.returncode == 2 and 9.5 <= elapsed < 60


def test_end_of_input_at_the_prompt_is_exit_2(tmp_path: Path) -> None:
  def eof(prompt: str) -> str:
    raise EOFError

  err = io.StringIO()
  code = cli.main(
    ["--accounts-dir", str(tmp_path / "acc"), "create", "--role", "issuer", "--username", "reg1"],
    stdin=io.BytesIO(b""),
    stdout=io.StringIO(),
    stderr=err,
    getpass=eof,
    isatty=lambda: True,
    env={},
    hasher=FAST,
    platform="linux",
  )
  assert code == 2 and "no password" in err.getvalue()
  assert not (tmp_path / "acc" / "accounts.json").exists()
