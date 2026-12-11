"""`python -m node.accounts` — offline administration of the local accounts store (PRD §3b FR-3).

Exit codes: 0 success, 1 refused operation (username taken, weak password, unknown account,
prompt mismatch, tampered audit log), 2 usage or store error (including a failed audit append).
Passwords are never taken from argv and never printed; argument errors never echo values.
"""

from __future__ import annotations

import argparse
import getpass as getpass_module
import os
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, NoReturn

from node.accounts.audit import (
  AuditLog,
  Event,
  MarkerMissing,
  TamperedLine,
  make_entry,
  verify_file,
)
from node.accounts.fileio import LockTimeout, check_permissions, ensure_dir_0700
from node.accounts.model import (
  Account,
  InvalidUsernameError,
  PasswordPolicyError,
  Role,
  Status,
  check_password,
  has_lone_surrogate,
  normalize_username,
)
from node.accounts.passwords import Hasher, make_hasher
from node.accounts.store import (
  ACCOUNTS_FILE,
  AccountNotFound,
  AccountStore,
  AuditFailed,
  StateUncertain,
  StoreProblem,
  UsernameTaken,
  create_account,
  reset_password,
  set_status,
)

OK, REFUSED, ERROR = 0, 1, 2
CLI_LOCK_TIMEOUT_S = 10.0
AUDIT_FILE = "audit.log"
MAX_STDIN_LINE = 2048  # bytes; any longer line is far beyond 128 code points anyway
WINDOWS_WARNING = (
  "WARNING: file permissions of the accounts store are not checked on Windows; restrict "
  "access to the directory with icacls (see README)"
)


class _Exit(Exception):
  def __init__(self, code: int, message: str) -> None:
    super().__init__(message)
    self.code = code


class _Parser(argparse.ArgumentParser):
  """Never echoes an argument value: a password typed as an argument must not be printed."""

  def error(self, message: str) -> NoReturn:
    raise _Exit(ERROR, "invalid arguments (values are not shown); see --help")


@dataclass
class _Io:
  stdin: IO[bytes]
  stdout: IO[str]
  stderr: IO[str]
  getpass: Callable[[str], str]
  isatty: Callable[[], bool]


def _parser() -> _Parser:
  parser = _Parser(prog="python -m node.accounts", allow_abbrev=False)
  parser.add_argument(
    "--accounts-dir", help="default: $ACCOUNTS_DIR, else <CHAIN_PATH dir>/accounts"
  )
  sub = parser.add_subparsers(dest="command", required=True, parser_class=_Parser)

  def command(name: str, help_text: str) -> _Parser:
    child: _Parser = sub.add_parser(name, help=help_text, allow_abbrev=False)
    child.add_argument("--accounts-dir", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    return child

  create = command("create", "create an account")
  create.add_argument("--role", required=True, choices=[r.value for r in Role])
  create.add_argument("--username", required=True)
  create.add_argument("--password-stdin", action="store_true")
  create.add_argument("--require-password-change", action="store_true")
  command("list", "list accounts (never shows password hashes)")
  for name in ("disable", "enable"):
    command(name, f"{name} an account (idempotent)").add_argument("--username", required=True)
  reset = command("reset-password", "set a new password; forces a change at next login")
  reset.add_argument("--username", required=True)
  reset.add_argument("--password-stdin", action="store_true")
  command("audit-verify", "verify the hash chain of audit.log")
  command("audit-repair", "cut an incomplete final fragment of audit.log")
  return parser


def _accounts_dir(flag: str | None, env: Mapping[str, str]) -> Path:
  if flag:
    return Path(flag)
  if env.get("ACCOUNTS_DIR", "").strip():
    return Path(env["ACCOUNTS_DIR"].strip())
  if env.get("CHAIN_PATH", "").strip():
    return Path(env["CHAIN_PATH"].strip()).parent / "accounts"
  raise _Exit(ERROR, "no accounts directory: use --accounts-dir, ACCOUNTS_DIR or CHAIN_PATH")


def _read_password(io: _Io, from_stdin: bool, username: str) -> str:
  if from_stdin:
    raw = io.stdin.readline(MAX_STDIN_LINE)
    raw = raw.removesuffix(b"\n").removesuffix(b"\r")  # only the line ending is stripped
    try:
      password = raw.decode("utf-8")
    except UnicodeDecodeError:
      raise _Exit(REFUSED, "standard input is not valid UTF-8") from None
  else:
    if not io.isatty():
      raise _Exit(
        ERROR, "standard input is not a terminal: pass the password with --password-stdin"
      )
    try:
      password = io.getpass("New password: ")
      repeated = io.getpass("Repeat password: ")
    except EOFError:
      raise _Exit(ERROR, "no password entered; nothing changed") from None
    if repeated != password:
      raise _Exit(REFUSED, "the two passwords differ; nothing changed")
  if has_lone_surrogate(password):
    raise _Exit(REFUSED, "the password contains invalid characters")
  try:
    check_password(password, username)
  except PasswordPolicyError as exc:
    raise _Exit(REFUSED, str(exc)) from None
  return password


def _username(raw: str, *, unknown_on_invalid: bool) -> str:
  try:
    return normalize_username(raw)
  except InvalidUsernameError:
    if unknown_on_invalid:  # D-9: an invalid name is just an unknown account
      raise _Exit(REFUSED, "unknown account") from None
    raise _Exit(
      REFUSED,
      "invalid username: 3-64 ASCII letters, digits, '.', '_' or '-' (first a letter or digit)",
    ) from None


def _id_of(accounts: tuple[Account, ...], username: str) -> str:
  for account in accounts:
    if account.username == username:
      return account.account_id
  raise AccountNotFound("unknown account")


def _iso(ms: int) -> str:
  return (
    datetime.fromtimestamp(ms / 1000, UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")
  )


def main(
  argv: Sequence[str] | None = None,
  *,
  stdin: IO[bytes] | None = None,
  stdout: IO[str] | None = None,
  stderr: IO[str] | None = None,
  getpass: Callable[[str], str] = getpass_module.getpass,
  isatty: Callable[[], bool] | None = None,
  env: Mapping[str, str] | None = None,
  wall_ms: Callable[[], int] = lambda: time.time_ns() // 1_000_000,
  lock_timeout_s: float = CLI_LOCK_TIMEOUT_S,
  clock: Callable[[], float] | None = None,
  sleep: Callable[[float], None] | None = None,
  hasher: Hasher | None = None,
  cli_user: Callable[[], str] | None = None,
  platform: str = sys.platform,
) -> int:
  in_stream = stdin if stdin is not None else sys.stdin.buffer
  io = _Io(
    stdin=in_stream,
    stdout=stdout or sys.stdout,
    stderr=stderr or sys.stderr,
    getpass=getpass,
    isatty=isatty or (lambda: in_stream.isatty()),
  )
  try:
    args = _parser().parse_args(argv)
  except _Exit as exc:
    print(exc, file=io.stderr)
    return exc.code
  except SystemExit as exc:  # --help
    return exc.code if isinstance(exc.code, int) else OK
  try:
    directory = _accounts_dir(args.accounts_dir, os.environ if env is None else env)
    if platform == "win32":
      print(WINDOWS_WARNING, file=io.stderr)
    runner = _Runner(io, directory, wall_ms, lock_timeout_s, clock, sleep, hasher, cli_user)
    return runner.run(args)
  except _Exit as exc:
    print(exc, file=io.stderr)
    return exc.code
  except LockTimeout:
    print(
      f"the accounts store is locked by another process (waited {lock_timeout_s:g} s)",
      file=io.stderr,
    )
    return ERROR
  except StoreProblem as exc:
    print(exc, file=io.stderr)
    return ERROR
  except StateUncertain:
    print("audit append and rollback both failed: the account state is UNCERTAIN", file=io.stderr)
    return ERROR
  except AuditFailed:
    print(
      "the audit entry could not be written; nothing changed (run audit-verify)", file=io.stderr
    )
    return ERROR
  except OSError as exc:
    print(f"accounts store I/O error: {exc.strerror or type(exc).__name__}", file=io.stderr)
    return ERROR


def _os_user() -> str:
  try:
    return getpass_module.getuser()
  except (KeyError, OSError):  # e.g. a container uid without a passwd entry
    return f"uid:{os.getuid()}" if hasattr(os, "getuid") else "unknown"


class _Runner:
  def __init__(
    self,
    io: _Io,
    directory: Path,
    wall_ms: Callable[[], int],
    lock_timeout_s: float,
    clock: Callable[[], float] | None,
    sleep: Callable[[float], None] | None,
    hasher: Hasher | None,
    cli_user: Callable[[], str] | None,
  ) -> None:
    self.io = io
    self.directory = directory
    self.wall_ms = wall_ms
    self.store = AccountStore(
      directory, lock_timeout_s, wall_ms, lock_clock=clock, lock_sleep=sleep
    )
    self.audit = AuditLog(directory / AUDIT_FILE, self.store.lock, wall_ms)
    self._hasher = hasher
    self._cli_user = cli_user or _os_user

  def out(self, text: str) -> None:
    print(text, file=self.io.stdout)

  def run(self, args: argparse.Namespace) -> int:
    if not self.directory.exists():  # read-only commands must not create anything
      if args.command == "create":
        ensure_dir_0700(self.directory)
      elif args.command == "list":
        self.out("no accounts")
        return OK
      elif args.command == "audit-verify":
        self.out("audit.log OK: 0 entries")
        return OK
      elif args.command == "audit-repair":
        self.out("no repair needed")
        return OK
      else:
        _username(args.username, unknown_on_invalid=True)
        raise _Exit(REFUSED, "unknown account")
    report = check_permissions(self.directory)
    if report.status == "insecure":
      raise _Exit(ERROR, "insecure accounts store:\n  " + "\n  ".join(report.problems))
    handler = getattr(self, "cmd_" + args.command.replace("-", "_"))
    result: int = handler(args)
    return result

  def _hash(self, password: str) -> str:
    if self._hasher is None:
      self._hasher = make_hasher()
    return self._hasher.hash(password)

  def _audited(self, event: Event) -> Callable[[Account], object]:
    def append(account: Account) -> object:
      return self.audit.append_locked(
        make_entry(
          event=event,
          ts=self.wall_ms(),
          outcome="success",
          cli_user=self._cli_user(),
          target_account_id=account.account_id,
        )
      )

    return append

  def cmd_create(self, args: argparse.Namespace) -> int:
    username = _username(args.username, unknown_on_invalid=False)
    password_hash = self._hash(_read_password(self.io, args.password_stdin, username))
    try:
      account = self.store.mutate(
        lambda accounts: create_account(
          accounts,
          username=username,
          role=Role(args.role),
          password_hash=password_hash,
          must_change_password=args.require_password_change,
          created_by="cli",
          now_ms=self.wall_ms(),
        ),
        self._audited(Event.ACCOUNT_CREATED),
      )
    except UsernameTaken:
      raise _Exit(REFUSED, "username already exists; nothing changed") from None
    self.out(
      f"created account_id={account.account_id} username={account.username} role={account.role}"
    )
    return OK

  def cmd_list(self, args: argparse.Namespace) -> int:
    if not (self.directory / ACCOUNTS_FILE).exists():
      self.out("no accounts")
      return OK
    accounts = self.store.read().accounts
    if not accounts:
      self.out("no accounts")
      return OK
    self.out("account_id\tusername\trole\tstatus\tcreated_at")
    for a in accounts:
      self.out(f"{a.account_id}\t{a.username}\t{a.role}\t{a.status}\t{_iso(a.created_at)}")
    return OK

  def _change(
    self,
    args: argparse.Namespace,
    event: Event,
    apply: Callable[..., tuple[tuple[Account, ...], Account]],
  ) -> Account:
    username = _username(args.username, unknown_on_invalid=True)
    try:
      return self.store.mutate(
        lambda accounts: apply(accounts, _id_of(accounts, username)), self._audited(event)
      )
    except AccountNotFound:
      raise _Exit(REFUSED, "unknown account") from None

  def cmd_disable(self, args: argparse.Namespace) -> int:
    remaining: list[int] = []

    def apply(
      accounts: tuple[Account, ...], account_id: str
    ) -> tuple[tuple[Account, ...], Account]:
      updated, account = set_status(accounts, account_id, Status.DISABLED, now_ms=self.wall_ms())
      remaining.append(sum(a.role is Role.OPERATOR and a.status is Status.ACTIVE for a in updated))
      return updated, account

    account = self._change(args, Event.ACCOUNT_DISABLED, apply)
    self.out(f"disabled account_id={account.account_id} username={account.username}")
    if account.role is Role.OPERATOR and remaining and remaining[-1] == 0:
      print(
        "WARNING: no active operator account remains; create one with "
        "python -m node.accounts create --role operator",
        file=self.io.stderr,
      )
    return OK

  def cmd_enable(self, args: argparse.Namespace) -> int:
    account = self._change(
      args,
      Event.ACCOUNT_ENABLED,
      lambda accounts, account_id: set_status(
        accounts, account_id, Status.ACTIVE, now_ms=self.wall_ms()
      ),
    )
    self.out(f"enabled account_id={account.account_id} username={account.username}")
    return OK

  def cmd_reset_password(self, args: argparse.Namespace) -> int:
    username = _username(args.username, unknown_on_invalid=True)
    existing = {a.username for a in self.store.read().accounts}
    if username not in existing:  # refuse before asking for a password
      raise _Exit(REFUSED, "unknown account")
    password_hash = self._hash(_read_password(self.io, args.password_stdin, username))
    account = self._change(
      args,
      Event.PASSWORD_RESET,
      lambda accounts, account_id: reset_password(
        accounts, account_id, password_hash, now_ms=self.wall_ms()
      ),
    )
    self.out(f"password reset for username={account.username}; a change is required at next login")
    return OK

  def cmd_audit_verify(self, args: argparse.Namespace) -> int:
    with self.store.lock():
      result = verify_file(self.audit.path)
    if result.ok:
      self.out(f"audit.log OK: {result.line_no} entries, head {result.head_hash}")
      return OK
    if result.reason == "torn tail":
      raise _Exit(
        REFUSED,
        f"audit.log has a damaged tail at line {result.line_no} ({result.fragment} bytes without "
        "a final newline); run audit-repair",
      )
    raise _Exit(
      REFUSED,
      f"audit.log is broken at line {result.line_no}: {result.reason} (possible tampering; do not "
      "repair, archive the file as described in the README)",
    )

  def cmd_audit_repair(self, args: argparse.Namespace) -> int:
    try:
      removed = self.audit.repair_tail(self._cli_user())
    except TamperedLine as exc:
      raise _Exit(
        REFUSED,
        f"{exc}; this is not a torn write and is NOT "
        "repaired: archive the file and start a new one (README runbook)",
      ) from None
    except MarkerMissing as exc:
      raise _Exit(
        ERROR,
        f"a fragment of {exc.removed_bytes} bytes was removed but the audit_tail_repaired entry "
        "is missing; record the repair manually",
      ) from None
    if removed == 0:
      self.out("no repair needed")
    else:
      self.out(f"removed an incomplete final fragment of {removed} bytes; marker entry appended")
    return OK
