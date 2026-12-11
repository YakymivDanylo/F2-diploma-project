"""Slice 3b-4: account store and session file (PRD §3b FR-6, FR-11, FR-15.7; UC-AC-23, UC-AC-24).

Store-level forms of TC-AC-23.1-23.5, 23.8-23.11, 24.5, 24.6, 7.20, 4.10, 4.11 (B-2), 4.14, 4.15.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import stat
import sys
import uuid
from pathlib import Path

import pytest

from node.accounts import store as store_mod
from node.accounts.fileio import DurabilityUnknown
from node.accounts.model import Account, Role, Session, Status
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

POSIX = pytest.mark.skipif(sys.platform == "win32", reason="POSIX modes")
HASH = (
  "$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaA"
)


class Wall:
  def __init__(self) -> None:
    self.ms = 1_765_000_000_000

  def __call__(self) -> int:
    return self.ms


def _store(tmp_path: Path, wall: Wall | None = None) -> AccountStore:
  return AccountStore(tmp_path, lock_timeout_s=2.0, wall_ms=wall or Wall())


def _create(name: str, role: Role = Role.ISSUER, now: int = 1_000):  # type: ignore[no-untyped-def]
  def fn(accounts: tuple[Account, ...]) -> tuple[tuple[Account, ...], Account]:
    return create_account(
      accounts,
      username=name,
      role=role,
      password_hash=HASH,
      must_change_password=False,
      created_by="cli",
      now_ms=now,
    )

  return fn


def _sha(path: Path) -> str:
  return hashlib.sha256(path.read_bytes()).hexdigest()


def _audited(log: list[object]):  # type: ignore[no-untyped-def]
  return log.append


# --- read ---------------------------------------------------------------------------------


def test_missing_accounts_file_is_an_empty_store(tmp_path: Path) -> None:
  """Traceability: TC-AC-4.4."""
  snap = _store(tmp_path).read()
  assert snap.accounts == () and snap.change_key is None


def test_round_trip_and_snapshot_key(tmp_path: Path) -> None:
  store = _store(tmp_path)
  log: list[object] = []
  created = store.mutate(_create("reg1"), log.append)
  assert log == [created]
  snap = store.read()
  assert snap.accounts == (created,)
  assert snap.change_key is not None
  data = json.loads((tmp_path / "accounts.json").read_bytes())
  assert data["format_version"] == 1
  assert set(data["accounts"][0]) == {
    "account_id",
    "username",
    "role",
    "password_hash",
    "status",
    "must_change_password",
    "sessions_valid_after",
    "created_at",
    "created_by",
    "updated_at",
  }


@pytest.mark.parametrize(
  ("content", "cause"),
  [
    (b"not json", "not_json"),
    (b"[]", "schema"),
    (b'{"format_version": 2, "accounts": []}', "format_version"),
    (b'{"format_version": true, "accounts": []}', "format_version"),
    (b'{"format_version": 1}', "schema"),
    (b'{"format_version": 1, "accounts": [{"username": "x"}]}', "schema"),
    (b'{"format_version": 1, "format_version": 1, "accounts": []}', "schema"),
  ],
)
def test_invalid_accounts_file_is_a_store_problem(
  tmp_path: Path, content: bytes, cause: str
) -> None:
  (tmp_path / "accounts.json").write_bytes(content)
  with pytest.raises(StoreProblem) as info:
    _store(tmp_path).read()
  assert info.value.cause == cause


def _record(**overrides: object) -> dict[str, object]:
  values: dict[str, object] = {
    "account_id": str(uuid.uuid4()),
    "username": "reg1",
    "role": "issuer",
    "password_hash": HASH,
    "status": "active",
    "must_change_password": False,
    "sessions_valid_after": 0,
    "created_at": 1,
    "created_by": "cli",
    "updated_at": 1,
  }
  values.update(overrides)
  return values


@pytest.mark.parametrize(
  "bad",
  [
    {"username": "Reg1"},  # not lower case
    {"username": "a"},
    {"role": "admin"},
    {"status": "locked"},
    {"must_change_password": 1},
    {"created_at": True},
    {"created_at": -1},
    {"account_id": "not-a-uuid"},
    {"created_by": "someone"},
    {"password_hash": 5},
  ],
)
def test_record_schema_violations(tmp_path: Path, bad: dict[str, object]) -> None:
  data = {"format_version": 1, "accounts": [_record(**bad)]}
  (tmp_path / "accounts.json").write_text(json.dumps(data), encoding="utf-8")
  with pytest.raises(StoreProblem) as info:
    _store(tmp_path).read()
  assert info.value.cause == "schema"
  assert HASH not in str(info.value)


def test_duplicate_usernames_or_ids_are_a_problem(tmp_path: Path) -> None:
  same_id = str(uuid.uuid4())
  for accounts in (
    [_record(), _record()],
    [_record(account_id=same_id), _record(account_id=same_id, username="reg2")],
  ):
    data = {"format_version": 1, "accounts": accounts}
    (tmp_path / "accounts.json").write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(StoreProblem) as info:
      _store(tmp_path).read()
    assert info.value.cause == "duplicate"


def test_missing_directory_is_a_store_problem(tmp_path: Path) -> None:
  with pytest.raises(StoreProblem) as info:
    _store(tmp_path / "absent").read()
  assert info.value.cause == "unavailable"


@POSIX
def test_symlinked_accounts_file_is_refused(tmp_path: Path) -> None:
  target = tmp_path / "elsewhere.json"
  target.write_text('{"format_version": 1, "accounts": []}', encoding="utf-8")
  (tmp_path / "accounts.json").symlink_to(target)
  with pytest.raises(StoreProblem) as info:
    _store(tmp_path).read()
  assert info.value.cause == "symlink"


# --- mutate: freshness (TC-AC-24.5, 24.6, 7.20) ----------------------------------------------


def test_concurrent_writer_change_survives_tc_ac_24_5(tmp_path: Path) -> None:
  node, cli = _store(tmp_path), _store(tmp_path)
  stale = node.read()  # the node handler started before the CLI wrote
  cli.mutate(_create("reg2"), lambda _: None)
  node.mutate(_create("reg3"), lambda _: None)
  names = {a.username for a in node.read().accounts}
  assert names == {"reg2", "reg3"}
  assert stale.accounts == ()


def test_change_key_changes_even_with_equal_size_and_mtime_tc_ac_24_6(tmp_path: Path) -> None:
  store = _store(tmp_path)
  store.mutate(_create("reg1"), lambda _: None)
  path = tmp_path / "accounts.json"
  before = store.read()
  st = path.stat()
  # Replace with same-length content (other username) and force the old mtime.
  data = json.loads(path.read_bytes())
  data["accounts"][0]["username"] = "reg2"
  store_mod.atomic_write(path, json.dumps(data).encode())
  os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
  after = store.read()
  assert after.accounts[0].username == "reg2"
  assert after.change_key != before.change_key
  assert store.current_key() == after.change_key


# --- mutate: atomic state change with audit (TC-AC-23.x) ----------------------------------------


def test_audit_failure_restores_the_previous_bytes(tmp_path: Path) -> None:
  store = _store(tmp_path)
  store.mutate(_create("reg1"), lambda _: None)
  path = tmp_path / "accounts.json"
  before = _sha(path)

  def failing_audit(_: object) -> None:
    raise OSError(28, "ENOSPC")

  with pytest.raises(AuditFailed):
    store.mutate(_create("reg2"), failing_audit)
  assert _sha(path) == before


def test_audit_failure_on_first_write_removes_the_file(tmp_path: Path) -> None:
  def failing_audit(_: object) -> None:
    raise RuntimeError("audit down")

  with pytest.raises(AuditFailed):
    _store(tmp_path).mutate(_create("reg1"), failing_audit)
  assert not (tmp_path / "accounts.json").exists()


def test_double_failure_is_state_uncertain_d10(
  tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
  store = _store(tmp_path)
  store.mutate(_create("reg1"), lambda _: None)
  calls = {"n": 0}
  real = store_mod.atomic_write

  def write_then_fail(path: Path, data: bytes) -> None:
    calls["n"] += 1
    if calls["n"] == 2:  # the restore
      raise OSError(5, "EIO")
    real(path, data)

  monkeypatch.setattr(store_mod, "atomic_write", write_then_fail)

  def failing_audit(_: object) -> None:
    raise OSError(28, "ENOSPC")

  with pytest.raises(StateUncertain):
    store.mutate(_create("reg2"), failing_audit)


def test_write_failure_changes_nothing_and_skips_audit(
  tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
  """Traceability: TC-AC-23.11."""
  store = _store(tmp_path)
  store.mutate(_create("reg1"), lambda _: None)
  before = _sha(tmp_path / "accounts.json")

  def failing_write(path: Path, data: bytes) -> None:
    raise OSError(28, "ENOSPC")

  monkeypatch.setattr(store_mod, "atomic_write", failing_write)
  audited: list[object] = []
  with pytest.raises(StoreProblem) as info:
    store.mutate(_create("reg2"), audited.append)
  assert info.value.cause == "write_failed"
  assert audited == []
  assert _sha(tmp_path / "accounts.json") == before


def test_durability_unknown_counts_as_written_and_is_audited(
  tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
  store = _store(tmp_path)
  real = store_mod.atomic_write

  def replaced_but_dir_fsync_failed(path: Path, data: bytes) -> None:
    real(path, data)
    raise DurabilityUnknown(5, "dir fsync")

  monkeypatch.setattr(store_mod, "atomic_write", replaced_but_dir_fsync_failed)
  audited: list[object] = []
  store.mutate(_create("reg1"), audited.append)
  assert len(audited) == 1
  monkeypatch.undo()
  assert [a.username for a in store.read().accounts] == ["reg1"]


def test_failing_operation_writes_nothing(tmp_path: Path) -> None:
  store = _store(tmp_path)
  store.mutate(_create("reg1"), lambda _: None)
  before = _sha(tmp_path / "accounts.json")
  audited: list[object] = []
  with pytest.raises(UsernameTaken):
    store.mutate(_create("reg1"), audited.append)
  assert audited == [] and _sha(tmp_path / "accounts.json") == before


@POSIX
def test_written_files_are_0600(tmp_path: Path) -> None:
  store = _store(tmp_path)
  store.mutate(_create("reg1"), lambda _: None)
  assert stat.S_IMODE((tmp_path / "accounts.json").stat().st_mode) == 0o600


def test_temp_file_leftovers_are_cleaned(tmp_path: Path) -> None:
  (tmp_path / ".accounts.json.abc123.tmp").write_bytes(b"secret hash")
  (tmp_path / ".sessions.json.def456.tmp").write_bytes(b"x")
  (tmp_path / "unrelated.tmp").write_bytes(b"keep")
  assert _store(tmp_path).cleanup_temp_files() == 2
  assert sorted(p.name for p in tmp_path.iterdir() if p.suffix == ".tmp") == ["unrelated.tmp"]


# --- pure operations -------------------------------------------------------------------------


def _one(**kw: object) -> tuple[Account, ...]:
  accounts, _ = create_account(
    (),
    username=str(kw.get("username", "reg1")),
    role=Role.ISSUER,
    password_hash=HASH,
    must_change_password=False,
    created_by="cli",
    now_ms=1_000,
  )
  return accounts


def test_create_account_fields_and_taken_username() -> None:
  accounts, created = create_account(
    (),
    username="reg1",
    role=Role.OPERATOR,
    password_hash=HASH,
    must_change_password=True,
    created_by="cli",
    now_ms=5,
  )
  assert accounts == (created,)
  assert uuid.UUID(created.account_id).version == 4
  assert (created.status, created.must_change_password) == (Status.ACTIVE, True)
  assert created.created_at == created.updated_at == created.sessions_valid_after == 5
  with pytest.raises(UsernameTaken):
    create_account(
      accounts,
      username="reg1",
      role=Role.ISSUER,
      password_hash=HASH,
      must_change_password=False,
      created_by="cli",
      now_ms=6,
    )


def test_disable_is_idempotent_and_always_bumps_sessions() -> None:
  accounts = _one()
  aid = accounts[0].account_id
  accounts, first = set_status(accounts, aid, Status.DISABLED, now_ms=100)
  assert (first.status, first.sessions_valid_after) == (Status.DISABLED, 101)
  accounts, again = set_status(accounts, aid, Status.DISABLED, now_ms=200)
  assert (again.status, again.sessions_valid_after) == (Status.DISABLED, 201)
  accounts, enabled = set_status(accounts, aid, Status.ACTIVE, now_ms=300)
  assert enabled.status is Status.ACTIVE and enabled.sessions_valid_after == 201
  assert enabled.updated_at == 300


def test_reset_and_change_password() -> None:
  accounts = _one()
  aid = accounts[0].account_id
  accounts, reset = reset_password(accounts, aid, "new-hash-1", now_ms=10)
  assert reset.must_change_password is True and reset.sessions_valid_after == 11
  assert reset.password_hash == "new-hash-1"
  accounts, changed = change_password(accounts, aid, "new-hash-2", now_ms=20)
  assert changed.must_change_password is False and changed.sessions_valid_after == 21
  accounts, rehashed = set_hash(accounts, aid, "new-hash-3", now_ms=30)
  assert rehashed.sessions_valid_after == 21  # a transparent rehash revokes nothing
  assert rehashed.password_hash == "new-hash-3"


def test_unknown_account_id() -> None:
  with pytest.raises(AccountNotFound):
    set_status(_one(), str(uuid.uuid4()), Status.DISABLED, now_ms=1)


# --- SessionFile (B-2) ------------------------------------------------------------------------


def _session(account_id: str, created: int = 1, expires: int = 10) -> Session:
  return Session(
    session_id=str(uuid.uuid4()),
    token_hash=hashlib.sha256(os.urandom(8)).hexdigest(),
    account_id=account_id,
    created_at=created,
    expires_at=expires,
  )


def _sessions(tmp_path: Path) -> SessionFile:
  return SessionFile(tmp_path, lock_timeout_s=2.0)


def test_session_file_round_trip(tmp_path: Path) -> None:
  sessions = [_session(str(uuid.uuid4())), _session(str(uuid.uuid4()), 2, 20)]
  _sessions(tmp_path).save(sessions)
  assert _sessions(tmp_path).load() == sessions
  data = json.loads((tmp_path / "sessions.json").read_bytes())
  assert data["format_version"] == 1


def test_missing_session_file_is_empty(tmp_path: Path) -> None:
  """Traceability: TC-AC-4.7."""
  assert _sessions(tmp_path).load() == []


@pytest.mark.parametrize(
  "content",
  [
    b"garbage",
    b'{"format_version": 2, "sessions": []}',
    b'{"format_version": 1, "sessions": [{"session_id": "x"}]}',
  ],
)
def test_bad_session_file_loads_empty_and_logs_error_b2(
  tmp_path: Path, content: bytes, caplog: pytest.LogCaptureFixture
) -> None:
  (tmp_path / "sessions.json").write_bytes(content)
  with caplog.at_level(logging.ERROR, logger="node.accounts.store"):
    assert _sessions(tmp_path).load() == []
  assert any(r.levelno == logging.ERROR for r in caplog.records)


def test_session_file_never_stores_a_plain_token(tmp_path: Path) -> None:
  s = _session(str(uuid.uuid4()))
  _sessions(tmp_path).save([s])
  raw = (tmp_path / "sessions.json").read_text(encoding="utf-8")
  assert s.token_hash in raw and 'token"' not in raw
