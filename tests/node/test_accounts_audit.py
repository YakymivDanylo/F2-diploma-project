"""Slice 3b-5: hash-chained audit log (PRD §3b FR-15, Schema changes; UC-AC-14, UC-AC-22).

Closes at library level TC-AC-14.1-14.3, 14.5-14.10, 14.12-14.14, 14.16-14.18 and 26.5.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import secrets
from pathlib import Path

import pytest

from blockchain_core import canonicalize
from node.accounts import audit as audit_mod
from node.accounts.audit import (
  FIELDS,
  GENESIS_PREV_HASH,
  OUTCOMES,
  AuditLog,
  Event,
  HeadRegression,
  InvalidLastLine,
  MarkerMissing,
  TamperedLine,
  TornTail,
  make_entry,
  outcome_for_status,
  verify_file,
)
from node.accounts.fileio import FileLock

ACCOUNT = "3f2b8c1e-4d5a-4b6c-8d7e-9f0a1b2c3d4e"
TARGET = "0a1b2c3d-4e5f-4a6b-8c7d-8e9f0a1b2c3d"
OTHER = "11111111-2222-4333-8444-555555555555"


class WallClock:
  def __init__(self) -> None:
    self.ms = 1_765_000_000_000

  def __call__(self) -> int:
    self.ms += 1
    return self.ms


def _log(tmp_path: Path, wall: WallClock | None = None) -> AuditLog:
  lock_path = tmp_path / "auth.lock"
  return AuditLog(
    tmp_path / "audit.log",
    lock=lambda: FileLock(lock_path, timeout_s=2.0),
    wall_ms=wall or WallClock(),
  )


def _entry(i: int = 0, **overrides: object) -> dict[str, object]:
  values: dict[str, object] = {
    "event": Event.LOGIN_SUCCESS,
    "ts": 1_765_000_000_000 + i,
    "account_id": ACCOUNT,
    "username": "reg1",
    "role": "issuer",
    "outcome": "success",
    "status": 200,
    "source_ip": "127.0.0.1",
  }
  values.update(overrides)
  return make_entry(**values)  # type: ignore[arg-type]


def _fill(log: AuditLog, n: int) -> list[dict[str, object]]:
  return [log.append(_entry(i)) for i in range(n)]


def _lines(path: Path) -> list[bytes]:
  return path.read_bytes().splitlines(keepends=True)


# --- entries and schema ---------------------------------------------------------------


def test_fields_are_the_seventeen_schema_fields() -> None:
  assert FIELDS == (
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


def test_event_set_matches_fr15() -> None:
  assert {e.value for e in Event} == {
    "login_success",
    "login_failure",
    "login_lockout",
    "logout",
    "password_changed",
    "issue_requested",
    "issue_result",
    "authz_denied",
    "account_created",
    "account_disabled",
    "account_enabled",
    "password_reset",
    "audit_tail_repaired",
  }


def test_every_event_entry_has_exactly_the_schema_fields_tc_ac_26_5(tmp_path: Path) -> None:
  log = _log(tmp_path)
  for i, event in enumerate(Event):
    log.append(_entry(i, event=event, outcome="success"))
  for raw in _lines(tmp_path / "audit.log"):
    entry = json.loads(raw)
    assert tuple(sorted(entry)) == tuple(sorted(FIELDS))
    assert entry["event"] in {e.value for e in Event}
    assert entry["outcome"] in OUTCOMES
    unused = [k for k in ("cli_user", "target_account_id", "document_hash", "removed_bytes")]
    assert all(entry[k] is None for k in unused)
  assert verify_file(tmp_path / "audit.log").ok


@pytest.mark.parametrize(
  ("status", "outcome"),
  [(200, "accepted"), (202, "accepted"), (409, "rejected"), (403, "rejected"), (503, "error")],
)
def test_outcome_mapping_d3(status: int, outcome: str) -> None:
  assert outcome_for_status(status) == outcome


def test_outcome_mapping_rejects_non_final_status() -> None:
  with pytest.raises(ValueError):
    outcome_for_status(302)


def test_login_failure_keeps_only_a_pattern_valid_username() -> None:
  typed_password = "Correct horse " + secrets.token_urlsafe(8)
  kept = make_entry(event=Event.LOGIN_FAILURE, ts=1, username="Reg1", outcome="failure", status=401)
  dropped = make_entry(
    event=Event.LOGIN_FAILURE, ts=1, username=typed_password, outcome="failure", status=401
  )
  assert kept["username"] == "reg1"
  assert dropped["username"] is None
  assert typed_password not in json.dumps(dropped)


def test_make_entry_rejects_unknown_event_and_outcome() -> None:
  with pytest.raises(ValueError):
    make_entry(event="password_dumped", ts=1, outcome="success")  # type: ignore[arg-type]
  with pytest.raises(ValueError):
    make_entry(event=Event.LOGOUT, ts=1, outcome="maybe")


def test_make_entry_has_no_parameter_that_could_carry_a_secret() -> None:
  src = Path(audit_mod.__file__).read_text(encoding="utf-8")
  tree = ast.parse(src)
  fn = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "make_entry")
  names = {a.arg for a in fn.args.args + fn.args.kwonlyargs}
  for bad in ("password", "token", "password_hash", "token_hash", "authorization", "hash"):
    assert bad not in names


def test_no_entry_contains_a_sentinel_secret(tmp_path: Path) -> None:
  sentinel = "SENTINEL-" + secrets.token_urlsafe(24)
  log = _log(tmp_path)
  log.append(
    make_entry(event=Event.LOGIN_FAILURE, ts=1, username=sentinel, outcome="failure", status=401)
  )
  assert sentinel.encode() not in (tmp_path / "audit.log").read_bytes()


# --- append (TC-AC-14.1, 14.2, 14.3, 14.5, 14.14, 14.18) -----------------------------------


def test_first_append_starts_the_chain_tc_ac_14_2(tmp_path: Path) -> None:
  """Traceability: TC-AC-4.6."""
  entry = _log(tmp_path).append(_entry())
  assert entry["seq"] == 1
  assert entry["prev_hash"] == GENESIS_PREV_HASH == "0" * 64


def test_append_links_and_hashes_canonically_tc_ac_14_1(tmp_path: Path) -> None:
  log = _log(tmp_path)
  first, second = _fill(log, 2)
  assert second["seq"] == 2
  assert second["prev_hash"] == first["entry_hash"]
  body = {k: v for k, v in second.items() if k != "entry_hash"}
  assert second["entry_hash"] == hashlib.sha256(canonicalize(body)).hexdigest()
  assert _lines(tmp_path / "audit.log")[1] == canonicalize(second) + b"\n"


def test_append_is_one_write_then_fsync_under_the_lock(
  tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
  """Traceability: TC-AC-11.2."""
  log = _log(tmp_path)
  _fill(log, 3)
  events: list[str] = []
  real_write, real_fsync = os.write, os.fsync

  def spy_write(fd: int, data: bytes) -> int:
    events.append("write")
    return real_write(fd, data)

  def spy_fsync(fd: int) -> None:
    events.append("fsync")
    real_fsync(fd)

  monkeypatch.setattr(audit_mod.os, "write", spy_write)
  monkeypatch.setattr(audit_mod.os, "fsync", spy_fsync)
  log.append(_entry(9))
  assert events == ["write", "fsync"]


def test_append_continues_from_the_on_disk_head_tc_ac_14_3_14_5(tmp_path: Path) -> None:
  node = _log(tmp_path)
  _fill(node, 2)
  cli = _log(tmp_path)  # another writer (the CLI) appends meanwhile
  _fill(cli, 3)
  entry = node.append(_entry(7))  # on-disk head is HIGHER than remembered: no regression
  assert entry["seq"] == 6
  assert verify_file(tmp_path / "audit.log").ok


def test_non_ascii_cli_user_round_trips_tc_ac_14_14(tmp_path: Path) -> None:
  log = _log(tmp_path)
  log.append(
    make_entry(
      event=Event.ACCOUNT_CREATED,
      ts=1,
      cli_user="Дарина",
      target_account_id=TARGET,
      outcome="success",
    )
  )
  assert verify_file(tmp_path / "audit.log").ok
  assert "Дарина".encode() in (tmp_path / "audit.log").read_bytes()


def test_append_refuses_after_a_torn_tail_tc_ac_14_18(tmp_path: Path) -> None:
  log = _log(tmp_path)
  _fill(log, 2)
  path = tmp_path / "audit.log"
  with path.open("ab") as handle:
    handle.write(b'{"seq":3,"ts"')
  before = path.read_bytes()
  with pytest.raises(TornTail) as info:
    log.append(_entry(5))
  assert info.value.line_no == 3
  assert path.read_bytes() == before  # nothing glued to the fragment


def test_short_write_is_an_error_and_leaves_a_torn_tail_tc_ac_14_9(
  tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
  log = _log(tmp_path)
  _fill(log, 1)
  real_write = os.write

  def half_write(fd: int, data: bytes) -> int:
    return real_write(fd, data[: len(data) // 2])

  monkeypatch.setattr(audit_mod.os, "write", half_write)
  with pytest.raises(OSError):
    log.append(_entry(1))
  monkeypatch.undo()
  with pytest.raises(TornTail):
    log.append(_entry(2))


def test_append_refuses_after_an_invalid_last_line(tmp_path: Path) -> None:
  log = _log(tmp_path)
  _fill(log, 3)
  path = tmp_path / "audit.log"
  lines = _lines(path)
  lines[-1] = lines[-1].replace(b'"reg1"', b'"evil"')
  path.write_bytes(b"".join(lines))
  with pytest.raises(InvalidLastLine) as info:
    log.append(_entry(9))
  assert info.value.line_no == 3


# --- head regression (D-5, B-5) -----------------------------------------------------------


def test_truncation_below_the_remembered_head_is_sticky(tmp_path: Path) -> None:
  """Traceability: TC-AC-14.11."""
  log = _log(tmp_path)
  _fill(log, 12)
  path = tmp_path / "audit.log"
  original = path.read_bytes()
  path.write_bytes(b"".join(_lines(path)[:8]))
  with pytest.raises(HeadRegression):
    log.append(_entry(20))
  path.write_bytes(original)  # restoring the file does not clear it
  with pytest.raises(HeadRegression):
    log.append(_entry(21))
  assert log.regressed


def test_head_regression_survives_repair_tail(tmp_path: Path) -> None:
  log = _log(tmp_path)
  _fill(log, 5)
  path = tmp_path / "audit.log"
  path.write_bytes(b"".join(_lines(path)[:3]) + b'{"seq":4')
  with pytest.raises(HeadRegression):
    log.append(_entry(9))
  log.repair_tail("operator")
  with pytest.raises(HeadRegression):
    log.append(_entry(10))


def test_a_fresh_instance_rebaselines_from_disk(tmp_path: Path) -> None:
  log = _log(tmp_path)
  _fill(log, 12)
  path = tmp_path / "audit.log"
  path.write_bytes(b"".join(_lines(path)[:8]))  # offline truncation (limitation L6)
  restarted = _log(tmp_path)
  assert restarted.open_check().state == "ok"
  assert restarted.append(_entry(30))["seq"] == 9


# --- open_check ----------------------------------------------------------------------------


def test_open_check_states(tmp_path: Path) -> None:
  path = tmp_path / "audit.log"
  assert _log(tmp_path).open_check().state == "ok"  # absent file
  _fill(_log(tmp_path), 4)
  check = _log(tmp_path).open_check()
  assert (check.state, check.head_seq) == ("ok", 4)
  with path.open("ab") as handle:
    handle.write(b"partial")
  check = _log(tmp_path).open_check()
  assert (check.state, check.line_no) == ("torn_tail", 5)
  path.write_bytes(b"".join(_lines(path)[:4]).replace(b'"reg1"', b'"x"'))
  check = _log(tmp_path).open_check()
  assert check.state == "invalid_last_line"


def test_open_check_remembers_the_head_for_regression(tmp_path: Path) -> None:
  _fill(_log(tmp_path), 6)
  log = _log(tmp_path)
  log.open_check()
  path = tmp_path / "audit.log"
  path.write_bytes(b"".join(_lines(path)[:2]))
  with pytest.raises(HeadRegression):
    log.append(_entry(1))


# --- verify_file (TC-AC-14.7, 14.8, 14.10, 14.12) -------------------------------------------


def test_verify_ok_for_many_entries(tmp_path: Path) -> None:
  _fill(_log(tmp_path), 1000)
  result = verify_file(tmp_path / "audit.log")
  assert (result.ok, result.line_no) == (True, 1000)


def _tampered(tmp_path: Path, mutate: object) -> tuple[bool, int, str]:
  _fill(_log(tmp_path), 6)
  path = tmp_path / "audit.log"
  lines = _lines(path)
  mutate(lines)  # type: ignore[operator]
  path.write_bytes(b"".join(lines))
  result = verify_file(path)
  return result.ok, result.line_no, result.reason


def test_edit_is_detected_at_its_line(tmp_path: Path) -> None:
  def edit(lines: list[bytes]) -> None:
    lines[2] = lines[2].replace(b'"reg1"', b'"evil"')

  assert _tampered(tmp_path, edit) == (False, 3, "entry_hash mismatch")


def test_middle_delete_is_detected(tmp_path: Path) -> None:
  def delete(lines: list[bytes]) -> None:
    del lines[2]

  ok, line_no, reason = _tampered(tmp_path, delete)
  assert (ok, line_no) == (False, 3) and reason == "seq gap"


def test_reorder_is_detected(tmp_path: Path) -> None:
  def swap(lines: list[bytes]) -> None:
    lines[1], lines[2] = lines[2], lines[1]

  ok, line_no, reason = _tampered(tmp_path, swap)
  assert (ok, line_no) == (False, 2) and reason == "seq gap"


def test_insert_is_detected(tmp_path: Path) -> None:
  """Traceability: TC-AC-3.10."""

  def insert(lines: list[bytes]) -> None:
    lines.insert(3, lines[1])

  ok, line_no, _ = _tampered(tmp_path, insert)
  assert (ok, line_no) == (False, 4)


def test_rewritten_entry_with_recomputed_hash_breaks_the_next_link(tmp_path: Path) -> None:
  def forge(lines: list[bytes]) -> None:
    entry = json.loads(lines[2])
    entry["username"] = "evil"
    entry.pop("entry_hash")
    entry["entry_hash"] = hashlib.sha256(canonicalize(entry)).hexdigest()
    lines[2] = canonicalize(entry) + b"\n"

  assert _tampered(tmp_path, forge) == (False, 4, "prev_hash mismatch")


def test_non_canonical_but_consistent_line_fails(tmp_path: Path) -> None:
  def spaced(lines: list[bytes]) -> None:
    entry = json.loads(lines[0])
    lines[0] = json.dumps(entry).encode() + b"\n"  # same content, non-canonical spacing

  assert _tampered(tmp_path, spaced) == (False, 1, "not canonical")


def test_torn_tail_is_reported(tmp_path: Path) -> None:
  def torn(lines: list[bytes]) -> None:
    lines.append(b'{"seq":7')

  assert _tampered(tmp_path, torn) == (False, 7, "torn tail")


def test_tail_suffix_truncation_passes_limitation_l6(tmp_path: Path) -> None:
  """Traceability: TC-AC-3.19."""

  def truncate(lines: list[bytes]) -> None:
    del lines[3:]

  assert _tampered(tmp_path, truncate)[0] is True
  (tmp_path / "audit.log").unlink()
  assert verify_file(tmp_path / "audit.log").ok


def test_garbage_line_is_reported_not_raised(tmp_path: Path) -> None:
  def garbage(lines: list[bytes]) -> None:
    lines[1] = b"\xff\xfe not json\n"

  ok, line_no, reason = _tampered(tmp_path, garbage)
  assert (ok, line_no) == (False, 2) and reason == "not canonical"


# --- read_page (UC-AC-13 EC) -----------------------------------------------------------------


def test_read_page_newest_first_with_total(tmp_path: Path) -> None:
  log = _log(tmp_path)
  _fill(log, 10)
  page = log.read_page(limit=3, offset=0)
  assert [e["seq"] for e in page.entries] == [10, 9, 8]
  assert page.total == 10
  page = log.read_page(limit=3, offset=8)
  assert [e["seq"] for e in page.entries] == [2, 1]
  assert log.read_page(limit=3, offset=50).entries == []


def test_read_page_filters_and_counts(tmp_path: Path) -> None:
  log = _log(tmp_path)
  log.append(_entry(0))
  log.append(_entry(1, event=Event.ACCOUNT_CREATED, account_id=OTHER, target_account_id=ACCOUNT))
  log.append(_entry(2, event=Event.LOGOUT, account_id=OTHER))
  log.append(_entry(3, event=Event.LOGOUT))
  by_account = log.read_page(account_id=ACCOUNT, limit=50, offset=0)
  assert [e["seq"] for e in by_account.entries] == [4, 2, 1]  # acting OR target
  assert by_account.total == 3
  by_event = log.read_page(event=Event.LOGOUT, limit=1, offset=0)
  assert [e["seq"] for e in by_event.entries] == [4] and by_event.total == 2
  both = log.read_page(event=Event.LOGOUT, account_id=OTHER, limit=50, offset=0)
  assert [e["seq"] for e in both.entries] == [3] and both.total == 1


def test_read_page_streams_instead_of_reading_whole(
  tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
  log = _log(tmp_path)
  _fill(log, 300)
  size = (tmp_path / "audit.log").stat().st_size
  calls: list[int] = []
  real_read = Path.read_bytes

  def no_whole_read(self: Path) -> bytes:
    calls.append(1)
    return real_read(self)

  monkeypatch.setattr(Path, "read_bytes", no_whole_read)
  monkeypatch.setattr(audit_mod, "READ_CHUNK", 4096)
  page = log.read_page(limit=5, offset=0)
  assert page.total == 300 and calls == []
  assert size > 4096 * 4  # the chunk size really is smaller than the file


def test_read_page_on_absent_log_is_empty(tmp_path: Path) -> None:
  """Traceability: TC-AC-13.13."""
  page = _log(tmp_path).read_page(limit=50, offset=0)
  assert (page.entries, page.total) == ([], 0)


# --- repair_tail (UC-AC-22 at library level) ------------------------------------------------


def test_repair_cuts_only_the_fragment_and_appends_a_marker(tmp_path: Path) -> None:
  log = _log(tmp_path)
  _fill(log, 3)
  path = tmp_path / "audit.log"
  with path.open("ab") as handle:
    handle.write(b'{"seq":4,"ts":17')
  removed = _log(tmp_path).repair_tail("Дарина")
  assert removed == len(b'{"seq":4,"ts":17')
  result = verify_file(path)
  assert (result.ok, result.line_no) == (True, 4)
  marker = json.loads(_lines(path)[-1])
  assert marker["event"] == "audit_tail_repaired"
  assert marker["removed_bytes"] == removed and marker["cli_user"] == "Дарина"


def test_repair_refuses_a_complete_invalid_last_line_tc_ac_14_12(tmp_path: Path) -> None:
  _fill(_log(tmp_path), 3)
  path = tmp_path / "audit.log"
  lines = _lines(path)
  lines[-1] = lines[-1].replace(b'"reg1"', b'"evil"')
  path.write_bytes(b"".join(lines))
  before = path.read_bytes()
  with pytest.raises(TamperedLine) as info:
    _log(tmp_path).repair_tail("op")
  assert info.value.line_no == 3
  assert path.read_bytes() == before


def test_repair_refuses_when_the_line_before_the_fragment_is_invalid(tmp_path: Path) -> None:
  _fill(_log(tmp_path), 3)
  path = tmp_path / "audit.log"
  path.write_bytes(path.read_bytes().replace(b'"reg1"', b'"evil"') + b'{"frag')
  with pytest.raises(TamperedLine):
    _log(tmp_path).repair_tail("op")


def test_repair_on_a_clean_log_changes_nothing(tmp_path: Path) -> None:
  _fill(_log(tmp_path), 2)
  path = tmp_path / "audit.log"
  before = path.read_bytes()
  assert _log(tmp_path).repair_tail("op") == 0
  assert path.read_bytes() == before


def test_marker_failure_after_truncation_is_reported(
  tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
  _fill(_log(tmp_path), 2)
  path = tmp_path / "audit.log"
  with path.open("ab") as handle:
    handle.write(b"frag")
  log = _log(tmp_path)

  def broken_write(fd: int, data: bytes) -> int:
    raise OSError(28, "ENOSPC")

  monkeypatch.setattr(audit_mod.os, "write", broken_write)
  with pytest.raises(MarkerMissing) as info:
    log.repair_tail("op")
  assert info.value.removed_bytes == 4
  monkeypatch.undo()
  assert verify_file(path).ok  # fragment is gone, the chain is intact


# --- static (TC-AC-14.16) ----------------------------------------------------------------------


def test_node_side_code_never_truncates_or_rotates_except_repair() -> None:
  root = Path(audit_mod.__file__).parent
  for module in root.glob("*.py"):
    tree = ast.parse(module.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
      if isinstance(node, ast.FunctionDef):
        calls = {
          c.func.attr
          for c in ast.walk(node)
          if isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute)
        }
        if {"truncate", "ftruncate", "rotate"} & calls:
          assert (module.name, node.name) == ("audit.py", "repair_tail"), (module, node.name)
