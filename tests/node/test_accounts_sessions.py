"""Slice 3b-7: `SessionIndex` (PRD §3b FR-11; TC-AC-7.x groundwork, 4.2, 4.15, 4.21)."""

from __future__ import annotations

import json
import re
from dataclasses import replace
from pathlib import Path

import pytest

from node.accounts.model import Account, Role, Status
from node.accounts.sessions import SessionIndex, session_valid, token_hash
from node.accounts.store import SessionFile

T0 = 1_800_000_000_000
A1 = "11111111-1111-4111-8111-111111111111"
A2 = "22222222-2222-4222-8222-222222222222"
TTL_S = 3600


class Wall:
  def __init__(self) -> None:
    self.now = T0

  def __call__(self) -> int:
    return self.now


def _index(directory: Path, wall: Wall, cap: int = 5) -> SessionIndex:
  directory.mkdir(mode=0o700, exist_ok=True)
  return SessionIndex(SessionFile(directory, 2.0), ttl_s=TTL_S, max_per_account=cap, wall_ms=wall)


def _account(account_id: str = A1, **changes: object) -> Account:
  base = Account(
    account_id=account_id,
    username="reg1",
    role=Role.ISSUER,
    password_hash="$argon2id$x",
    status=Status.ACTIVE,
    must_change_password=False,
    sessions_valid_after=T0,
    created_at=T0,
    created_by="cli",
    updated_at=T0,
  )
  return replace(base, **changes)  # type: ignore[arg-type]


def test_issue_stores_only_the_hash(tmp_path: Path) -> None:
  wall = Wall()
  index = _index(tmp_path, wall)
  issued = index.issue(A1)
  assert re.fullmatch(r"[A-Za-z0-9_-]{43}", issued.token)
  assert issued.session.token_hash == token_hash(issued.token)
  assert issued.session.expires_at == T0 + TTL_S * 1000
  raw = (tmp_path / "sessions.json").read_bytes()
  assert issued.token.encode() not in raw and token_hash(issued.token).encode() in raw
  assert index.find(token_hash(issued.token)) == issued.session


def test_expiry_is_absolute_and_exact() -> None:
  account = _account()
  issued_at, expires = T0, T0 + TTL_S * 1000
  session = _index_free_session(issued_at, expires)
  assert session_valid(session, account, expires - 1)
  assert not session_valid(session, account, expires)


def _index_free_session(created: int, expires: int):  # type: ignore[no-untyped-def]
  from node.accounts.model import Session

  return Session("s-1", "h" * 64, A1, created, expires)


def test_revocation_mark_includes_the_same_millisecond() -> None:
  """Traceability: TC-AC-7.18."""
  session = _index_free_session(T0, T0 + 1000)
  assert session_valid(session, _account(sessions_valid_after=T0), T0)
  assert not session_valid(session, _account(sessions_valid_after=T0 + 1), T0)  # now_ms + 1
  assert not session_valid(session, _account(status=Status.DISABLED), T0)
  assert not session_valid(session, None, T0)


def test_sixth_session_revokes_the_oldest(tmp_path: Path) -> None:
  wall = Wall()
  index = _index(tmp_path, wall)
  issued = []
  for _ in range(6):
    wall.now += 10
    issued.append(index.issue(A1))
  other = index.issue(A2)
  assert index.find(issued[0].session.token_hash) is None
  assert all(index.find(i.session.token_hash) for i in issued[1:])
  assert index.find(other.session.token_hash) is not None
  assert len(index) == 6


def test_restart_keeps_unexpired_and_purges_expired(tmp_path: Path) -> None:
  """Traceability: TC-AC-4.1."""
  wall = Wall()
  index = _index(tmp_path, wall)
  old = index.issue(A1)
  wall.now += TTL_S * 1000 - 5
  young = index.issue(A1)
  wall.now += 10  # `old` is now expired
  restarted = _index(tmp_path, wall)
  restarted.load()
  assert restarted.find(old.session.token_hash) is None
  assert restarted.find(young.session.token_hash) == young.session
  stored = json.loads((tmp_path / "sessions.json").read_bytes())["sessions"]
  assert [s["session_id"] for s in stored] == [young.session.session_id]  # purge rewrote it


@pytest.mark.parametrize(
  "content", [b"{not json", b'{"format_version": 2, "sessions": []}', b'{"sessions": []}']
)
def test_a_bad_sessions_file_is_an_empty_set(
  tmp_path: Path, content: bytes, caplog: pytest.LogCaptureFixture
) -> None:
  (tmp_path / "sessions.json").write_bytes(content)
  index = _index(tmp_path, Wall())
  index.load()
  assert len(index) == 0
  assert any(r.levelname == "ERROR" and "sessions.json" in r.getMessage() for r in caplog.records)
  index.issue(A1)  # the next persist overwrites the bad file
  assert json.loads((tmp_path / "sessions.json").read_bytes())["format_version"] == 1


def test_failed_purge_write_does_not_raise(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
  wall = Wall()
  index = _index(tmp_path, wall)
  index.issue(A1)
  wall.now += TTL_S * 1000
  monkeypatch.setattr(SessionFile, "save", _raise_oserror)
  restarted = _index(tmp_path, wall)
  restarted.load()  # TC-AC-4.21: no exception
  assert len(restarted) == 0


def _raise_oserror(self: SessionFile, sessions: object) -> None:
  raise OSError(28, "No space left on device")


def test_failed_issue_changes_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
  wall = Wall()
  index = _index(tmp_path, wall)
  first = index.issue(A1)
  monkeypatch.setattr(SessionFile, "save", _raise_oserror)
  with pytest.raises(OSError):
    index.issue(A1)
  assert len(index) == 1 and index.find(first.session.token_hash) is not None


def test_revoke_is_effective_in_memory_even_if_persisting_fails(
  tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
  index = _index(tmp_path, Wall())
  issued = index.issue(A1)
  monkeypatch.setattr(SessionFile, "save", _raise_oserror)
  with pytest.raises(OSError):
    index.revoke(issued.session.session_id)
  assert index.find(issued.session.token_hash) is None  # L9: may reappear after a restart


def test_drop_account_removes_only_that_account(tmp_path: Path) -> None:
  index = _index(tmp_path, Wall())
  a = index.issue(A1)
  b = index.issue(A2)
  index.drop_account(A1)
  assert index.find(a.session.token_hash) is None
  assert index.find(b.session.token_hash) is not None
