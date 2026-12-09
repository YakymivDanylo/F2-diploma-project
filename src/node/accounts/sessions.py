"""Opaque session tokens (PRD §3b FR-11).

The token is 32 random bytes in URL-safe base64 (43 characters); only its SHA-256 (hex) is kept,
in memory and in `sessions.json`. A session lives ABSOLUTELY `SESSION_TTL_S` from its creation
and is never extended. The node is the only writer of `sessions.json`.
"""

from __future__ import annotations

import logging
import secrets
import uuid
from collections.abc import Callable
from dataclasses import dataclass

from blockchain_core import sha256_hex
from node.accounts.fileio import LockTimeout
from node.accounts.model import Account, Session, Status
from node.accounts.store import SessionFile

log = logging.getLogger("node.auth")


def token_hash(token: str) -> str:
  return sha256_hex(token.encode("ascii"))


def session_valid(session: Session, account: Account | None, now_ms: int) -> bool:
  """ALL of: not expired, the account exists and is active, and the session is not older than
  the account's revocation mark (`sessions_valid_after`)."""
  return (
    account is not None
    and now_ms < session.expires_at
    and account.status is Status.ACTIVE
    and session.created_at >= account.sessions_valid_after
  )


@dataclass(frozen=True, slots=True)
class IssuedSession:
  token: str  # handed to the client once; never stored or logged
  session: Session


class SessionIndex:
  """The live sessions, by token hash; every change is persisted before it is reported."""

  def __init__(
    self,
    file: SessionFile,
    *,
    ttl_s: int,
    max_per_account: int,
    wall_ms: Callable[[], int],
  ) -> None:
    self._file = file
    self._ttl_ms = ttl_s * 1000
    self._max = max_per_account
    self._wall_ms = wall_ms
    self._by_hash: dict[str, Session] = {}

  def __len__(self) -> int:
    return len(self._by_hash)

  def load(self) -> None:
    """Boot: read the file (a bad file is an EMPTY set, B-2) and purge expired sessions; a
    failing purge write is only a WARNING (the expired sessions are invalid anyway)."""
    sessions = self._file.load()
    now = self._wall_ms()
    live = [s for s in sessions if now < s.expires_at]
    self._by_hash = {s.token_hash: s for s in live}
    if len(live) != len(sessions):
      try:
        self._persist()
      except (OSError, LockTimeout) as exc:
        log.warning("could not rewrite sessions.json after purging (%s)", type(exc).__name__)

  def find(self, hashed: str) -> Session | None:
    return self._by_hash.get(hashed)

  def get(self, session_id: str) -> Session | None:
    return next((s for s in self._by_hash.values() if s.session_id == session_id), None)

  def issue(self, account_id: str) -> IssuedSession:
    """A new session; expired ones are purged and, above the per-account cap, the OLDEST
    sessions of the account are revoked. Nothing changes in memory if persisting fails."""
    now = self._wall_ms()
    token = secrets.token_urlsafe(32)
    session = Session(
      session_id=str(uuid.uuid4()),
      token_hash=token_hash(token),
      account_id=account_id,
      created_at=now,
      expires_at=now + self._ttl_ms,
    )
    kept = {h: s for h, s in self._by_hash.items() if now < s.expires_at}
    own = sorted(
      (s for s in kept.values() if s.account_id == account_id), key=lambda s: s.created_at
    )
    for old in own[: max(0, len(own) - self._max + 1)]:
      del kept[old.token_hash]
    kept[session.token_hash] = session
    self._persist(kept)
    self._by_hash = kept
    return IssuedSession(token, session)

  def revoke(self, session_id: str) -> None:
    """Revoke in memory FIRST (always effective), then persist (L9: a failed write is raised;
    the session could reappear after a restart until its TTL)."""
    self._by_hash = {h: s for h, s in self._by_hash.items() if s.session_id != session_id}
    self._persist()

  def drop_account(self, account_id: str) -> None:
    """In-memory cleanup after a revocation by `sessions_valid_after` (validation already
    rejects these sessions; persisting is left to the next write)."""
    self._by_hash = {h: s for h, s in self._by_hash.items() if s.account_id != account_id}

  def _persist(self, sessions: dict[str, Session] | None = None) -> None:
    current = self._by_hash if sessions is None else sessions
    self._file.save(sorted(current.values(), key=lambda s: (s.created_at, s.session_id)))
