"""Account and session records, username and password policy (PRD §3b FR-5, Schema changes).

Standard library only. Policy errors never echo the rejected value: a password typed into the
username field must not leak through an error message or a log line.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

PASSWORD_MIN_CODE_POINTS = 12
PASSWORD_MAX_CODE_POINTS = 128

# `fullmatch`, not `match` + `$`: `$` also matches before a trailing "\n".
_USERNAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{2,63}", re.ASCII)
# Canonical text form only (lower-case hex, hyphenated): no braces, no `urn:`, no padding.
_UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.ASCII)

ACCOUNT_OBJECT_FIELDS = (
  "account_id",
  "username",
  "role",
  "status",
  "must_change_password",
  "created_at",
  "updated_at",
  "created_by",
)


class Role(StrEnum):
  ISSUER = "issuer"
  OPERATOR = "operator"


class Status(StrEnum):
  ACTIVE = "active"
  DISABLED = "disabled"


class InvalidUsernameError(ValueError):
  """The username violates the FR-5 pattern (message never contains the input)."""


class PasswordPolicyError(ValueError):
  """The password violates the FR-5 policy (message never contains the password)."""


@dataclass(frozen=True, slots=True)
class Account:
  """One record of `accounts.json`; times are epoch milliseconds."""

  account_id: str
  username: str
  role: Role
  password_hash: str = field(repr=False)  # never in a repr, log line or traceback
  status: Status
  must_change_password: bool
  sessions_valid_after: int
  created_at: int
  created_by: str
  updated_at: int


@dataclass(frozen=True, slots=True)
class Session:
  """One record of `sessions.json`; only the SHA-256 of the token is ever stored."""

  session_id: str
  token_hash: str = field(repr=False)
  account_id: str
  created_at: int
  expires_at: int


@dataclass(frozen=True, slots=True)
class Principal:
  """The authenticated caller of one request (resolved from a valid session token).

  `session_id` identifies the session the token belongs to, so logout can revoke exactly it.
  """

  account_id: str
  username: str
  role: Role
  must_change_password: bool
  session_id: str


def account_object(account: Account) -> dict[str, Any]:
  """The public HTTP/CLI projection: never `password_hash` or `sessions_valid_after`."""
  out: dict[str, Any] = {}
  for name in ACCOUNT_OBJECT_FIELDS:
    value = getattr(account, name)
    out[name] = value.value if isinstance(value, StrEnum) else value
  return out


def is_valid_username(raw: object) -> bool:
  """True when `raw` is a string matching the FR-5 pattern as given (before lower-casing)."""
  return isinstance(raw, str) and _USERNAME_RE.fullmatch(raw) is not None


def normalize_username(raw: str) -> str:
  """Validate the raw input FIRST, then lower-case it.

  Validating after `.lower()` would accept look-alikes such as the Kelvin sign (U+212A),
  which lower-cases to ASCII "k".
  """
  if not is_valid_username(raw):
    raise InvalidUsernameError(
      "username must be 3-64 ASCII characters (letters, digits, '.', '_', '-') "
      "starting with a letter or digit"
    )
  return raw.lower()


def has_lone_surrogate(text: str) -> bool:
  """True if `text` holds an unpaired surrogate code point (not encodable as UTF-8)."""
  return any(0xD800 <= ord(ch) <= 0xDFFF for ch in text)


def check_password(password: str, username: str) -> None:
  """Enforce FR-5: 12..128 code points, no lone surrogate, different from the username.

  Length is counted in code points of the decoded string (a non-BMP character counts once).
  No trimming and no Unicode normalisation. Comparison with the username ignores case,
  because usernames are case-insensitive.
  """
  if not isinstance(password, str):
    raise PasswordPolicyError("password must be a string")
  if has_lone_surrogate(password):
    raise PasswordPolicyError("password must not contain unpaired surrogate code points")
  if not PASSWORD_MIN_CODE_POINTS <= len(password) <= PASSWORD_MAX_CODE_POINTS:
    raise PasswordPolicyError(
      f"password must be {PASSWORD_MIN_CODE_POINTS}-{PASSWORD_MAX_CODE_POINTS} characters long"
    )
  if password.lower() == username.lower():
    raise PasswordPolicyError("password must differ from the username")


def is_valid_uuid(value: object) -> bool:
  """True for a UUID in canonical lower-case hyphenated text form."""
  return isinstance(value, str) and _UUID_RE.fullmatch(value) is not None
