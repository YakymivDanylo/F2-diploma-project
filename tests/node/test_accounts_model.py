"""Slice 3b-1: account domain types, username and password policy (PRD §3b FR-5, Schema)."""

from __future__ import annotations

import dataclasses
import uuid

import pytest

from node.accounts.model import (
  ACCOUNT_OBJECT_FIELDS,
  PASSWORD_MAX_CODE_POINTS,
  PASSWORD_MIN_CODE_POINTS,
  Account,
  InvalidUsernameError,
  PasswordPolicyError,
  Principal,
  Role,
  Session,
  Status,
  account_object,
  check_password,
  is_valid_username,
  is_valid_uuid,
  normalize_username,
)


def _account(**overrides: object) -> Account:
  values: dict[str, object] = {
    "account_id": str(uuid.uuid4()),
    "username": "reg1",
    "role": Role.ISSUER,
    "password_hash": "$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$aGFzaA",
    "status": Status.ACTIVE,
    "must_change_password": True,
    "sessions_valid_after": 1_700_000_000_000,
    "created_at": 1_700_000_000_000,
    "created_by": "cli",
    "updated_at": 1_700_000_000_001,
  }
  values.update(overrides)
  return Account(**values)  # type: ignore[arg-type]


# ------------------------------------------------------------------ enums and records


def test_role_and_status_values_match_the_schema() -> None:
  assert {r.value for r in Role} == {"issuer", "operator"}
  assert {s.value for s in Status} == {"active", "disabled"}
  assert Role("issuer") is Role.ISSUER
  assert Status("disabled") is Status.DISABLED


def test_account_and_session_are_frozen() -> None:
  account = _account()
  with pytest.raises(dataclasses.FrozenInstanceError):
    account.status = Status.DISABLED  # type: ignore[misc]
  session = Session(
    session_id=str(uuid.uuid4()),
    token_hash="a" * 64,
    account_id=account.account_id,
    created_at=1,
    expires_at=2,
  )
  with pytest.raises(dataclasses.FrozenInstanceError):
    session.expires_at = 3  # type: ignore[misc]


def test_account_fields_match_the_schema() -> None:
  assert [f.name for f in dataclasses.fields(Account)] == [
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
  ]
  assert [f.name for f in dataclasses.fields(Session)] == [
    "session_id",
    "token_hash",
    "account_id",
    "created_at",
    "expires_at",
  ]


def test_secret_hashes_never_appear_in_repr() -> None:
  """Security review M-3: a logged or traceback-printed record must not leak the hash."""
  account = _account()
  assert account.password_hash not in repr(account)
  assert "password_hash" not in repr(account)
  session = Session(
    session_id=str(uuid.uuid4()),
    token_hash="ab" * 32,
    account_id=account.account_id,
    created_at=1,
    expires_at=2,
  )
  assert session.token_hash not in repr(session)


def test_principal_fields() -> None:
  names = [f.name for f in dataclasses.fields(Principal)]
  assert names == ["account_id", "username", "role", "must_change_password", "session_id"]
  principal = Principal("a", "reg1", Role.ISSUER, False, "s")
  with pytest.raises(dataclasses.FrozenInstanceError):
    principal.role = Role.OPERATOR  # type: ignore[misc]


def test_account_object_projection_has_exactly_the_eight_public_fields() -> None:
  account = _account()
  projected = account_object(account)
  assert set(projected) == {
    "account_id",
    "username",
    "role",
    "status",
    "must_change_password",
    "created_at",
    "updated_at",
    "created_by",
  }
  assert len(projected) == 8
  assert set(ACCOUNT_OBJECT_FIELDS) == set(projected)
  assert "password_hash" not in projected
  assert "sessions_valid_after" not in projected
  # Enums are rendered as their plain JSON string values.
  assert projected["role"] == "issuer" and type(projected["role"]) is str
  assert projected["status"] == "active" and type(projected["status"]) is str
  assert projected["must_change_password"] is True
  assert projected["created_by"] == "cli"


# ------------------------------------------------------------------ username (FR-5)


@pytest.mark.parametrize(
  "raw",
  ["abc", "a" * 64, "A1.b_c-d", "0ab", "reg1", "Op1"],
)
def test_valid_usernames_are_accepted(raw: str) -> None:
  assert is_valid_username(raw)
  assert normalize_username(raw) == raw.lower()


@pytest.mark.parametrize(
  "raw",
  [
    "",
    "ab",  # 2 characters
    "a" * 65,  # 65 characters
    "-abc",  # must start with a letter or digit
    ".abc",
    "_abc",
    "a b c",
    "reg1\n",  # `$` would accept this; fullmatch must not
    "\nreg1",
    "reg1 ",
    "Keg1",  # Kelvin sign lower-cases to ASCII "k"
    "оператор",  # Cyrillic
    "rég1",
    "reg1\x00",
  ],
)
def test_invalid_usernames_are_rejected(raw: str) -> None:
  assert not is_valid_username(raw)
  with pytest.raises(InvalidUsernameError):
    normalize_username(raw)


def test_username_is_folded_to_lower_case() -> None:
  assert normalize_username("Reg1") == "reg1"
  assert normalize_username("OPERATOR.One") == "operator.one"


def test_kelvin_sign_is_not_folded_into_a_valid_username() -> None:
  # "K".lower() == "k": validating after lower-casing would accept it.
  assert "Keg1".lower() == "keg1"
  with pytest.raises(InvalidUsernameError):
    normalize_username("Keg1")


def test_non_string_username_is_rejected() -> None:
  assert not is_valid_username(None)
  assert not is_valid_username(123)
  with pytest.raises(InvalidUsernameError):
    normalize_username(123)  # type: ignore[arg-type]


def test_username_error_does_not_echo_the_input() -> None:
  secret = "Sentinel-Typed-Password-1!"
  with pytest.raises(InvalidUsernameError) as info:
    normalize_username(secret)
  assert secret not in str(info.value)
  assert secret not in repr(info.value)


# ------------------------------------------------------------------ password (FR-5)


def test_password_bounds_constants() -> None:
  assert PASSWORD_MIN_CODE_POINTS == 12
  assert PASSWORD_MAX_CODE_POINTS == 128


@pytest.mark.parametrize("length", [12, 13, 127, 128])
def test_password_lengths_inside_the_bounds_are_accepted(length: int) -> None:
  check_password("p" * length, "reg1")


@pytest.mark.parametrize("length", [0, 11, 129, 1000])
def test_password_lengths_outside_the_bounds_are_rejected(length: int) -> None:
  with pytest.raises(PasswordPolicyError):
    check_password("p" * length, "reg1")


def test_non_bmp_characters_count_as_one_code_point() -> None:
  emoji = "\U0001f600"  # 4 UTF-8 bytes, 2 UTF-16 units, 1 code point
  check_password(emoji * 12, "reg1")
  check_password(emoji * 128, "reg1")
  with pytest.raises(PasswordPolicyError):
    check_password(emoji * 11, "reg1")
  with pytest.raises(PasswordPolicyError):
    check_password(emoji * 129, "reg1")


def test_multibyte_bmp_characters_count_as_one_code_point() -> None:
  check_password("п" * 12, "reg1")  # 24 UTF-8 bytes, 12 code points
  with pytest.raises(PasswordPolicyError):
    check_password("п" * 129, "reg1")


@pytest.mark.parametrize("surrogate", ["\ud800", "\udfff", "\udc00"])
def test_lone_surrogate_is_rejected(surrogate: str) -> None:
  with pytest.raises(PasswordPolicyError):
    check_password(surrogate + "a" * 12, "reg1")


def test_password_equal_to_the_username_is_rejected() -> None:
  with pytest.raises(PasswordPolicyError):
    check_password("op1op1op1op1", "op1op1op1op1")


def test_password_equal_to_the_username_ignoring_case_is_rejected() -> None:
  # Usernames are case-insensitive, so a case variant is still "the username".
  with pytest.raises(PasswordPolicyError):
    check_password("Op1Op1Op1Op1", "op1op1op1op1")


def test_password_containing_the_username_is_allowed() -> None:
  check_password("op1op1op1op1x", "op1op1op1op1")


def test_password_is_not_trimmed_or_normalised() -> None:
  # A leading/trailing space is part of the password and counts toward the length.
  check_password(" " + "p" * 11, "reg1")
  check_password("é" * 6, "reg1")  # decomposed form, 12 code points


@pytest.mark.parametrize(
  ("password", "username"),
  [
    ("Short-1!", "reg1"),
    ("x" * 129 + "SENTINEL", "reg1"),
    ("\ud800SENTINEL-secret", "reg1"),
    ("SameAsUser-123", "sameasuser-123"),
  ],
)
def test_password_policy_error_never_echoes_the_password(password: str, username: str) -> None:
  with pytest.raises(PasswordPolicyError) as info:
    check_password(password, username)
  text = str(info.value) + repr(info.value) + repr(info.value.args)
  assert password not in text
  assert "SENTINEL" not in text and "SameAsUser" not in text


def test_password_policy_messages_state_the_rule() -> None:
  with pytest.raises(PasswordPolicyError) as short:
    check_password("p" * 11, "reg1")
  assert "12" in str(short.value) and "128" in str(short.value)
  with pytest.raises(PasswordPolicyError) as same:
    check_password("op1op1op1op1", "op1op1op1op1")
  assert "username" in str(same.value)


def test_non_string_password_is_rejected() -> None:
  with pytest.raises(PasswordPolicyError):
    check_password(None, "reg1")  # type: ignore[arg-type]


# ------------------------------------------------------------------ uuid helper


def test_is_valid_uuid_accepts_canonical_lower_case_uuids() -> None:
  value = str(uuid.uuid4())
  assert is_valid_uuid(value)


@pytest.mark.parametrize(
  "value",
  [
    "",
    "not-a-uuid",
    str(uuid.uuid4()).upper(),
    "{" + str(uuid.uuid4()) + "}",
    "urn:uuid:" + str(uuid.uuid4()),
    str(uuid.uuid4()).replace("-", ""),
    str(uuid.uuid4()) + "\n",
    " " + str(uuid.uuid4()),
    None,
    42,
  ],
)
def test_is_valid_uuid_rejects_non_canonical_values(value: object) -> None:
  assert not is_valid_uuid(value)
