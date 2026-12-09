"""Slice 3b-3: strict JSON body parser shared by /documents, /auth/* and /admin/* (FR-13)."""

from __future__ import annotations

import secrets

import pytest
from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel, ConfigDict

from node.api.json_body import is_json, parse_strict


class Login(BaseModel):
  model_config = ConfigDict(extra="forbid")

  username: str
  password: str


def _errors(raw: bytes, content_type: str | None = "application/json") -> list[dict[str, object]]:
  with pytest.raises(RequestValidationError) as info:
    parse_strict(raw, content_type, Login)
  return list(info.value.errors())


def test_valid_body() -> None:
  body = parse_strict(b'{"username":"reg1","password":"p"}', "application/json", Login)
  assert (body.username, body.password) == ("reg1", "p")


def test_duplicate_key_is_422_and_never_last_wins() -> None:
  errors = _errors(b'{"username":"a","password":"x","password":"y"}')
  assert errors[0]["type"] == "duplicate_key"


def test_unknown_field_is_422() -> None:
  errors = _errors(b'{"username":"a","password":"x","role":"operator"}')
  assert errors[0]["type"] == "extra_forbidden"


@pytest.mark.parametrize("content_type", ["text/plain", "application/x-www-form-urlencoded"])
def test_non_json_content_type_is_422(content_type: str) -> None:
  assert _errors(b'{"username":"a","password":"x"}', content_type)[0]["type"] == (
    "model_attributes_type"
  )


@pytest.mark.parametrize(
  ("content_type", "ok"),
  [(None, True), ("application/json; charset=utf-8", True), ("application/ld+json", True)],
)
def test_json_content_types(content_type: str | None, ok: bool) -> None:
  assert is_json(content_type) is ok


def test_deep_nesting_is_422_not_500() -> None:
  raw = b'{"username":' + b"[" * 100_000 + b"]" * 100_000 + b',"password":"x"}'
  assert _errors(raw)[0]["type"] in {"json_too_deep", "string_type"}


def test_empty_and_invalid_json() -> None:
  assert _errors(b"")[0]["type"] == "missing"
  assert _errors(b"{not json")[0]["type"] == "json_invalid"
  assert _errors(b"\xff\xfe")[0]["type"] == "json_invalid"


def test_no_value_is_ever_echoed() -> None:
  sentinel = "SENTINEL-" + secrets.token_urlsafe(16)
  for raw in (
    f'{{"username":"a","password":"{sentinel}","password":"{sentinel}"}}'.encode(),
    f'{{"username":"a","password":"x","{sentinel}":1}}'.encode(),
    f'{{"username":1,"password":"{sentinel}"}}'.encode(),
    f'{{"{sentinel}'.encode(),
  ):
    text = repr(_errors(raw))
    assert sentinel not in text
