"""Strict JSON request bodies (PRD §3b FR-13; extracted from `documents.py`).

Handlers call `parse_strict` themselves AFTER the authentication dependency has run: a route
that declared a Pydantic body parameter would be parsed by FastAPI before `Depends`, turning an
unauthenticated malformed request into `422` instead of `401` (architecture review change 2).

Duplicate keys, unknown fields (models use `extra="forbid"`), a non-JSON content type and
nesting the decoder cannot handle are all `422` with FastAPI's validation error shape. Messages
never echo the submitted values (a password must not come back in an error).
"""

from __future__ import annotations

import json
from typing import Any

from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel, ValidationError


class _DuplicateKeyError(ValueError):
  pass


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
  result: dict[str, Any] = {}
  for key, value in pairs:
    if key in result:  # last-wins would act on a value the client may not have meant
      raise _DuplicateKeyError
    result[key] = value
  return result


def _body_error(error_type: str, message: str) -> RequestValidationError:
  return RequestValidationError([{"loc": ("body",), "msg": message, "type": error_type}])


def _safe_loc(loc: tuple[int | str, ...], error_type: str) -> tuple[int | str, ...]:
  """An unknown key is client text (it could be a pasted password): never echo it."""
  if error_type == "extra_forbidden":
    return ("body", *loc[:-1], "<extra>")
  return ("body", *loc)


def is_json(content_type: str | None) -> bool:
  if content_type is None:
    return True  # like FastAPI: no header, try JSON
  media = content_type.split(";", 1)[0].strip().lower()
  main, _, sub = media.partition("/")
  return main == "application" and (sub == "json" or sub.endswith("+json"))


def parse_strict[M: BaseModel](raw: bytes, content_type: str | None, model: type[M]) -> M:
  """Decode `raw` as strict JSON and validate it against `model`, or raise a 422 error."""
  if not raw:
    raise _body_error("missing", "Field required")
  if not is_json(content_type):
    raise _body_error("model_attributes_type", "Input should be a valid JSON object")
  try:
    data = json.loads(raw, object_pairs_hook=_unique_keys)
  except _DuplicateKeyError:
    raise _body_error("duplicate_key", "duplicate JSON key") from None
  except RecursionError:
    raise _body_error("json_too_deep", "JSON is nested too deeply") from None
  except (ValueError, UnicodeDecodeError) as exc:
    raise _body_error("json_invalid", f"JSON decode error: {type(exc).__name__}") from None
  try:
    return model.model_validate(data)
  except ValidationError as exc:
    errors = [
      {"loc": _safe_loc(e["loc"], e["type"]), "msg": e["msg"], "type": e["type"]}
      for e in exc.errors()
    ]
    raise RequestValidationError(errors) from None
  except RecursionError:
    raise _body_error("json_too_deep", "JSON is nested too deeply") from None
