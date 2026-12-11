"""The audit chain is checked over exact canonical bytes, by an independent recomputation
and by `audit-verify` (PRD §3b FR-15.4, FR-15.6; QA TC-AC-3.2, TC-AC-3.14)."""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path

import pytest
from auth_helpers import FAST
from test_accounts_audit import _entry, _fill, _lines, _log

from node.accounts import cli
from node.accounts.audit import GENESIS_PREV_HASH, verify_file


def _independent_canonical(value: object) -> bytes:
  """A re-implementation of the Epic 2 FR-4 canonical form that does NOT call
  `blockchain_core.canonicalize`: sorted keys, no whitespace, raw UTF-8."""
  return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def test_independent_recomputation_matches_every_line_tc_ac_3_2(tmp_path: Path) -> None:
  log = _log(tmp_path)
  _fill(log, 6)
  log.append(_entry(7, username="reg1", target_account_id=None))
  prev = GENESIS_PREV_HASH
  for seq, raw in enumerate(_lines(tmp_path / "audit.log"), start=1):
    entry = json.loads(raw)
    assert raw == _independent_canonical(entry) + b"\n"  # exact canonical bytes
    body = {k: v for k, v in entry.items() if k != "entry_hash"}
    assert entry["entry_hash"] == hashlib.sha256(_independent_canonical(body)).hexdigest()
    assert entry["seq"] == seq and entry["prev_hash"] == prev
    prev = entry["entry_hash"]
  assert verify_file(tmp_path / "audit.log").ok


def _rewrite_line(path: Path, index: int, transform: object) -> None:
  lines = _lines(path)
  lines[index] = transform(lines[index])  # type: ignore[operator]
  path.write_bytes(b"".join(lines))


def _extra_space(raw: bytes) -> bytes:
  return raw.replace(b'":', b'": ', 1)


def _reordered(raw: bytes) -> bytes:
  entry = json.loads(raw)
  return (
    json.dumps(dict(reversed(entry.items())), separators=(",", ":"), ensure_ascii=False).encode()
    + b"\n"
  )


def _crlf(raw: bytes) -> bytes:
  return raw.rstrip(b"\n") + b"\r\n"


def _escaped(raw: bytes) -> bytes:
  return raw.replace("é".encode(), b"\\u00e9")


@pytest.mark.parametrize(
  "transform",
  [_extra_space, _reordered, _crlf, _escaped],
  ids=["extra-space", "keys-reordered", "crlf", "unicode-escape"],
)
def test_non_canonical_bytes_fail_at_their_line_tc_ac_3_14(
  tmp_path: Path, transform: object
) -> None:
  """Line 5 rewritten so that the JSON (and the hash of the logical entry) is unchanged but
  the bytes are not canonical: `audit-verify` exits `1` naming line 5."""
  log = _log(tmp_path)
  for i in range(8):
    log.append(_entry(i, username="rené" if i == 4 else "reg1"))
  path = tmp_path / "audit.log"
  original = json.loads(_lines(path)[4])
  _rewrite_line(path, 4, transform)
  assert json.loads(_lines(path)[4]) == original  # semantically the same entry
  result = verify_file(path)
  assert not result.ok and result.line_no == 5
  assert _audit_verify(tmp_path) == (1, 5)


def test_a_utf8_bom_fails_at_the_first_line_tc_ac_3_14(tmp_path: Path) -> None:
  log = _log(tmp_path)
  _fill(log, 3)
  path = tmp_path / "audit.log"
  path.write_bytes(b"\xef\xbb\xbf" + path.read_bytes())
  result = verify_file(path)
  assert not result.ok and result.line_no == 1
  assert _audit_verify(tmp_path) == (1, 1)


def _audit_verify(directory: Path) -> tuple[int, int | None]:
  out = io.StringIO()
  code = cli.main(
    ["--accounts-dir", str(directory), "audit-verify"],
    stdin=io.BytesIO(b""),
    stdout=out,
    stderr=out,
    env={},
    hasher=FAST,
    cli_user=lambda: "tester",
    platform="linux",
  )
  text = out.getvalue()
  digits = [int(w) for w in text.replace(":", " ").split() if w.isdigit()]
  return code, (digits[0] if digits else None)
