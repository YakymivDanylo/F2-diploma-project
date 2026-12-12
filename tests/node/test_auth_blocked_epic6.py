"""Epic 3b cases that depend on Epic 6 (snapshots, the API-wide per-IP limiter) or on the
Epic 5 attacker image: explicit skips with the blocking reason, plus the interim checks the QA
file asks for until then (QA TC-AC-4.19, TC-AC-6.20, TC-AC-16.3, TC-AC-15.14)."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[2] / "src"
STORE_NAMES = re.compile(r"accounts\.json|sessions\.json|audit\.log|auth\.lock|ACCOUNTS_DIR")


def test_ledger_persistence_never_references_the_accounts_store_tc_ac_4_19_16_3() -> None:
  """Interim form of TC-AC-4.19 / 16.3 until Epic 6 delivers snapshots: the code that
  persists, syncs or serves the ledger never names an account-store file, so a future
  snapshot of the block list cannot pick one up through it."""
  ledger_code = [
    *(SRC / "blockchain_core").rglob("*.py"),
    SRC / "node" / "chain_state.py",
    *(SRC / "node" / "network").rglob("*.py"),
    *(SRC / "node" / "consensus").rglob("*.py"),
    SRC / "node" / "api" / "chain.py",
    SRC / "node" / "api" / "documents.py",
  ]
  offenders = [
    str(path.relative_to(SRC))
    for path in ledger_code
    if STORE_NAMES.search(path.read_text(encoding="utf-8"))
  ]
  assert len(ledger_code) > 10 and offenders == []


@pytest.mark.skip(reason="[BLOCKED-E6] TC-AC-4.19: needs the Epic 6 snapshot/restore feature")
def test_snapshot_restore_brings_no_accounts_tc_ac_4_19() -> None:
  raise AssertionError("not reachable until Epic 6")


@pytest.mark.skip(reason="[BLOCKED-E6] TC-AC-16.3: needs the Epic 6 snapshot feature")
def test_snapshot_holds_the_block_list_only_tc_ac_16_3() -> None:
  raise AssertionError("not reachable until Epic 6")


@pytest.mark.skip(reason="[BLOCKED-E6] TC-AC-6.20: needs the Epic 6 API-wide per-IP limiter")
def test_epic6_limiter_and_login_limiter_are_independent_tc_ac_6_20() -> None:
  raise AssertionError("not reachable until Epic 6")


@pytest.mark.skip(reason="[BLOCKED-E5] TC-AC-15.14: needs the Epic 5 attacker image and scripts")
def test_attacker_image_holds_no_keys_or_accounts_tc_ac_15_14() -> None:
  raise AssertionError("not reachable until Epic 5")
