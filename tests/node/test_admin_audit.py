"""`GET /admin/audit` (PRD §3b FR-15.5; QA TC-AC-13.x)."""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from auth_helpers import (
  Node,
  accounts_dir,
  add_account,
  audit_entries,
  bearer,
  password,
  running_node,
)

ENTRY_KEYS = {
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
}


@pytest.fixture
def operator(auth_node: Node) -> dict[str, str]:
  secret = add_account(auth_node.env, "op1", "operator")
  return bearer(auth_node.token("op1", secret))


def _audit(node: Node, headers: dict[str, str], query: str = "") -> object:
  return node.client.get(f"/admin/audit{query}", headers=headers)


def test_newest_first_full_schema_tc_ac_13_1_13_2(
  auth_node: Node, operator: dict[str, str]
) -> None:
  before = len(audit_entries(auth_node.env))
  response = auth_node.client.get("/admin/audit", headers=operator)
  assert response.status_code == 200
  assert response.headers["cache-control"] == "no-store"
  body = response.json()
  assert body["total"] == before == len(body["entries"])
  seqs = [e["seq"] for e in body["entries"]]
  assert seqs == sorted(seqs, reverse=True)
  assert all(set(e) == ENTRY_KEYS for e in body["entries"])
  assert len(audit_entries(auth_node.env)) == before  # reading writes nothing


def test_filters_tc_ac_13_3_13_4_13_7(auth_node: Node, operator: dict[str, str]) -> None:
  """Traceability: TC-AC-11.6."""
  for name in ("reg1", "reg2"):
    created = auth_node.client.post(
      "/admin/accounts", json={"username": name, "password": password()}, headers=operator
    )
    assert created.status_code == 201
  target = created.json()["account_id"]
  only = auth_node.client.get("/admin/audit?event=account_created", headers=operator).json()
  assert {e["event"] for e in only["entries"]} == {"account_created"}
  assert only["total"] == len(only["entries"]) == 3  # op1 by the CLI, reg1 and reg2 over HTTP
  mine = auth_node.client.get(f"/admin/audit?account_id={target}", headers=operator).json()
  assert mine["total"] == 1 and mine["entries"][0]["target_account_id"] == target
  both = auth_node.client.get(
    f"/admin/audit?event=login_success&account_id={target}", headers=operator
  ).json()
  assert both == {"entries": [], "total": 0}


def test_paging_tc_ac_13_5_13_17(auth_node: Node, operator: dict[str, str]) -> None:
  total = len(audit_entries(auth_node.env))
  page = auth_node.client.get("/admin/audit?limit=1&offset=1", headers=operator).json()
  assert page["total"] == total and len(page["entries"]) == 1
  assert page["entries"][0]["seq"] == total - 1
  far = auth_node.client.get("/admin/audit?offset=1000000000", headers=operator).json()
  assert far == {"entries": [], "total": total}


@pytest.mark.parametrize(
  "query",
  [
    "?event=bogus",
    "?account_id=not-a-uuid",
    "?limit=0",
    "?limit=-1",
    "?limit=101",
    "?limit=abc",
    "?offset=-1",
    "?offset=abc",
  ],
)
def test_bad_queries_tc_ac_13_9_to_13_11(
  auth_node: Node, operator: dict[str, str], query: str
) -> None:
  """Traceability: TC-AC-13.10, TC-AC-13.11."""
  response = auth_node.client.get(f"/admin/audit{query}", headers=operator)
  assert response.status_code == 422
  assert response.json()["error"]["code"] == "validation_error"


def test_known_names_and_max_limit_accepted(auth_node: Node, operator: dict[str, str]) -> None:
  for query in ("?event=audit_tail_repaired", "?limit=100", f"?account_id={uuid.uuid4()}"):
    assert auth_node.client.get(f"/admin/audit{query}", headers=operator).status_code == 200


def test_unauthenticated_tc_ac_13_8(auth_node: Node) -> None:
  assert auth_node.client.get("/admin/audit").status_code == 401


def test_damaged_log_is_503_tc_ac_13_12(auth_node: Node, operator: dict[str, str]) -> None:
  with (accounts_dir(auth_node.env) / "audit.log").open("ab") as handle:
    handle.write(b'{"torn":')
  response = auth_node.client.get("/admin/audit", headers=operator)
  assert response.status_code == 503
  assert response.json()["error"]["code"] == "audit_unavailable"
  assert response.headers["retry-after"] == "5"


def test_failed_login_with_password_as_username_tc_ac_13_16(
  auth_node: Node, operator: dict[str, str]
) -> None:
  """Traceability: TC-AC-5.25."""
  assert auth_node.login("Hunter2Hunter2!x y", password()).status_code == 401
  entries = auth_node.client.get("/admin/audit?event=login_failure", headers=operator).json()
  assert entries["entries"][0]["username"] is None


def test_omitted_limit_defaults_to_50_tc_ac_13_18(
  auth_node: Node, operator: dict[str, str]
) -> None:
  secret = add_account(auth_node.env, "reg1")
  for _ in range(55):
    assert auth_node.login("reg1", secret).status_code == 200
  body = _audit(auth_node, operator).json()  # type: ignore[attr-defined]
  assert body["total"] > 50 and len(body["entries"]) == 50


def test_omitted_limit_is_capped_by_max_page_size_tc_ac_13_18(
  node_env: Any, fast_hash: None
) -> None:
  with running_node(node_env.env, MAX_PAGE_SIZE="3") as node:
    headers = bearer(node.token("op1", add_account(node.env, "op1", "operator")))
    add_account(node.env, "reg1")
    body = node.client.get("/admin/audit", headers=headers).json()
    assert body["total"] >= 3 and len(body["entries"]) == 3
    assert node.client.get("/admin/audit?limit=4", headers=headers).status_code == 422
