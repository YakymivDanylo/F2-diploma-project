"""`POST /documents` authorization and issuance audit (PRD §3b FR-13, FR-15.1, FR-15.2;
QA TC-AC-10.x, TC-AC-11.x, TC-AC-26.1)."""

from __future__ import annotations

import logging
import uuid
from collections.abc import Iterator
from typing import Any

import pytest
from auth_helpers import (
  Node,
  accounts_dir,
  add_account,
  audit_entries,
  bearer,
  fail_on,
  running_node,
)
from fastapi.routing import APIRoute
from node_helpers import NodeEnv

from blockchain_core import sha256_hex

H1 = sha256_hex(b"doc-1")
H2 = sha256_hex(b"doc-2")
ISSUE_EVENTS = {"issue_requested", "issue_result"}


@pytest.fixture
def pow_node(node_env: NodeEnv, fast_hash: None) -> Iterator[Node]:
  with running_node(node_env.env, CONSENSUS_MODE="pow", EXPECTED_DIFFICULTY="1") as node:
    yield node


@pytest.fixture
def issuer(pow_node: Node) -> dict[str, str]:
  return bearer(pow_node.token("reg1", add_account(pow_node.env, "reg1")))


def _post(node: Node, headers: dict[str, str], document_hash: str = H1, **kwargs: Any) -> Any:
  body = {"hash": document_hash, "metadata": {"title": "Diploma"}}
  return node.client.post("/documents", json=body, headers=headers, **kwargs)


def _issue_entries(node: Node) -> list[dict[str, Any]]:
  return [e for e in audit_entries(node.env) if e["event"] in ISSUE_EVENTS]


def _mempool(node: Node) -> int:
  return len(node.app.state.context.mempool)


def test_issuer_issues_and_both_entries_are_linked_tc_ac_10_1_11_1(
  pow_node: Node, issuer: dict[str, str]
) -> None:
  response = _post(pow_node, issuer)
  assert response.status_code == 202
  assert response.json()["issuer_id"] == "issuer1"
  (record,) = pow_node.app.state.context.mempool.snapshot()
  assert "reg1" not in repr(record.metadata) and "account" not in repr(record.metadata)
  requested, result = _issue_entries(pow_node)
  assert requested["event"] == "issue_requested" and result["event"] == "issue_result"
  assert requested["request_id"] == result["request_id"]
  assert uuid.UUID(requested["request_id"]).version == 4
  assert requested["outcome"] == "requested" and result["outcome"] == "accepted"
  assert result["status"] == 202 and result["error_code"] is None
  assert requested["document_hash"] == result["document_hash"] == H1
  assert requested["username"] == "reg1" and requested["role"] == "issuer"
  assert result["seq"] == requested["seq"] + 1


@pytest.mark.parametrize(
  "headers",
  [
    {},
    {"Authorization": "Basic abc"},
    {"Authorization": "Bearer "},
    {"Authorization": "Bearer abc"},
    {"Authorization": "Bearer " + "!" * 43},
    {"Authorization": "Bearer  " + "A" * 43},
    {"Authorization": "Bearer " + "A" * 43},
  ],
  ids=["none", "basic", "empty", "short", "chars", "two-spaces", "unknown"],
)
def test_unauthenticated_is_401_before_the_body_tc_ac_10_8_10_9(
  pow_node: Node, headers: dict[str, str]
) -> None:
  """Traceability: TC-AC-10.21, TC-AC-11.11, TC-AC-26.3."""
  for raw in (b'{"hash":"x"}', b'{"hash":"a","hash":"b"}', b"{bad"):
    response = pow_node.client.post(
      "/documents", content=raw, headers={**headers, "Content-Type": "application/json"}
    )
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "unauthenticated"
    assert response.headers["www-authenticate"] == "Bearer"
  assert _mempool(pow_node) == 0 and _issue_entries(pow_node) == []


def test_revoked_and_disabled_tokens_are_401_tc_ac_10_8(pow_node: Node) -> None:
  """Traceability: TC-AC-7.13."""
  secret = add_account(pow_node.env, "reg1")
  logged_out = pow_node.token("reg1", secret)
  pow_node.client.post("/auth/logout", headers=bearer(logged_out))
  live = pow_node.token("reg1", secret)
  from auth_helpers import run_cli

  assert run_cli(pow_node.env, "disable", "--username", "reg1") == 0
  for token in (logged_out, live):
    assert _post(pow_node, bearer(token)).status_code == 401


def test_two_authorization_headers_are_401(pow_node: Node, issuer: dict[str, str]) -> None:
  headers = [("Authorization", issuer["Authorization"]), ("Authorization", issuer["Authorization"])]
  body = {"hash": H1, "metadata": {}}
  assert pow_node.client.post("/documents", json=body, headers=headers).status_code == 401


def test_operator_is_403_even_with_a_bad_body_tc_ac_10_5_10_11_10_23(pow_node: Node) -> None:
  """Traceability: TC-AC-4.5, TC-AC-10.13, TC-AC-10.21, TC-AC-11.4, TC-AC-26.3."""
  operator = bearer(pow_node.token("op1", add_account(pow_node.env, "op1", "operator")))
  valid = _post(pow_node, operator)
  invalid = pow_node.client.post(
    "/documents", content=b"{bad", headers={**operator, "Content-Type": "application/json"}
  )
  for response in (valid, invalid):
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "forbidden"
    assert "www-authenticate" not in response.headers
  denied = [e for e in audit_entries(pow_node.env) if e["event"] == "authz_denied"]
  assert len(denied) == 2
  assert denied[0]["username"] == "op1" and denied[0]["document_hash"] is None
  assert denied[0]["error_code"] == "forbidden"
  assert _issue_entries(pow_node) == [] and _mempool(pow_node) == 0


def test_pending_change_is_403_tc_ac_10_10_10_22(pow_node: Node) -> None:
  secret = add_account(pow_node.env, "new1", must_change=True)
  token = pow_node.token("new1", secret)
  response = _post(pow_node, bearer(token))
  assert response.status_code == 403
  assert response.json()["error"]["code"] == "password_change_required"
  [denied] = [e for e in audit_entries(pow_node.env) if e["event"] == "authz_denied"]
  assert denied["error_code"] == "password_change_required"
  fresh = "fresh-" + secret
  body = {"current_password": secret, "new_password": fresh}
  pow_node.client.post("/auth/change-password", json=body, headers=bearer(token))
  assert _post(pow_node, bearer(token)).status_code == 401
  assert _post(pow_node, bearer(pow_node.token("new1", fresh))).status_code == 202


def test_validation_precedes_readiness_d1_tc_ac_10_16(
  pow_node: Node, issuer: dict[str, str]
) -> None:
  """Traceability: TC-AC-11.22."""
  pow_node.app.state.accepting = False
  invalid = pow_node.client.post(
    "/documents", json={"hash": "nope", "metadata": {}}, headers=issuer
  )
  assert invalid.status_code == 422
  assert _issue_entries(pow_node) == []
  not_ready = _post(pow_node, issuer)
  assert not_ready.status_code == 503 and not_ready.json()["error"]["code"] == "not_ready"
  requested, result = _issue_entries(pow_node)
  assert result["status"] == 503 and result["error_code"] == "not_ready"
  assert result["outcome"] == "error" and result["request_id"] == requested["request_id"]


def test_every_outcome_writes_one_pair_tc_ac_11_3_11_16(
  pow_node: Node, issuer: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
  """Traceability: TC-AC-11.22."""
  assert _post(pow_node, issuer).status_code == 202
  duplicate = _post(pow_node, issuer)
  assert duplicate.status_code == 409
  cache = pow_node.app.state.context.validity_cache
  invalid = _invalid(pow_node)
  monkeypatch.setattr(type(cache), "snapshot", property(lambda _self: invalid))
  assert _post(pow_node, issuer, H2).status_code == 503
  entries = _issue_entries(pow_node)
  assert len(entries) == 6
  results = [e for e in entries if e["event"] == "issue_result"]
  assert [(r["status"], r["error_code"], r["outcome"]) for r in results] == [
    (202, None, "accepted"),
    (409, "duplicate_hash", "rejected"),
    (503, "chain_invalid", "error"),
  ]
  ids = [e["request_id"] for e in entries]
  assert ids[0] == ids[1] and ids[2] == ids[3] and ids[4] == ids[5] and len(set(ids)) == 3


def _invalid(node: Node) -> Any:
  import dataclasses

  snapshot = node.app.state.context.validity_cache.snapshot
  return dataclasses.replace(snapshot, chain_valid=False)


def test_issue_requested_failure_signs_nothing_tc_ac_10_15_11_8(
  pow_node: Node, issuer: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
  """Traceability: TC-AC-11.14."""
  audit = pow_node.service.audit
  monkeypatch.setattr(audit, "append", fail_on("issue_requested", audit.append))
  signed: list[object] = []
  monkeypatch.setattr("node.api.documents.create_document_record", lambda **kw: signed.append(kw))
  tip = len(pow_node.app.state.context.chain_state.blocks)
  response = _post(pow_node, issuer)
  assert response.status_code == 503
  assert response.json()["error"]["code"] == "audit_unavailable"
  assert response.headers["retry-after"] == "5"
  assert signed == [] and _mempool(pow_node) == 0
  assert len(pow_node.app.state.context.chain_state.blocks) == tip
  invalid = pow_node.client.post("/documents", json={"hash": "x", "metadata": {}}, headers=issuer)
  assert invalid.status_code == 422  # validation precedes the append
  monkeypatch.undo()
  assert _post(pow_node, issuer).status_code == 202


def test_issue_result_failure_keeps_the_response_tc_ac_11_9(
  pow_node: Node,
  issuer: dict[str, str],
  monkeypatch: pytest.MonkeyPatch,
  caplog: pytest.LogCaptureFixture,
) -> None:
  audit = pow_node.service.audit
  monkeypatch.setattr(audit, "append", fail_on("issue_result", audit.append))
  with caplog.at_level(logging.ERROR, logger="node.auth"):
    assert _post(pow_node, issuer).status_code == 202
  assert any("issue_result" in r.getMessage() for r in caplog.records)
  assert [e["event"] for e in _issue_entries(pow_node)] == ["issue_requested"]


def test_unhandled_exception_records_500_d4_tc_ac_11_7(
  pow_node: Node, issuer: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
  def explode(**kwargs: object) -> None:
    raise RuntimeError("signer exploded")

  monkeypatch.setattr("node.api.documents.create_document_record", explode)
  from fastapi.testclient import TestClient

  plain = TestClient(pow_node.app, raise_server_exceptions=False)  # lifespan already running
  response = plain.post("/documents", json={"hash": H1, "metadata": {}}, headers=issuer)
  assert response.status_code == 500
  result = [e for e in _issue_entries(pow_node) if e["event"] == "issue_result"][0]
  assert result["status"] == 500 and result["outcome"] == "error"


def test_audit_appends_never_run_under_the_submission_lock_tc_ac_10_2(
  pow_node: Node, issuer: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
  context = pow_node.app.state.context
  service = pow_node.service
  held: list[bool] = []
  for name in ("issue_requested", "issue_result"):
    original = getattr(service, name)

    async def spy(*args: Any, _original: Any = original, **kwargs: Any) -> Any:
      held.append(context.submission_lock.locked())
      return await _original(*args, **kwargs)

    monkeypatch.setattr(service, name, spy)
  assert _post(pow_node, issuer).status_code == 202
  assert _post(pow_node, issuer).status_code == 409
  assert held == [False, False, False, False]


def test_store_unavailable_with_valid_syntax_token_tc_ac_10_14(
  pow_node: Node, issuer: dict[str, str]
) -> None:
  import os
  import sys

  path = accounts_dir(pow_node.env) / "accounts.json"
  tmp = path.with_name("accounts.json.bad")
  tmp.write_bytes(b"{bad")
  if sys.platform != "win32":
    os.chmod(tmp, 0o600)
  with pow_node.service.store.lock():
    os.replace(tmp, path)
  for raw in (b"{bad", b'{"hash":"' + H1.encode() + b'","metadata":{}}'):
    response = pow_node.client.post(
      "/documents", content=raw, headers={**issuer, "Content-Type": "application/json"}
    )
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "auth_store_unavailable"
  assert pow_node.client.post("/documents", json={}).status_code == 401
  assert _mempool(pow_node) == 0


def test_token_outside_the_header_is_ignored_tc_ac_10_17(
  pow_node: Node, issuer: dict[str, str]
) -> None:
  token = issuer["Authorization"].split()[1]
  assert pow_node.client.post(f"/documents?token={token}", json={}).status_code == 401
  body = {"hash": H1, "metadata": {}, "token": token}
  assert pow_node.client.post("/documents", json=body).status_code == 401


def test_denied_audit_failure_keeps_the_403_tc_ac_11_13(
  pow_node: Node, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
  operator = bearer(pow_node.token("op1", add_account(pow_node.env, "op1", "operator")))
  audit = pow_node.service.audit
  monkeypatch.setattr(audit, "append", fail_on("authz_denied", audit.append))
  with caplog.at_level(logging.ERROR):
    response = _post(pow_node, operator)
  assert response.status_code == 403 and response.json()["error"]["code"] == "forbidden"
  assert any("authz_denied" in r.getMessage() for r in caplog.records)


def test_public_surfaces_ignore_authorization_tc_ac_14_x(
  pow_node: Node, issuer: dict[str, str]
) -> None:
  """Traceability: TC-AC-15.1."""
  assert _post(pow_node, issuer).status_code == 202
  for path in ("/chain", "/node/info", "/peers", "/metrics/consensus", f"/documents/{H2}"):
    plain = pow_node.client.get(path)
    with_token = pow_node.client.get(path, headers=issuer)
    with_junk = pow_node.client.get(path, headers={"Authorization": "Bearer junk"})
    assert plain.status_code == with_token.status_code == with_junk.status_code, path


def test_no_route_declares_a_body_parameter_tc_ac_26_1() -> None:
  """Authentication must run before any body is parsed: no protected route (and not the login)
  lets the framework parse a declared body ahead of its dependencies."""
  from node.api.admin import router as admin_router
  from node.api.auth import router as auth_router
  from node.api.documents import router as documents_router

  routes = [r for r in (*auth_router.routes, *admin_router.routes) if isinstance(r, APIRoute)]
  routes += [
    r
    for r in documents_router.routes
    if isinstance(r, APIRoute) and r.path == "/documents" and "POST" in r.methods
  ]
  assert len(routes) == 11
  for route in routes:
    assert route.body_field is None, route.path
