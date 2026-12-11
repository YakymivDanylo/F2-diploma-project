"""Staff identity never reaches the ledger, and human and node credentials never mix
(PRD §3b FR-16, NFR-SEC-12; QA TC-AC-11.18, TC-AC-15.8 to 15.10, TC-AC-15.16, TC-AC-16.1,
TC-AC-16.2, TC-AC-16.7)."""

from __future__ import annotations

import dataclasses
import json
import time
from collections.abc import Callable, Iterator
from pathlib import Path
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
from fastapi.testclient import TestClient
from node_helpers import NodeEnv, pem_of
from starlette.websockets import WebSocketDisconnect

from blockchain_core import sha256_hex
from blockchain_core.block import Block, CommitSignature
from blockchain_core.document_record import DocumentRecord
from node.config import load_config
from node.main import create_app
from node.peers.attestation import sign_registration

H1 = sha256_hex(b"ledger-separation-1")
POW = {"CONSENSUS_MODE": "pow", "EXPECTED_DIFFICULTY": "1"}


def _wait(condition: Callable[[], bool], timeout: float = 15.0) -> None:
  deadline = time.monotonic() + timeout
  while not condition():
    assert time.monotonic() < deadline, "condition not reached in time"
    time.sleep(0.02)


@pytest.fixture
def pow_node(node_env: NodeEnv) -> Iterator[Node]:
  with running_node(node_env.env, **POW) as node:
    yield node


def _account_id(env: dict[str, str], username: str) -> str:
  raw = json.loads((accounts_dir(env) / "accounts.json").read_bytes())
  records = raw["accounts"] if isinstance(raw, dict) else raw
  [record] = [r for r in records if r["username"] == username]
  account_id: str = record["account_id"]
  return account_id


# --- the ledger never carries staff identity -----------------------------------------------


def test_finalized_issuance_carries_no_staff_identity_tc_ac_16_1_15_16(node_env: NodeEnv) -> None:
  """A document issued by `registrar1` and mined into a block: neither the account id nor
  the username appears in the block, the record, `GET /documents/{hash}` (with its Merkle
  proof), `GET /chain` or the chain file; the metadata is exactly what the client sent."""
  env = {**node_env.env, **POW}
  secret = add_account(env, "registrar1")
  account_id = _account_id(env, "registrar1")
  metadata = {"title": "Diploma", "student": "S-001"}
  app = create_app(load_config(env), mine=True)
  with TestClient(app) as client:
    login = client.post("/auth/login", json={"username": "registrar1", "password": secret})
    token = login.json()["token"]
    issued = client.post(
      "/documents", json={"hash": H1, "metadata": metadata}, headers=bearer(token)
    )
    assert issued.status_code == 202
    context = app.state.context
    _wait(lambda: len(context.current_blocks()) == 2)
    surfaces = {
      "document": client.get(f"/documents/{H1}").text,
      "chain": client.get("/chain").text,
      "chain_file": Path(env["CHAIN_PATH"]).read_text(encoding="utf-8"),
      "block": repr(context.current_blocks()[-1]),
    }
    record = context.current_blocks()[-1].document_records[0]
    assert dict(record.metadata) == metadata
    assert record.issuer_id == "issuer1"
  for name, text in surfaces.items():
    for needle in (account_id, "registrar1", token, "account_id", "username"):
      assert needle not in text, (name, needle)
  document = json.loads(surfaces["document"])
  assert document["issuer_id"] == "issuer1" and document["merkle_proof"] == []  # one leaf
  assert document["record"]["metadata"] == metadata


def test_record_and_block_fields_are_unchanged_by_the_epic_tc_ac_16_2() -> None:
  """Golden field allow-lists of the pre-epic `DocumentRecord` and `Block` (commit 52001ba):
  Epic 3b adds no field that could carry staff identity to the ledger."""
  assert [f.name for f in dataclasses.fields(DocumentRecord)] == [
    "document_hash",
    "issuer_id",
    "issued_at",
    "metadata",
    "ipfs_cid",
    "signature",
  ]
  assert [f.name for f in dataclasses.fields(Block)] == [
    "index",
    "timestamp",
    "previous_hash",
    "merkle_root",
    "proposer_id",
    "algorithm",
    "sealed_consensus",
    "document_records",
    "block_hash",
    "proposer_signature",
    "commit_signatures",
  ]
  assert [f.name for f in dataclasses.fields(CommitSignature)] == ["node_id", "signature"]


@pytest.mark.parametrize("field", ["account_id", "username"])
def test_staff_fields_in_the_body_are_422_tc_ac_16_7(pow_node: Node, field: str) -> None:
  headers = bearer(pow_node.token("reg1", add_account(pow_node.env, "reg1")))
  before = audit_entries(pow_node.env)
  body = {"hash": H1, "metadata": {}, field: "reg1"}
  response = pow_node.client.post("/documents", json=body, headers=headers)
  assert response.status_code == 422
  assert response.json()["error"]["code"] == "validation_error"
  assert audit_entries(pow_node.env) == before
  assert len(pow_node.app.state.context.mempool) == 0


def test_audit_holds_no_secret_and_no_metadata_tc_ac_11_18(pow_node: Node) -> None:
  """A whole session (login, issue with a metadata sentinel, change-password): the audit
  log holds no password, password hash, token, token hash, `Authorization` value or
  metadata content; an issuance is identified only by its `document_hash`."""
  initial = add_account(pow_node.env, "reg1")
  token = pow_node.token("reg1", initial)
  sentinel = "SECRET-META-123"
  issued = pow_node.client.post(
    "/documents",
    json={"hash": H1, "metadata": {"note": sentinel}},
    headers=bearer(token),
  )
  assert issued.status_code == 202
  fresh = password()
  changed = pow_node.client.post(
    "/auth/change-password",
    json={"current_password": initial, "new_password": fresh},
    headers=bearer(token),
  )
  assert changed.status_code == 204
  directory = accounts_dir(pow_node.env)
  raw_audit = (directory / "audit.log").read_text(encoding="utf-8")
  password_hash = json.loads((directory / "accounts.json").read_bytes())
  hashes = [a["password_hash"] for a in password_hash.get("accounts", [])]
  token_hashes = [s["token_hash"] for s in _sessions(directory)]
  for needle in (initial, fresh, token, sentinel, "Bearer", "$argon2", *hashes, *token_hashes):
    assert needle not in raw_audit, needle
  issue = [e for e in audit_entries(pow_node.env) if e["event"] == "issue_requested"]
  assert [e["document_hash"] for e in issue] == [H1]


def _sessions(directory: Path) -> list[dict[str, Any]]:
  path = directory / "sessions.json"
  if not path.exists():
    return []
  raw = json.loads(path.read_bytes())
  sessions: list[dict[str, Any]] = raw["sessions"] if isinstance(raw, dict) else raw
  return sessions


# --- human sessions and node credentials do not mix ----------------------------------------


def _unsigned_registration(node_env: NodeEnv) -> dict[str, Any]:
  return {
    "node_id": "node2",
    "host": "host-b.example",
    "port": 9100,
    "public_key": pem_of(node_env.validator_keys["node2"]),
  }


def test_a_session_does_not_authenticate_peer_registration_tc_ac_15_8(
  pow_node: Node, node_env: NodeEnv
) -> None:
  headers = bearer(pow_node.token("reg1", add_account(pow_node.env, "reg1")))
  body = _unsigned_registration(node_env)
  plain = pow_node.client.post("/peers/register", json=body)
  with_session = pow_node.client.post("/peers/register", json=body, headers=headers)
  assert plain.status_code == with_session.status_code == 403
  assert with_session.json()["error"]["code"] == "registration_unauthenticated"
  assert with_session.json() == plain.json()


def test_a_session_cannot_open_a_peer_link_or_forward_tc_ac_15_9(pow_node: Node) -> None:
  """A valid session token offered on `WS /ws/blocks` is no node credential: the socket
  never becomes an authenticated link and a `forward_record` sent over it queues nothing."""
  headers = bearer(pow_node.token("reg1", add_account(pow_node.env, "reg1")))
  frame = {"type": "forward_record", "request_id": "r-1", "record": {"document_hash": H1}}
  with pytest.raises(WebSocketDisconnect):  # noqa: PT012 - the close may come at any read
    with pow_node.client.websocket_connect("/ws/blocks", headers=headers) as ws:
      ws.receive_text()  # the server's hello
      ws.send_text(json.dumps(frame))
      for _ in range(5):
        ws.receive_text()
  assert pow_node.app.state.manager.connected_ids() == []
  assert len(pow_node.app.state.context.mempool) == 0


def test_node_key_material_grants_no_human_access_tc_ac_15_10(
  pow_node: Node, node_env: NodeEnv
) -> None:
  """A genuine node signature (a signed peer registration of `node1`) or the node's public
  key offered as a credential on `POST /documents` and `/admin/*` is `401 unauthenticated`."""
  key = node_env.validator_keys["node1"]
  pem = pem_of(key)
  issued_at = int(time.time() * 1000)
  signature = sign_registration(key.private_key, "node1", "host-a.example", 9100, pem, issued_at)
  credentials = [
    {"Authorization": f"Bearer {signature}"},
    {"Authorization": f"Signature {signature}"},
    {"Authorization": f"Bearer {pem}"},
    {"X-Node-Signature": signature},
  ]
  body = {"hash": H1, "metadata": {}}
  for headers in credentials:
    for method, path, payload in (
      ("POST", "/documents", body),
      ("GET", "/admin/accounts", None),
      ("GET", "/admin/audit", None),
    ):
      response = pow_node.client.request(method, path, json=payload, headers=headers)
      assert response.status_code == 401, (headers, path)
      assert response.json()["error"]["code"] == "unauthenticated"
  assert len(pow_node.app.state.context.mempool) == 0


def test_peer_protocols_ignore_an_authorization_header_tc_ac_15_3(node_env: NodeEnv) -> None:
  """Node-to-node calls need no session and are unchanged by one: a signed registration is
  accepted with an `Authorization` header exactly as without it, and a validator completes
  the WebSocket handshake while sending a junk bearer."""
  from test_connection_manager import _client_handshake
  from test_peer_registration_auth import _signed

  with running_node(node_env.env, **POW) as node:
    body = _signed(node_env)
    junk = {"Authorization": "Bearer " + "J" * 43}
    with_header = node.client.post("/peers/register", json=body, headers=junk)
    again = node.client.post("/peers/register", json=body)
    assert with_header.status_code == again.status_code == 200

    def stable(response: Any) -> list[dict[str, Any]]:  # the node's own entry is re-signed
      return [{k: v for k, v in p.items() if k not in ("issued_at", "signature")}
              for p in response.json()["peers"]]  # fmt: skip

    assert stable(with_header) == stable(again)
    listed = node.client.get("/peers").json()["peers"]
    assert any(p["node_id"] == "node2" and p["host"] == body["host"] for p in listed)
    with node.client.websocket_connect("/ws/blocks", headers=junk) as ws:
      key = node_env.validator_keys["node2"].private_key
      assert _client_handshake(ws, key, "node2") == "node1"
      _wait(lambda: node.app.state.manager.connected_ids() == ["node2"])
