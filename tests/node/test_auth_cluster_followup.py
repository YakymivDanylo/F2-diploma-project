"""Four-node PBFT follow-ups of the Epic 3b traceability audit: accounts are local to one
node and never reach a frame or a block log line (PRD §3b FR-16; QA TC-AC-10.6, 16.4, 16.9)."""

from __future__ import annotations

import json
import logging

import httpx
import pytest
from auth_helpers import TEST_ISSUER, TEST_ISSUER_PASSWORD, bearer, issuer_headers_async
from network_helpers import Cluster, ClusterNode, until
from node_helpers import NodeEnv
from sync_helpers import run

IDS = ("node1", "node2", "node3", "node4")
H1 = "cd" * 32


async def _call(node: ClusterNode, method: str, path: str, **kwargs: object) -> httpx.Response:
  transport = httpx.ASGITransport(app=node.app)
  async with httpx.AsyncClient(transport=transport, base_url="http://node") as client:
    return await client.request(method, path, **kwargs)  # type: ignore[arg-type]


def test_accounts_stay_local_and_out_of_frames_and_logs_tc_ac_10_6_16_4_16_9(
  node_env: NodeEnv, caplog: pytest.LogCaptureFixture
) -> None:
  """On a 4-node PBFT network: the issuer of node1 and its token are unknown at node2 (no
  replication); an issuance finalizes on all four nodes, and no WebSocket or PBFT frame and no
  block-related log line carries the username, the account id or the token."""
  node_env.env["PBFT_ROUND_TIMEOUT_S"] = "30"
  caplog.set_level(logging.DEBUG)

  async def scenario() -> tuple[list[str], dict[str, str]]:
    async with Cluster(node_env, ids=IDS, mode="pbft") as c:
      await c.all_connected()
      await until(lambda: all(n.engine.primary_status()[0] != "none" for n in c.nodes.values()))
      node1, node2 = c["node1"], c["node2"]
      headers = await issuer_headers_async(node1.app)
      token = headers["Authorization"].removeprefix("Bearer ")

      elsewhere = await _call(
        node2, "POST", "/documents", json={"hash": H1, "metadata": {}}, headers=bearer(token)
      )
      assert elsewhere.status_code == 401
      assert elsewhere.json()["error"]["code"] == "unauthenticated"
      login = await _call(
        node2,
        "POST",
        "/auth/login",
        json={"username": TEST_ISSUER, "password": TEST_ISSUER_PASSWORD},
      )
      assert login.status_code == 401
      assert login.json()["error"]["code"] == "invalid_credentials"

      issued = await _call(
        node1, "POST", "/documents", json={"hash": H1, "metadata": {"k": 1}}, headers=headers
      )
      assert issued.status_code == 202, issued.text
      await until(lambda: all(n.tip == 1 for n in c.nodes.values()), timeout=30)

      accounts = json.loads((node1.context.accounts.directory / "accounts.json").read_bytes())
      [account] = [a for a in accounts["accounts"] if a["username"] == TEST_ISSUER]
      frames = [f for *_, client, server in c.network.pipes for f in client.sent + server.sent]
      secrets_ = {"username": TEST_ISSUER, "account_id": account["account_id"], "token": token}
      return frames, secrets_

  frames, secrets_ = run(scenario())
  assert frames and any("pre_prepare" in f.lower() or "pre-prepare" in f.lower() for f in frames)
  for frame in frames:
    for name, value in secrets_.items():
      assert value not in frame, name
  block_lines = [
    r.getMessage()
    for r in caplog.records
    if not r.name.startswith(("node.auth", "node.accounts", "httpx", "httpcore"))
  ]
  assert block_lines  # the consensus and network loggers did log the round
  for line in block_lines:
    for name, value in secrets_.items():
      assert value not in line, (name, line[:120])
