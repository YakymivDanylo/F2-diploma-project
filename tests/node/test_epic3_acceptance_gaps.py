"""Epic 3 acceptance gaps closed at the Slice 19 gate (PRD section 3 boxes).

* a PBFT block with an insufficient `commit_signatures` quorum is rejected at receipt and never
  re-broadcast;
* a finalized PBFT round is reported by `/metrics/consensus` (algorithm `pbft`);
* with n = 5, f = 1 the engine finalizes on 4 matching commits and agrees with the core
  validation, and the engine has no quorum arithmetic of its own.
"""

from __future__ import annotations

import ast
import json
from pathlib import Path

import pytest
from chain_factory import pbft_block
from fastapi.testclient import TestClient
from network_helpers import Cluster, until
from node_helpers import NodeEnv, pem_of
from pbft_helpers import propose
from sync_helpers import run

from blockchain_core import build_genesis_block, generate_node_keypair
from blockchain_core.storage.chain_store import block_to_dict

PBFT_DIR = Path(__file__).resolve().parents[2] / "src" / "node" / "consensus" / "pbft"


def _spy_broadcasts(node) -> list[dict]:
  sent: list[dict] = []
  original = node.manager.broadcast

  async def spy(message, *args, **kwargs):
    sent.append(message)
    return await original(message, *args, **kwargs)

  node.manager.broadcast = spy
  return sent


# ------------------------------------------------------------------ receipt of a bad quorum


@pytest.mark.parametrize("signers", [0, 1, 2])
def test_pbft_block_below_quorum_is_rejected_at_receipt_and_not_relayed(
  node_env: NodeEnv, signers: int
) -> None:
  async def go() -> None:
    async with Cluster(node_env, ids=("node1", "node2"), mode="pbft") as cluster:
      await cluster.all_connected()
      target = cluster["node2"]
      relays = _spy_broadcasts(target)
      block = pbft_block(node_env, build_genesis_block(), 1, signers=signers)
      verdict = await target.receiver.handle_block("node1", block_to_dict(block))
      assert verdict.kind == "reject" and verdict.reason == "quorum"
      assert target.tip == 0  # never appended
      assert relays == []  # never re-broadcast
      assert target.manager.flags.get("node1", 0) == 1  # the sender is flagged

  run(go())


# --------------------------------------------------------------------- PBFT metrics row


def test_a_finalized_pbft_round_appears_in_the_consensus_metrics(node_env: NodeEnv) -> None:
  async def go() -> None:
    async with Cluster(node_env, mode="pbft", ids=("node1", "node2", "node3", "node4")) as c:
      await c.all_connected()
      await propose(c["node1"], node_env, 1)
      await until(lambda: all(n.tip == 1 for n in c.nodes.values()))
      for node in c.nodes.values():
        rows = node.context.metrics.rows()
        assert [(r.block_index, r.algorithm) for r in rows] == [(1, "pbft")]
        assert rows[0].attempts_or_rounds == 1 and rows[0].time_to_finalize_ms >= 0
      body = TestClient(c["node2"].app).get("/metrics/consensus").json()
      assert len(body) == 1
      assert body[0]["algorithm"] == "pbft" and body[0]["block_index"] == 1
      assert body[0]["time_to_finalize_ms"] >= 0 and body[0]["hash_rate"] is None

  run(go())


# ------------------------------------------------------------------ n = 5, f = 1 (quorum 4)


def _five_validators(env: NodeEnv) -> tuple[str, ...]:
  env.validator_keys["node5"] = generate_node_keypair()
  registry = json.loads(env.validators_path.read_text(encoding="utf-8"))
  registry["n"], registry["f"] = 5, 1
  registry["validators"].append(
    {"node_id": "node5", "public_key": pem_of(env.validator_keys["node5"]), "retired_at": None}
  )
  env.validators_path.write_text(json.dumps(registry), encoding="utf-8")
  return ("node1", "node2", "node3", "node4", "node5")


def test_engine_and_core_agree_on_quorum_four_for_n5_f1(node_env: NodeEnv) -> None:
  ids = _five_validators(node_env)

  async def go() -> None:
    async with Cluster(node_env, ids=ids, mode="pbft") as c:
      await c.all_connected()
      assert {n.engine.quorum for n in c.nodes.values()} == {4}  # floor((5+1)/2)+1
      await propose(c["node1"], node_env, 1)
      await until(lambda: all(n.tip == 1 for n in c.nodes.values()))
      for node in c.nodes.values():
        chain = node.context.current_blocks()
        assert len(chain[1].commit_signatures) >= 4
        assert node.context.validator.full(chain).valid  # the core quorum check agrees
      # a block carrying only 3 commits is below the n = 5 quorum for the core as well
      thin = pbft_block(node_env, build_genesis_block(), 7, signers=3)
      result = c["node2"].context.validator.full([build_genesis_block(), thin])
      assert not result.valid and result.failure_type == "quorum"

  run(go())


def _name(node: ast.AST) -> str:
  if isinstance(node, ast.Attribute):
    return node.attr
  return node.id if isinstance(node, ast.Name) else ""


def own_quorum_arithmetic(source: str) -> list[int]:
  """Line numbers computing `2*f`, `3*f` or `n + f` in code (docstrings do not count)."""
  lines = []
  for node in ast.walk(ast.parse(source)):
    if not isinstance(node, ast.BinOp):
      continue
    operands = {_name(node.left), _name(node.right)}
    bare = {n.lstrip("_") for n in operands}
    scaled_f = (
      isinstance(node.op, ast.Mult)
      and "f" in bare
      and any(isinstance(o, ast.Constant) and o.value in (2, 3) for o in (node.left, node.right))
    )
    if scaled_f or (isinstance(node.op, ast.Add) and bare == {"n", "f"}):
      lines.append(node.lineno)
  return lines


def test_the_arithmetic_finder_detects_a_home_made_quorum() -> None:  # positive control
  assert own_quorum_arithmetic("q = 2 * self._f + 1") == [1]
  assert own_quorum_arithmetic("q = (n + f) // 2 + 1") == [1]
  docstring_only = '"""floor((n+f)/2)+1"""' + chr(10) + "q = self.f + 1"
  assert own_quorum_arithmetic(docstring_only) == []


def test_the_engine_has_no_quorum_arithmetic_of_its_own() -> None:
  # every threshold is `ValidatorSet.quorum`; the only `f` arithmetic is the view-change join
  # threshold (f + 1), a different rule
  engine = (PBFT_DIR / "engine.py").read_text(encoding="utf-8")
  assert "return self._validator_set.quorum" in engine
  for path in PBFT_DIR.glob("*.py"):
    assert own_quorum_arithmetic(path.read_text(encoding="utf-8")) == [], path.name
