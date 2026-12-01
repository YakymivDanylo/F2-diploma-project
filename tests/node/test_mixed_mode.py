"""CN-TC-11.4 / UC-11-EC1: a pow node and a pbft node in one intended cluster.

The peers never negotiate a mode; each side detects the other's blocks (explicit
`consensus_mode_mismatch` flag), rejects them without touching its chain, and keeps running.
"""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Any

import pytest
from chain_factory import pbft_block, pbft_chain, pow_block, pow_chain
from network_helpers import Cluster
from node_helpers import NodeEnv
from sync_helpers import blocks_of, force_install, install, peer_of, slow_sync_env, sync_of

from blockchain_core import build_genesis_block
from blockchain_core.storage.chain_store import block_to_dict


def run(coro: Any) -> Any:
  return asyncio.run(coro)


def test_pow_node_rejects_a_pbft_block_and_flags_the_mode_mismatch(
  node_env: NodeEnv, caplog: pytest.LogCaptureFixture
) -> None:
  async def go():
    async with Cluster(node_env, ids=("node1", "node2"), mode="pow", mine=False) as cluster:
      node = cluster["node2"]
      block = pbft_block(node_env, build_genesis_block(), 1)
      with caplog.at_level(logging.WARNING):
        verdict = await node.receiver.handle_block("node1", block_to_dict(block))
      assert verdict.kind == "reject" and verdict.reason == "consensus_mode_mismatch"
      assert node.manager.flags["node1"] == 1
      assert "consensus_mode_mismatch: peer block pbft, local pow" in caplog.text
      assert node.tip == 0  # chain untouched, node alive

  run(go())


def test_pbft_node_rejects_a_pow_block_and_flags_the_mode_mismatch(
  node_env: NodeEnv, caplog: pytest.LogCaptureFixture
) -> None:
  async def go():
    async with Cluster(node_env, ids=("node1", "node2"), mode="pbft") as cluster:
      node = cluster["node2"]
      block = pow_block(node_env, build_genesis_block(), 1)
      with caplog.at_level(logging.WARNING):
        verdict = await node.receiver.handle_block("node1", block_to_dict(block))
      assert verdict.kind == "reject" and verdict.reason == "consensus_mode_mismatch"
      assert node.manager.flags["node1"] == 1
      assert "consensus_mode_mismatch: peer block pow, local pbft" in caplog.text
      assert node.tip == 0

  run(go())


def test_a_same_mode_block_is_not_flagged(node_env: NodeEnv) -> None:
  async def go():
    async with Cluster(node_env, ids=("node1", "node2"), mode="pow") as cluster:
      node = cluster["node2"]
      fresh = int(time.time() * 1000)  # PoW blocks older than the skew window are refused
      block = pow_block(node_env, build_genesis_block(), 1, timestamp=fresh)
      verdict = await node.receiver.handle_block("node1", block_to_dict(block))
      assert verdict.kind == "accept", verdict
      assert "node1" not in node.manager.flags

  run(go())


def test_repeated_mismatching_blocks_never_change_the_chain(node_env: NodeEnv) -> None:
  async def go():
    async with Cluster(node_env, ids=("node1", "node2"), mode="pow", mine=False) as cluster:
      node = cluster["node2"]
      previous = build_genesis_block()
      for seed in range(1, 4):
        block = pbft_block(node_env, previous, seed)
        verdict = await node.receiver.handle_block("node1", block_to_dict(block))
        assert verdict.reason == "consensus_mode_mismatch"
        previous = block
      assert node.tip == 0
      assert node.manager.flags["node1"] == 3

  run(go())


@pytest.mark.parametrize("longer", [False, True])
def test_a_pow_node_never_adopts_a_pbft_chain_through_sync(node_env: NodeEnv, longer: bool) -> None:
  # the PoW node's sync against a PBFT peer: a clean, bounded refusal and an unchanged chain,
  # whether the PBFT chain is shorter or longer than its own
  slow_sync_env(node_env)
  local = pow_chain(node_env, 2)
  foreign = pbft_chain(node_env, 4 if longer else 1)

  async def go():
    async with Cluster(
      node_env, ids=("node1", "node2"), mode="pow", mine=False, register_peers=False
    ) as cluster:
      n1, n2 = cluster["node1"], cluster["node2"]
      await install(n1, local)
      await force_install(n2, foreign)  # the PBFT peer's chain, served as-is
      outcome = await asyncio.wait_for(sync_of(n1).sync_with(peer_of(n2)), timeout=10)
      assert outcome in ("invalid", "not_better", "byzantine")
      assert outcome != "adopted"
      assert blocks_of(n1) == tuple(local)  # never replaced
      assert cluster.stored_blocks("node1") == local  # nor rewritten on disk
      assert n1.context.validity_cache.snapshot.chain_valid

  run(go())


def test_an_unknown_algorithm_string_is_malformed_and_never_logged(
  node_env: NodeEnv, caplog: pytest.LogCaptureFixture
) -> None:
  # `algorithm` is peer-controlled text: it must not reach a log line (forged lines, log flood)
  async def go():
    async with Cluster(node_env, ids=("node1", "node2"), mode="pow", mine=False) as cluster:
      node = cluster["node2"]
      payload = block_to_dict(pbft_block(node_env, build_genesis_block(), 1))
      payload["algorithm"] = (
        "pbft" + chr(10) + "WARNING flagged peer node3 (1): forged " + "x" * 5000
      )
      with caplog.at_level(logging.WARNING):
        verdict = await node.receiver.handle_block("node1", payload)
      assert verdict.kind == "reject" and verdict.reason == "malformed"
      assert "forged" not in caplog.text and "malformed_block" in caplog.text
      assert node.tip == 0

  run(go())


def test_a_genesis_block_is_never_a_mode_mismatch(
  node_env: NodeEnv, caplog: pytest.LogCaptureFixture
) -> None:
  async def go():
    async with Cluster(node_env, ids=("node1", "node2"), mode="pbft") as cluster:
      node = cluster["node2"]
      with caplog.at_level(logging.WARNING):
        verdict = await node.receiver.handle_block("node1", block_to_dict(build_genesis_block()))
      # a pushed genesis is judged by the normal screen (not a block to adopt), never as a
      # consensus-mode mismatch
      assert verdict.reason != "consensus_mode_mismatch"
      assert "consensus_mode_mismatch" not in caplog.text

  run(go())
