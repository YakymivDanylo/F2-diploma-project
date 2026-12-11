from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from auth_helpers import auth_node, fast_hash, wall  # noqa: F401 - Epic 3b fixtures
from node_helpers import NodeEnv, pem_of

from blockchain_core import generate_issuer_keypair, generate_node_keypair, save_key_pair
from node.config import load_config
from node.context import NodeContext, build_node_context
from node.netguard import clear_resolution_cache


@pytest.fixture(autouse=True)
def _fresh_resolution_cache() -> None:
  """netguard's DNS cache is process-wide by design: no lookup cached by one test may decide
  another test's address check."""
  clear_resolution_cache()


@pytest.fixture
def node_env(tmp_path: Path) -> NodeEnv:
  node_key = generate_node_keypair()
  issuer_key = generate_issuer_keypair()
  save_key_pair(node_key, tmp_path / "keys" / "node.pem")
  save_key_pair(issuer_key, tmp_path / "keys" / "issuer.pem")
  validators = [{"node_id": "node1", "public_key": pem_of(node_key), "retired_at": None}]
  validator_keys = {"node1": node_key}
  for i in range(2, 5):
    validator_keys[f"node{i}"] = generate_node_keypair()
    validators.append(
      {"node_id": f"node{i}", "public_key": pem_of(validator_keys[f"node{i}"]), "retired_at": None}
    )
  (tmp_path / "validators.json").write_text(
    json.dumps({"n": 4, "f": 1, "validators": validators}), encoding="utf-8"
  )
  (tmp_path / "issuers.json").write_text(
    json.dumps({"issuers": [{"issuer_id": "issuer1", "public_key": pem_of(issuer_key)}]}),
    encoding="utf-8",
  )
  env = {
    "NODE_ID": "node1",
    "ISSUER_ID": "issuer1",
    "CONSENSUS_MODE": "pbft",
    "ISSUER_KEY_PATH": str(tmp_path / "keys" / "issuer.pem"),
    "NODE_KEY_PATH": str(tmp_path / "keys" / "node.pem"),
    "CHAIN_PATH": str(tmp_path / "chain.json"),
    "VALIDATORS_PATH": str(tmp_path / "validators.json"),
    "ISSUERS_PATH": str(tmp_path / "issuers.json"),
    "INIT_CHAIN": "1",
    # test chains are written by `save_chain` without a PBFT state file and were never voted
    # on by this node; the fail-closed default is covered explicitly (test_app_hardening)
  }
  return NodeEnv(
    root=tmp_path,
    env=env,
    node_key=node_key,
    issuer_key=issuer_key,
    validator_keys=validator_keys,
  )


@pytest.fixture
def boot() -> Iterator[Callable[[dict[str, str]], NodeContext]]:
  contexts: list[NodeContext] = []

  def _boot(env: dict[str, str]) -> NodeContext:
    context = build_node_context(load_config(env))
    contexts.append(context)
    return context

  yield _boot
  for context in contexts:
    context.close()


@pytest.fixture(autouse=True)
def _cheap_node_hasher(fast_hash: None) -> None:  # noqa: F811 - the imported fixture
  """Every node booted by a test hashes with cheap Argon2id parameters (logins of the
  migrated pre-Epic-3b tests stay fast); `[REAL-HASH]` tests patch the production hasher back
  in explicitly (`test_auth_uvicorn.py`), and `make_hasher()` itself is pinned by
  `test_accounts_passwords.py`."""
