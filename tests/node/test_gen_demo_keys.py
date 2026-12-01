"""`docker/gen_demo_keys.py`: the demo identities, key files and registries (Slice 19)."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

from blockchain_core import (
  load_issuer_key_pair,
  load_node_key_pair,
  public_key_to_pem,
)
from node.registries import load_issuer_registry, load_validator_registry

SCRIPT = Path(__file__).resolve().parents[2] / "docker" / "gen_demo_keys.py"


def _load_script():
  spec = importlib.util.spec_from_file_location("gen_demo_keys", SCRIPT)
  module = importlib.util.module_from_spec(spec)
  spec.loader.exec_module(module)
  return module


@pytest.fixture
def run(tmp_path: Path):
  script = _load_script()

  def _run(*extra: str) -> int:
    return script.main(
      [
        "--out", str(tmp_path / "keys"),
        "--validators", str(tmp_path / "validators.json"),
        "--issuers", str(tmp_path / "issuers.json"),
        "--trust-anchor", str(tmp_path / "trust-anchor"),
        *extra,
      ]
    )  # fmt: skip

  return _run


def test_generates_four_institutions_with_n4_f1(tmp_path: Path, run) -> None:
  assert run() == 0
  validators = load_validator_registry(tmp_path / "validators.json")
  issuers = load_issuer_registry(tmp_path / "issuers.json")
  assert (validators.n, validators.f) == (4, 1)
  assert [e.identity for e in validators.entries] == ["node1", "node2", "node3", "node4"]
  assert [e.identity for e in issuers.entries] == ["issuer1", "issuer2", "issuer3", "issuer4"]
  names = [e.name for e in issuers.entries]
  assert all(names) and len(set(names)) == 4  # human-readable, distinct


def test_each_node_dir_holds_only_its_own_keys_matching_the_registries(tmp_path: Path, run) -> None:
  run()
  validators = load_validator_registry(tmp_path / "validators.json")
  issuers = load_issuer_registry(tmp_path / "issuers.json")
  for i in range(1, 5):
    directory = tmp_path / "keys" / f"node{i}"
    assert sorted(p.name for p in directory.iterdir()) == [
      "issuer.pem",
      "issuer.pem.pub",
      "node.pem",
      "node.pem.pub",
    ]
    node_pair = load_node_key_pair(directory / "node.pem")
    issuer_pair = load_issuer_key_pair(directory / "issuer.pem")
    assert public_key_to_pem(node_pair.public_key) == public_key_to_pem(
      validators.entries[i - 1].public_key
    )
    assert public_key_to_pem(issuer_pair.public_key) == public_key_to_pem(
      issuers.entries[i - 1].public_key
    )
    # issuer key and node key are never the same material (SharedKeyMaterialError at boot)
    assert public_key_to_pem(node_pair.public_key) != public_key_to_pem(issuer_pair.public_key)


def test_trust_anchor_holds_public_issuer_keys_only(tmp_path: Path, run) -> None:
  run()
  anchor = tmp_path / "trust-anchor"
  files = sorted(p.name for p in anchor.iterdir())
  assert files == [f"issuer{i}.pub.pem" for i in range(1, 5)]
  for path in anchor.iterdir():
    assert b"PRIVATE" not in path.read_bytes()
  assert not str(anchor).startswith(str(tmp_path / "keys"))


def test_refuses_to_overwrite_without_force(tmp_path: Path, run, capsys) -> None:
  run()
  before = (tmp_path / "validators.json").read_bytes()
  assert run() == 1
  assert "--force" in capsys.readouterr().err
  assert (tmp_path / "validators.json").read_bytes() == before
  assert run("--force") == 0
  assert (tmp_path / "validators.json").read_bytes() != before  # fresh keys


def test_custom_ids_for_a_larger_or_attacker_set(tmp_path: Path, run) -> None:
  assert run("--ids", "node1,node2,node3,node4,node5,node6,node7") == 0
  validators = load_validator_registry(tmp_path / "validators.json")
  assert (validators.n, validators.f) == (7, 2)  # n >= 3f+1 with the largest such f


def test_rejects_a_set_too_small_for_pbft(tmp_path: Path, run, capsys) -> None:
  assert run("--ids", "node1,node2,node3") == 1
  assert "at least 4" in capsys.readouterr().err
  assert not (tmp_path / "validators.json").exists()


def test_registries_are_plain_json_with_no_private_material(tmp_path: Path, run) -> None:
  run()
  for name in ("validators.json", "issuers.json"):
    assert "PRIVATE" not in (tmp_path / name).read_text(encoding="utf-8")
    json.loads((tmp_path / name).read_text(encoding="utf-8"))


def test_stale_trust_anchor_keys_are_removed_and_the_anchor_needs_force(
  tmp_path: Path, run, capsys
) -> None:
  assert run("--ids", "node1,node2,node3,node4,node5") == 0
  assert (tmp_path / "trust-anchor" / "issuer5.pub.pem").exists()
  assert run() == 1  # the trust anchor is part of the overwrite check
  assert run("--force") == 0
  assert sorted(p.name for p in (tmp_path / "trust-anchor").iterdir()) == [
    f"issuer{i}.pub.pem" for i in range(1, 5)
  ]


@pytest.mark.parametrize("bad", ["../x", "node1,../../etc", "no de", "a/b", ""])
def test_rejects_unsafe_node_ids(tmp_path: Path, run, bad: str) -> None:
  assert run("--ids", f"node1,node2,node3,{bad}") == 1
  assert not (tmp_path / "keys").exists()
