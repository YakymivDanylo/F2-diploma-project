"""`python -m node.init_chain`: the explicit first-start step that writes genesis (Slice 19, R1)."""

from __future__ import annotations

from pathlib import Path

from blockchain_core import GENESIS_BLOCK_HASH, JsonChainStore
from node.init_chain import main


def test_creates_a_genesis_only_chain(tmp_path: Path) -> None:
  path = tmp_path / "data" / "chain.json"
  assert main(["--chain-path", str(path)]) == 0
  with JsonChainStore(path) as store:
    blocks = store.load()
  assert blocks is not None
  assert [b.index for b in blocks] == [0]
  assert blocks[0].block_hash == GENESIS_BLOCK_HASH


def test_refuses_when_a_chain_already_exists(tmp_path: Path, capsys) -> None:
  path = tmp_path / "chain.json"
  assert main(["--chain-path", str(path)]) == 0
  before = path.read_bytes()
  assert main(["--chain-path", str(path)]) == 1
  assert "already exists" in capsys.readouterr().err
  assert path.read_bytes() == before  # never overwritten


def test_requires_the_chain_path(capsys) -> None:
  try:
    main([])
  except SystemExit as exc:
    assert exc.code == 2
  assert "--chain-path" in capsys.readouterr().err


ALLOWED_IMPORTS = {"__future__", "argparse", "sys", "collections", "pathlib", "blockchain_core"}
SRC_NODE = Path(__file__).resolve().parents[2] / "src" / "node"


def test_depends_on_blockchain_core_and_the_stdlib_only() -> None:
  # the one writer allowed outside ChainState (CN-TC-17.11) must not pull in the running node
  import ast

  tree = ast.parse((SRC_NODE / "init_chain.py").read_text(encoding="utf-8"))
  imported: set[str] = set()
  for node in ast.walk(tree):
    if isinstance(node, ast.ImportFrom):
      assert node.level == 0, "relative imports are not allowed"
      imported.add((node.module or "").split(".")[0])
    elif isinstance(node, ast.Import):
      imported |= {alias.name.split(".")[0] for alias in node.names}
    elif isinstance(node, ast.Name) and node.id in ("__import__", "importlib"):
      raise AssertionError("dynamic imports are not allowed")
  assert imported <= ALLOWED_IMPORTS, imported - ALLOWED_IMPORTS


def test_no_node_module_imports_the_init_cli() -> None:
  import ast

  for path in SRC_NODE.rglob("*.py"):
    if path.name == "init_chain.py":
      continue
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
      names = []
      if isinstance(node, ast.ImportFrom):
        names = [node.module or "", *(alias.name for alias in node.names)]
      elif isinstance(node, ast.Import):
        names = [alias.name for alias in node.names]
      assert not any("init_chain" in name for name in names), path


def test_refuses_over_a_leftover_pbft_state_file(tmp_path: Path, capsys) -> None:
  path = tmp_path / "chain.json"
  (tmp_path / "chain.json.pbft-state.json").write_text("{}", encoding="utf-8")
  assert main(["--chain-path", str(path)]) == 1
  assert "pbft-state" in capsys.readouterr().err
  assert not path.exists()
