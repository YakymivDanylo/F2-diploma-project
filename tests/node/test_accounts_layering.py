"""TC-AC-17.6: import-graph rules of PRD §3b "Architecture constraints" (AST + offline import)."""

from __future__ import annotations

import ast
import os
import subprocess
import sys
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[2] / "src"
ACCOUNTS = SRC / "node" / "accounts"
CORE = SRC / "blockchain_core"

FORBIDDEN_IN_ACCOUNTS = (
  "fastapi",
  "starlette",
  "node.api",
  "node.main",
  "node.context",
  "node.consensus",
  "node.network",
)
# Third-party roots the accounts package may use besides the standard library.
ALLOWED_THIRD_PARTY = ("argon2", "blockchain_core")
# The only public core names the accounts package may use: the project's one JSON encoder and
# its one hash entry point (`hashlib` itself is confined to `blockchain_core/hashing.py`).
ALLOWED_CORE_NAMES = frozenset({"canonicalize", "sha256_hex"})


def _module_name(path: Path, src: Path) -> str:
  parts = list(path.relative_to(src).with_suffix("").parts)
  if parts[-1] == "__init__":
    parts.pop()
  return ".".join(parts)


def _imports(path: Path, src: Path) -> list[tuple[int, str, tuple[str, ...]]]:
  """(line, absolute module, imported names) for every import in `path`, relatives resolved."""
  tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
  module = _module_name(path, src)
  package = module if path.name == "__init__.py" else module.rpartition(".")[0]
  found: list[tuple[int, str, tuple[str, ...]]] = []
  for node in ast.walk(tree):
    if isinstance(node, ast.Import):
      # A bare `import pkg` exposes every public name: record it as such.
      found.extend((node.lineno, alias.name, ("<module>",)) for alias in node.names)
    elif isinstance(node, ast.ImportFrom):
      names = tuple(alias.name for alias in node.names)
      if node.level:
        base = package.split(".")
        base = base[: len(base) - (node.level - 1)] if node.level > 1 else base
        target = ".".join([*base, node.module] if node.module else base)
      else:
        target = node.module or ""
      found.append((node.lineno, target, names))
      # `from pkg import sub` may import a submodule: check the qualified name as well.
      found.extend((node.lineno, f"{target}.{name}", ()) for name in names if name != "*")
  return found


def _is_under(module: str, prefix: str) -> bool:
  return module == prefix or module.startswith(prefix + ".")


def accounts_violations(src: Path) -> list[str]:
  """Every forbidden import in `src/node/accounts/**`."""
  problems: list[str] = []
  for path in sorted((src / "node" / "accounts").rglob("*.py")):
    for line, module, names in _imports(path, src):
      where = f"{path.relative_to(src)}:{line}: {module}"
      root = module.split(".")[0]
      if any(_is_under(module, banned) for banned in FORBIDDEN_IN_ACCOUNTS):
        problems.append(f"{where} is forbidden in node.accounts")
      elif root == "node":
        if not _is_under(module, "node.accounts"):
          problems.append(f"{where}: node.accounts may import only node.accounts.*")
      elif root == "blockchain_core":
        if module == "blockchain_core":
          if not set(names) <= ALLOWED_CORE_NAMES:
            problems.append(f"{where}: only {sorted(ALLOWED_CORE_NAMES)} of blockchain_core")
        elif module.removeprefix("blockchain_core.") not in ALLOWED_CORE_NAMES:
          problems.append(f"{where}: only the public blockchain_core names are allowed")
      elif root not in sys.stdlib_module_names and root not in ALLOWED_THIRD_PARTY:
        problems.append(f"{where}: third-party import outside the allow-list")
  return problems


def core_violations(src: Path) -> list[str]:
  """Every import of `node` from `src/blockchain_core/**` (the core never depends on Epic 3)."""
  problems: list[str] = []
  for path in sorted((src / "blockchain_core").rglob("*.py")):
    for line, module, _names in _imports(path, src):
      if _is_under(module, "node"):
        problems.append(f"{path.relative_to(src)}:{line}: {module}")
  return problems


# ------------------------------------------------------------------ the real tree


def test_accounts_package_exists() -> None:
  assert (ACCOUNTS / "__init__.py").is_file()
  assert (ACCOUNTS / "model.py").is_file()
  assert (ACCOUNTS / "fileio.py").is_file()


def test_accounts_package_respects_the_import_rules() -> None:
  assert accounts_violations(SRC) == []


def test_blockchain_core_never_imports_node() -> None:
  assert core_violations(SRC) == []


def test_fileio_never_uses_the_private_core_lock_helper() -> None:
  text = (ACCOUNTS / "fileio.py").read_text(encoding="utf-8")
  assert "_acquire_lock" not in text
  assert "chain_store" not in text


# ------------------------------------------------------------------ negative fixtures


def _fake_tree(tmp_path: Path, files: dict[str, str]) -> Path:
  src = tmp_path / "src"
  for rel, body in {"node/__init__.py": "", "node/accounts/__init__.py": "", **files}.items():
    target = src / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(body, encoding="utf-8")
  (src / "blockchain_core").mkdir(exist_ok=True)
  (src / "blockchain_core" / "__init__.py").write_text(
    files.get("blockchain_core/__init__.py", ""), encoding="utf-8"
  )
  return src


@pytest.mark.parametrize(
  "body",
  [
    "import fastapi\n",
    "from fastapi import Request\n",
    "import starlette.requests\n",
    "from starlette import status\n",
    "from node.api import documents\n",
    "from node import api\n",
    "from node import main\n",
    "import node.context\n",
    "from node.consensus.pbft import PbftEngine\n",
    "from node.network import connection_manager\n",
    "from ..api import documents\n",
    "from .. import context\n",
    "from node.errors import ApiError\n",
    "from blockchain_core import Chain\n",
    "import blockchain_core\n",
    "from blockchain_core.storage.chain_store import _acquire_lock\n",
    "import requests\n",
    "if True:\n  from typing import TYPE_CHECKING\n  import fastapi\n",
    "def f() -> None:\n  import starlette\n",
  ],
)
def test_checker_flags_a_forbidden_import(tmp_path: Path, body: str) -> None:
  src = _fake_tree(tmp_path, {"node/accounts/bad.py": body})
  assert accounts_violations(src) != []


@pytest.mark.parametrize(
  "body",
  [
    "import os\nimport re\nfrom pathlib import Path\n",
    "from blockchain_core import canonicalize\n",
    "import argon2\nfrom argon2 import PasswordHasher\n",
    "from node.accounts import model\n",
    "from .model import Role\n",
    "from . import fileio\n",
  ],
)
def test_checker_accepts_allowed_imports(tmp_path: Path, body: str) -> None:
  src = _fake_tree(tmp_path, {"node/accounts/ok.py": body})
  assert accounts_violations(src) == []


def test_checker_flags_core_importing_node(tmp_path: Path) -> None:
  src = _fake_tree(tmp_path, {"blockchain_core/__init__.py": "from node import errors\n"})
  assert core_violations(src) != []


# ------------------------------------------------------------------ offline import


_BLOCKED_IMPORT = """
import importlib, pkgutil, sys

class _Block:
  def find_spec(self, name, path=None, target=None):
    if name.split(".")[0] in ("fastapi", "starlette"):
      raise ImportError(f"blocked for the test: {name}")
    return None

sys.meta_path.insert(0, _Block())
import node.accounts
for info in pkgutil.walk_packages(node.accounts.__path__, "node.accounts."):
  importlib.import_module(info.name)
loaded = sorted(m for m in sys.modules if m.split(".")[0] in ("fastapi", "starlette"))
assert not loaded, loaded
print("ok")
"""


def test_accounts_imports_with_fastapi_and_starlette_blocked() -> None:
  env = dict(os.environ, PYTHONPATH=str(SRC))
  result = subprocess.run(
    [sys.executable, "-c", _BLOCKED_IMPORT],
    capture_output=True,
    text=True,
    env=env,
    timeout=120,
  )
  assert result.returncode == 0, result.stderr
  assert result.stdout.strip() == "ok"
