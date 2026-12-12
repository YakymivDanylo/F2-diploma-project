"""Transport, headers and auth-degraded follow-ups of the Epic 3b traceability audit (PRD §3b
FR-17 to FR-22; QA TC-AC-4.20, 15.11, 15.13, 18.9, 19.7, 19.9, 20.3, 20.6, 20.11, 26.8)."""

from __future__ import annotations

import ast
import errno
import json
import logging
import os
import shutil
import subprocess
import sys
import tarfile
import textwrap
from collections.abc import Iterator
from io import BytesIO
from pathlib import Path
from typing import Any

import pytest
from auth_helpers import Node, accounts_dir, add_account, bearer, password, running_node
from node_helpers import NodeEnv
from test_auth_route_matrix import _protected

ROOT = Path(__file__).resolve().parents[2]
TESTS = ROOT / "tests"
POW = {"CONSENSUS_MODE": "pow", "EXPECTED_DIFFICULTY": "1"}
POSIX = pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
PRE_EPIC = "51b8d62^1"  # master just before the Epic 3b merge (PR #14)
H1 = "ab" * 32


@pytest.fixture
def pow_node(node_env: NodeEnv) -> Iterator[Node]:
  with running_node(node_env.env, **POW) as node:
    yield node


def _ids(node: Node) -> dict[str, str]:
  raw = json.loads((accounts_dir(node.env) / "accounts.json").read_bytes())
  return {a["username"]: a["account_id"] for a in raw["accounts"]}


# --- read-only accounts volume (POSIX) ---------------------------------------------------------


def _read_only(directory: Path) -> None:
  for path in directory.iterdir():
    if path.is_file():
      os.chmod(path, 0o400)
  os.chmod(directory, 0o500)


@POSIX
@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root ignores modes")
def test_read_only_store_after_boot_tc_ac_4_20_20_6(pow_node: Node) -> None:
  """The write permission removed after boot: reads and existing sessions keep working; each
  write path answers its specific `503`, never a `500` and never access."""
  op = bearer(pow_node.token("op1", add_account(pow_node.env, "op1", "operator")))
  secret = add_account(pow_node.env, "reg1")
  token = bearer(pow_node.token("reg1", secret))
  directory = accounts_dir(pow_node.env)
  _read_only(directory)
  try:
    assert pow_node.client.get("/auth/me", headers=token).status_code == 200
    assert pow_node.client.get("/admin/accounts", headers=op).status_code == 200
    writes = {
      "issue": pow_node.client.post("/documents", json={"hash": H1, "metadata": {}}, headers=token),
      "login": pow_node.login("reg1", secret),
      "change": pow_node.client.post(
        "/auth/change-password",
        json={"current_password": secret, "new_password": password()},
        headers=token,
      ),
      "create": pow_node.client.post(
        "/admin/accounts", json={"username": "reg2", "password": password()}, headers=op
      ),
    }
    for name, response in writes.items():
      assert response.status_code == 503, (name, response.text)
      code = response.json()["error"]["code"]
      assert code in ("auth_store_unavailable", "audit_unavailable"), (name, code)
    assert writes["login"].json()["error"]["code"] == "audit_unavailable"
    assert len(pow_node.app.state.context.mempool) == 0
  finally:
    os.chmod(directory, 0o700)
    for path in directory.iterdir():
      if path.is_file():
        os.chmod(path, 0o600)


@POSIX
@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root ignores modes")
def test_unsearchable_accounts_dir_is_503_never_500_tc_ac_15_7_20_1(pow_node: Node) -> None:
  """Found by the compose run of TC-AC-15.7: with the accounts directory at mode 0000 the
  permission check could not `lstat` the store files and the login answered `500`. It is a
  degraded cause with the `chmod` hint: login and a valid token answer `503`."""
  secret = add_account(pow_node.env, "reg1")
  token = bearer(pow_node.token("reg1", secret))
  directory = accounts_dir(pow_node.env)
  os.chmod(directory, 0)
  try:
    login = pow_node.login("reg1", secret)
    me = pow_node.client.get("/auth/me", headers=token)
    assert pow_node.client.get("/chain").status_code == 200
  finally:
    os.chmod(directory, 0o700)
  for response in (login, me):
    assert response.status_code == 503, response.text
    assert response.json()["error"]["code"] == "auth_store_unavailable"
  assert pow_node.login("reg1", secret).status_code == 200


# --- disk full ---------------------------------------------------------------------------------


def test_disk_full_fails_writes_and_keeps_reads_tc_ac_20_11(
  pow_node: Node, monkeypatch: pytest.MonkeyPatch
) -> None:
  from node.accounts import audit as audit_mod
  from node.accounts import fileio as fileio_mod

  secret = add_account(pow_node.env, "reg1")
  token = bearer(pow_node.token("reg1", secret))
  public = {p: pow_node.client.get(p).status_code for p in ("/chain", "/node/info", "/peers")}

  def full(*_args: Any, **_kwargs: Any) -> Any:
    raise OSError(errno.ENOSPC, "No space left on device")

  for module in (audit_mod, fileio_mod):
    monkeypatch.setattr(module.os, "write", full)
  login = pow_node.login("reg1", secret)
  issue = pow_node.client.post("/documents", json={"hash": H1, "metadata": {}}, headers=token)
  assert login.status_code == 503
  assert issue.status_code == 503 and issue.json()["error"]["code"] == "audit_unavailable"
  assert len(pow_node.app.state.context.mempool) == 0
  for path, status in public.items():
    assert pow_node.client.get(path).status_code == status
  assert pow_node.client.get("/auth/me", headers=token).status_code == 200


# --- one ERROR per cause -----------------------------------------------------------------------


def _damage_store(directory: Path) -> None:
  (directory / "accounts.json").write_bytes(b"{not json")


def _damage_version(directory: Path) -> None:
  (directory / "accounts.json").write_bytes(b'{"format_version":9,"accounts":[]}')


def _torn_tail(directory: Path) -> None:
  with open(directory / "audit.log", "ab") as handle:
    handle.write(b'{"seq":99,"torn')


def _invalid_last_line(directory: Path) -> None:
  with open(directory / "audit.log", "ab") as handle:
    handle.write(b'{"seq":99}\n')


def _missing_directory(directory: Path) -> None:
  shutil.rmtree(directory)


def _insecure(directory: Path) -> None:
  os.chmod(directory / "accounts.json", 0o644)


CAUSES = [
  pytest.param(_damage_store, "accounts.json", id="C1-not-json"),
  pytest.param(_damage_version, "accounts.json", id="C2-format-version"),
  pytest.param(_torn_tail, "audit-repair", id="C3-torn-tail"),
  pytest.param(_invalid_last_line, "audit-verify", id="C4-invalid-last-line"),
  pytest.param(_missing_directory, "ACCOUNTS_DIR", id="C5-missing-dir", marks=POSIX),
  pytest.param(_insecure, "chmod", id="C6-permissions", marks=POSIX),
]


@pytest.mark.parametrize(("damage", "hint"), CAUSES)
def test_one_error_line_per_cause_with_its_hint_tc_ac_20_3(
  node_env: NodeEnv, caplog: pytest.LogCaptureFixture, damage: Any, hint: str
) -> None:
  with running_node(node_env.env, **POW) as node:
    secret = add_account(node.env, "reg1")
    token = node.token("reg1", secret)
    caplog.clear()
    caplog.set_level(logging.ERROR, logger="node")
    damage(accounts_dir(node.env))
    for _ in range(20):
      assert node.login("reg1", secret).status_code == 503
  errors = [
    r for r in caplog.records if r.levelno >= logging.ERROR and "degraded:" in r.getMessage()
  ]
  per_request = [r for r in caplog.records if r.levelno >= logging.ERROR and r not in errors]
  assert len(per_request) <= 1  # at most the request that met the damage first
  assert len(errors) == 1, [(r.name, r.levelname, r.getMessage()) for r in caplog.records]
  message = errors[0].getMessage()
  assert hint in message
  for secret_part in (secret, token, "$argon2"):
    assert secret_part not in message


# --- headers, methods and paging ---------------------------------------------------------------


def test_admin_paging_follows_max_page_size_tc_ac_18_9(node_env: NodeEnv) -> None:
  with running_node(node_env.env, **POW, MAX_PAGE_SIZE="20") as node:
    op = bearer(node.token("op1", add_account(node.env, "op1", "operator")))
    for path in ("/admin/audit", "/admin/accounts"):
      assert node.client.get(f"{path}?limit=21", headers=op).status_code == 422, path
      assert node.client.get(f"{path}?limit=20", headers=op).status_code == 200, path


def test_other_methods_are_405_and_cors_never_allows_them_tc_ac_19_7(node_env: NodeEnv) -> None:
  origin = "http://localhost:5173"
  with running_node(node_env.env, **POW, CORS_ORIGINS=origin) as node:
    paths = sorted({path for _, path in _protected(node)} | {"/auth/login"})
    for path in paths:
      concrete = path.replace("{account_id}", "a" * 32)
      for method in ("PUT", "DELETE", "PATCH"):
        response = node.client.request(method, concrete)
        assert response.status_code == 405, (method, path, response.status_code)
        preflight = node.client.options(
          concrete,
          headers={"Origin": origin, "Access-Control-Request-Method": method},
        )
        allowed = preflight.headers.get("access-control-allow-methods", "")
        assert method not in allowed, (method, path, allowed)


def test_no_store_on_every_status_under_the_prefixes_tc_ac_19_9(pow_node: Node) -> None:
  op = bearer(pow_node.token("op1", add_account(pow_node.env, "op1", "operator")))
  secret = add_account(pow_node.env, "reg1")
  issuer = bearer(pow_node.token("reg1", secret))
  responses = {
    401: pow_node.client.get("/auth/me"),
    403: pow_node.client.get("/admin/accounts", headers=issuer),
    404: pow_node.client.post(f"/admin/accounts/{'b' * 32}/disable", headers=op),
    405: pow_node.client.put("/auth/login"),
    413: pow_node.client.post(
      "/auth/login", content=b"x" * 5000, headers={"Content-Type": "application/json"}
    ),
    422: pow_node.client.post("/auth/login", json={"username": "reg1"}),
  }
  for _ in range(5):
    pow_node.login("locked1", "wrong-password-1")
  responses[429] = pow_node.login("locked1", "wrong-password-1")
  (accounts_dir(pow_node.env) / "accounts.json").write_bytes(b"{broken")
  responses[503] = pow_node.login("reg1", secret)
  for status, response in responses.items():
    assert response.status_code == status, (status, response.status_code, response.text)
    assert response.headers.get("cache-control") == "no-store", status


# --- public responses are byte-identical to the pre-epic build ----------------------------------

_DUMP = textwrap.dedent(
  """
  import json, sys
  sys.path.insert(0, sys.argv[1])
  from fastapi.testclient import TestClient
  from node.config import load_config
  from node.main import create_app
  env = json.loads(sys.argv[2])
  paths = json.loads(sys.argv[3])
  out = {}
  with TestClient(create_app(load_config(env), mine=False)) as client:
    for path in paths:
      r = client.get(path)
      headers = {k: v for k, v in r.headers.items() if k not in ("date", "content-length")}
      out[path] = {"status": r.status_code, "headers": headers, "body": r.text}
  print(json.dumps(out))
  """
)

PUBLIC = [
  "/chain",
  "/node/info",
  "/peers",
  "/metrics/consensus",
  f"/documents/{H1}",
  "/documents/not-a-hash",
  "/chain?from=0&to=0",
]
VOLATILE = {"/node/info", "/metrics/consensus"}  # uptime-like values: shape is compared


def _dump(src: Path, env: dict[str, str]) -> dict[str, Any]:
  done = subprocess.run(
    [sys.executable, "-c", _DUMP, str(src), json.dumps(env), json.dumps(PUBLIC)],
    capture_output=True,
    text=True,
    timeout=120,
    cwd=src.parent,
  )
  assert done.returncode == 0, done.stderr[-2000:]
  result: dict[str, Any] = json.loads(done.stdout.strip().splitlines()[-1])
  return result


def _shape(value: Any) -> Any:
  if isinstance(value, dict):
    return {k: _shape(v) for k, v in value.items()}
  if isinstance(value, list):
    return [_shape(v) for v in value[:1]]
  return type(value).__name__


@pytest.mark.slow
def test_public_responses_match_the_pre_epic_build_tc_ac_15_11(
  node_env: NodeEnv, tmp_path: Path
) -> None:
  if shutil.which("git") is None:
    pytest.skip("git is not installed")
  archive = subprocess.run(
    ["git", "archive", PRE_EPIC, "src"], cwd=ROOT, capture_output=True, timeout=120
  )
  if archive.returncode != 0:
    pytest.skip("the pre-epic commit is not available in this checkout")
  old_root = tmp_path / "pre-epic"
  with tarfile.open(fileobj=BytesIO(archive.stdout)) as tar:
    tar.extractall(old_root, filter="data")
  runs = {}
  for name, src in (("old", old_root / "src"), ("new", ROOT / "src")):
    workdir = tmp_path / name
    workdir.mkdir()
    env = {
      **node_env.env,
      **POW,
      "CHAIN_PATH": str(workdir / "chain.json"),
      "ACCOUNTS_DIR": str(workdir / "accounts"),
    }
    runs[name] = _dump(src, env)
  for path in PUBLIC:
    old, new = runs["old"][path], runs["new"][path]
    assert new["status"] == old["status"], path
    assert new["headers"] == old["headers"], (path, old["headers"], new["headers"])
    assert "no-store" not in new["headers"].get("cache-control", "")
    if path in VOLATILE:
      assert _shape(json.loads(new["body"])) == _shape(json.loads(old["body"])), path
    else:
      assert new["body"] == old["body"], path


# --- static scans of the test suite -----------------------------------------------------------


def _test_files() -> list[Path]:
  return sorted(TESTS.rglob("test_*.py"))


def _is_documents_post(node: ast.Call) -> bool:
  func = node.func
  if not (isinstance(func, ast.Attribute) and func.attr in ("post", "request")):
    return False
  args = node.args[1:] if func.attr == "request" and node.args else node.args
  if func.attr == "request" and not (
    node.args and isinstance(node.args[0], ast.Constant) and node.args[0].value == "POST"
  ):
    return False
  return bool(args) and isinstance(args[0], ast.Constant) and args[0].value == "/documents"


def test_every_documents_post_in_the_suite_is_authenticated_tc_ac_15_13() -> None:
  """Every `POST /documents` in `tests/` sends credentials (a `headers=` argument, or a client
  of a module that authorizes its clients with `authorize(...)` / `issuer_headers(...)`), or is
  a test of the refusal or of the size limit that runs before authentication (it expects a
  `401`/`403`/`413`)."""
  unauthenticated = []
  found = 0
  for path in _test_files():
    text = path.read_text(encoding="utf-8")
    tree = ast.parse(text)
    # the module's clients come from `authorize(client)` or carry `issuer_headers(...)`
    module_authorizes = "authorize(" in text or "issuer_headers" in text
    for function in ast.walk(tree):
      if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
        continue
      source = ast.unparse(function)
      for call in ast.walk(function):
        if not (isinstance(call, ast.Call) and _is_documents_post(call)):
          continue
        found += 1
        keywords = {k.arg for k in call.keywords}
        if "headers" in keywords or None in keywords:
          continue
        refusal = any(code in source for code in ("401", "403", "413", "unauthenticated"))
        if module_authorizes or refusal:
          continue
        unauthenticated.append(f"{path.relative_to(ROOT)}::{function.name}")
  assert found > 50  # the scan really sees the suite
  assert unauthenticated == []


_POSIX_ONLY = {"chmod", "fchmod", "symlink", "symlink_to", "getuid", "geteuid", "fork", "openpty"}
_POSIX_NAMES = {"SIGKILL", "fcntl", "pty", "resource"}


def _guarded(node: ast.AST, parents: dict[ast.AST, ast.AST]) -> bool:
  """Inside an `if` / conditional that tests `sys.platform` or `hasattr(...)`."""
  current = node
  while current in parents:
    current = parents[current]
    if isinstance(current, (ast.If, ast.IfExp)):
      test = ast.unparse(current.test)
      if "platform" in test or "hasattr" in test or "os.name" in test:
        return True
  return False


def _private_chmod(node: ast.AST, parents: dict[ast.AST, ast.AST]) -> bool:
  """`os.chmod(path, 0o600 | 0o700)` only makes a file private: harmless on every platform."""
  call = parents.get(node)
  if not (isinstance(call, ast.Call) and call.func is node and len(call.args) == 2):
    return False
  mode = call.args[1]
  return isinstance(mode, ast.Constant) and mode.value in (0o600, 0o700)


def _skips_windows(function: ast.FunctionDef, module_marks: str) -> bool:
  decorators = " ".join(ast.unparse(d) for d in function.decorator_list)
  text = decorators + " " + module_marks
  if "win32" in text or "POSIX" in text:
    return True
  first = function.body[0] if function.body else None
  return first is not None and "win32" in ast.unparse(first) and "skip" in ast.unparse(first)


def test_platform_specific_tests_carry_the_platform_skip_tc_ac_26_8() -> None:
  """Every Epic 3b test that uses POSIX-only APIs (modes, symlinks, `fcntl`, `pty`, `SIGKILL`,
  `resource`) either skips on Windows or guards the call by a platform check; tests named for
  Windows behaviour carry the inverse skip."""
  offenders, checked = [], 0
  epic = [p for p in _test_files() if p.name.startswith(("test_auth", "test_accounts"))]
  for path in epic:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
    module_marks = " ".join(
      ast.unparse(n)
      for n in tree.body
      if isinstance(n, ast.Assign)
      and any(isinstance(t, ast.Name) and t.id == "pytestmark" for t in n.targets)
    )
    helpers = {
      n.name: n
      for n in tree.body
      if isinstance(n, ast.FunctionDef) and not n.name.startswith("test_")
    }
    for function in [
      n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name.startswith("test_")
    ]:
      bodies = [function] + [
        helpers[c.func.id]
        for c in ast.walk(function)
        if isinstance(c, ast.Call) and isinstance(c.func, ast.Name) and c.func.id in helpers
      ]
      uses = []
      for body in bodies:
        for node in ast.walk(body):
          name = (
            node.attr
            if isinstance(node, ast.Attribute)
            else node.id
            if isinstance(node, ast.Name)
            else None
          )
          if name in _POSIX_ONLY or name in _POSIX_NAMES:
            if not _guarded(node, parents) and not _private_chmod(node, parents):
              uses.append(name)
      if uses:
        checked += 1
        if not _skips_windows(function, module_marks):
          offenders.append(f"{path.name}::{function.name} uses {sorted(set(uses))}")
      if "windows" in function.name and "only_on_windows" not in function.name:
        decorators = " ".join(ast.unparse(d) for d in function.decorator_list)
        if "skipif" in decorators:
          assert '!= "win32"' in decorators or "!= 'win32'" in decorators, function.name
  assert checked >= 5  # the scan really finds the POSIX tests
  assert offenders == []
