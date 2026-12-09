"""CN-TC-10.4 and CN-TC-10.5 against real containers (skipped without Docker or the built image).

10.5 runs one throw-away container; 10.4 starts its own compose project (`diploma-crash`) and
needs the standard demo network to be DOWN, because both publish the same loopback ports.
Prepare with: python docker/gen_demo_keys.py; docker compose build.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import shutil
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
IMAGE = "diploma-node:latest"
PROJECT = "diploma-crash"


def _docker(*args: str, check: bool = True, timeout: int = 180) -> subprocess.CompletedProcess:
  return subprocess.run(
    ["docker", *args],
    cwd=ROOT,
    capture_output=True,
    text=True,
    timeout=timeout,
    check=check,
  )


@pytest.fixture(scope="module")
def demo_assets() -> None:
  if shutil.which("docker") is None:
    pytest.skip("Docker is not installed")
  if _docker("image", "inspect", IMAGE, check=False).returncode != 0:
    pytest.skip("image not built (docker compose build)")
  for needed in ("config/validators.json", "config/issuers.json", "data/keys/node1/node.pem"):
    if not (ROOT / needed).exists():
      pytest.skip("demo keys missing (python docker/gen_demo_keys.py)")


def test_unsafe_fault_tolerance_fails_startup_with_an_explicit_error(
  demo_assets: None, tmp_path: Path
) -> None:
  # CN-TC-10.5 (decision L4): n = 4 but f = 2 violates n >= 3f + 1
  registry = json.loads((ROOT / "config/validators.json").read_text(encoding="utf-8"))
  registry["f"] = 2
  bad = tmp_path / "validators.json"
  bad.write_text(json.dumps(registry), encoding="utf-8")
  result = _docker(
    "run", "--rm",
    "--cap-drop", "ALL", "--cap-add", "CHOWN", "--cap-add", "DAC_OVERRIDE",
    "--cap-add", "FOWNER", "--cap-add", "SETUID", "--cap-add", "SETGID",
    "--tmpfs", "/run/node-keys:mode=0700,uid=10001",
    "-v", f"{ROOT / 'data/keys/node1'}:/run/keys-src:ro",
    "-v", f"{ROOT / 'config/issuers.json'}:/app/config/issuers.json:ro",
    "-v", f"{bad}:/app/config/validators.json:ro",
    "-e", "NODE_ID=node1", "-e", "ISSUER_ID=issuer1", "-e", "CONSENSUS_MODE=pbft",
    "-e", "NODE_PORT=8000",
    "-e", "NODE_KEY_PATH=/run/node-keys/node.pem",
    "-e", "ISSUER_KEY_PATH=/run/node-keys/issuer.pem",
    "-e", "CHAIN_PATH=/data/chain.json",
    "-e", "VALIDATORS_PATH=/app/config/validators.json",
    "-e", "ISSUERS_PATH=/app/config/issuers.json",
    IMAGE,
    check=False,
  )  # fmt: skip
  output = result.stdout + result.stderr
  assert result.returncode != 0
  assert "n=4" in output and "f=2" in output and "n >= 3f + 1" in output


def _port_free(port: int) -> bool:
  import socket

  with socket.socket() as probe:
    return probe.connect_ex(("127.0.0.1", port)) != 0


def _compose(*args: str, check: bool = True, timeout: int = 300) -> subprocess.CompletedProcess:
  return _docker(
    "compose", "-p", PROJECT, "-f", "docker-compose.yml", "-f", str(OVERRIDE), *args,
    check=check, timeout=timeout,
  )  # fmt: skip


OVERRIDE: Path  # set by the test: a file in pytest's tmp_path, never in the developer's data/


def _json(url: str, body: dict | None = None, token: str | None = None) -> tuple[int, dict]:
  headers = {"content-type": "application/json"}
  if token is not None:
    headers["authorization"] = f"Bearer {token}"
  request = urllib.request.Request(
    url, data=None if body is None else json.dumps(body).encode(), headers=headers
  )
  try:
    with urllib.request.urlopen(request, timeout=5) as response:
      return response.status, json.load(response)
  except urllib.error.HTTPError as exc:
    return exc.code, json.loads(exc.read() or b"{}")


def test_one_crash_looping_container_does_not_hang_the_rest(
  demo_assets: None, tmp_path: Path
) -> None:
  global OVERRIDE
  OVERRIDE = tmp_path / "compose.crashloop.override.yml"
  # CN-TC-10.4: node4 cannot boot (bad CONSENSUS_MODE) and is limited to 3 restarts; node1..3
  # become healthy anyway (no depends_on chain) and still finalize a document (quorum 3 of 4).
  if not all(_port_free(8000 + i) for i in range(1, 5)):
    pytest.skip("ports 8001-8004 are in use: stop the demo network first (docker compose down)")
  OVERRIDE.write_text(
    "services:\n  node4:\n    restart: 'on-failure:3'\n    environment:\n"
    "      CONSENSUS_MODE: not-a-mode\n",
    encoding="utf-8",
  )
  try:
    _compose("--profile", "init", "run", "--rm", "init")
    _compose("up", "-d")
    deadline = time.monotonic() + 90
    healthy: set[int] = set()
    while time.monotonic() < deadline and healthy != {1, 2, 3}:
      healthy = {i for i in (1, 2, 3) if _serving(i)}
      time.sleep(1)
    assert healthy == {1, 2, 3}
    # Epic 3b: issuance needs an issuer session on node2 (created offline by its accounts CLI)
    secret = "crash-" + secrets.token_urlsafe(18)
    created = subprocess.run(
      ["docker", "compose", "-p", PROJECT, "-f", "docker-compose.yml", "-f", str(OVERRIDE),
       "--profile", "accounts", "run", "--rm", "-T", "accounts-node2",
       "create", "--role", "issuer", "--username", "crash-issuer", "--password-stdin"],
      cwd=ROOT, input=secret + "\n", capture_output=True, text=True, timeout=180, check=False,
    )  # fmt: skip
    assert created.returncode == 0, created.stderr
    login = {"username": "crash-issuer", "password": secret}
    status, session = _json("http://127.0.0.1:8002/auth/login", login)
    assert status == 200, session
    token = session["token"]
    digest = hashlib.sha256(f"crash-{time.time_ns()}".encode()).hexdigest()
    deadline = time.monotonic() + 60  # 503 no_primary: the view-0 primary is still being agreed
    while True:
      status, body = _json(
        "http://127.0.0.1:8002/documents", {"hash": digest, "metadata": {}}, token
      )
      if status != 503 or time.monotonic() > deadline:
        break
      time.sleep(1)
    assert status == 202, body
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
      if all(_json(f"http://127.0.0.1:800{i}/documents/{digest}")[0] == 200 for i in (1, 2, 3)):
        break
      time.sleep(1)
    else:
      raise AssertionError("the document did not finalize on node1..3")
    # node4 never becomes healthy and, after its 3 restarts, stays exited with a failure code
    deadline = time.monotonic() + 60
    state: dict = {}
    while time.monotonic() < deadline:
      state = _node4()
      if state.get("State") == "exited":
        break
      time.sleep(1)
    assert state.get("State") == "exited" and state.get("ExitCode") != 0, state
    assert not _serving(4)
  finally:
    _compose("down", "-v", check=False)


def _node4() -> dict:
  out = _compose("ps", "-a", "--format", "json", "node4", check=False).stdout.strip()
  return json.loads(out.splitlines()[0]) if out else {}


def _serving(index: int) -> bool:
  try:
    status, info = _json(f"http://127.0.0.1:800{index}/node/info")
  except OSError:
    return False
  return status == 200 and info.get("serving") is True
