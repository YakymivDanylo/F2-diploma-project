"""Epic 3b against the real containers (QA TC-AC-15.7, 10.4, 15.5, 15.6, 20.10, 21.3, 21.5,
21.7, 21.8, 21.9, 21.10, 22.5): accounts live in each node's own volume, the offline
`accounts-nodeN` services act on that volume only, and a damaged store degrades only its node.

Each scenario starts its OWN compose project (`diploma-tc`, or `diploma-tc-pow`) and removes
only that project's containers and volumes (`down -v`); the standard demo network must be DOWN
because both publish ports 8001-8004. Prepare with: python docker/gen_demo_keys.py;
docker compose build. Skipped without Docker or the image (failed with REQUIRE_LIVE=1)."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
IMAGE = "diploma-node:latest"
NODES = ("node1", "node2", "node3", "node4")
TIMEOUT_S = 90.0

pytestmark = pytest.mark.slow


def _unavailable(reason: str) -> None:
  if os.environ.get("REQUIRE_LIVE") == "1":
    pytest.fail(reason)
  pytest.skip(reason)


def _port_free(port: int) -> bool:
  with socket.socket() as probe:
    return probe.connect_ex(("127.0.0.1", port)) != 0


def _prerequisites() -> None:
  if shutil.which("docker") is None:
    _unavailable("Docker is not installed")
  probe = subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True, check=False)
  if probe.returncode != 0:
    _unavailable("image not built (docker compose build)")
  for needed in ("config/validators.json", "config/issuers.json", "data/keys/node1/node.pem"):
    if not (ROOT / needed).exists():
      _unavailable("demo keys missing (python docker/gen_demo_keys.py)")
  if not all(_port_free(8000 + i) for i in range(1, 5)):
    _unavailable("ports 8001-8004 are in use: stop the demo network first (docker compose down)")


class Net:
  """One isolated compose project of the demo network."""

  def __init__(self, project: str, mode: str) -> None:
    self.project = project
    self.env = {**os.environ, "CONSENSUS_MODE": mode, "EXPECTED_DIFFICULTY": "8"}

  def compose(
    self, *args: str, stdin: str | None = None, check: bool = True, timeout: int = 300
  ) -> subprocess.CompletedProcess[str]:
    done = subprocess.run(
      ["docker", "compose", "-p", self.project, *args],
      cwd=ROOT,
      env=self.env,
      input=stdin,
      capture_output=True,
      text=True,
      timeout=timeout,
      check=False,
    )
    if check:
      assert done.returncode == 0, (args, done.stdout[-2000:], done.stderr[-2000:])
    return done

  def accounts(
    self, node: str, *argv: str, stdin: str | None = None, tty: bool = False
  ) -> subprocess.CompletedProcess[str]:
    flags = [] if tty else ["-T"]
    return self.compose(
      "--profile", "accounts", "run", "--rm", *flags, f"accounts-{node}", *argv,
      stdin=stdin, check=False,
    )  # fmt: skip

  def shell(self, node: str, script: str) -> subprocess.CompletedProcess[str]:
    """A shell as uid 10001 on `node`'s volume (the accounts service, no network)."""
    return self.compose(
      "--profile", "accounts", "run", "--rm", "-T", "--entrypoint", "setpriv", f"accounts-{node}",
      "--reuid=10001", "--regid=10001", "--clear-groups", "sh", "-c", script, check=False,
    )  # fmt: skip

  def digest(self, node: str) -> str:
    done = self.shell(node, "cd /data/accounts 2>/dev/null && sha256sum * 2>/dev/null | sort")
    return hashlib.sha256(done.stdout.encode()).hexdigest()

  def create(self, node: str, username: str, role: str = "issuer") -> str:
    secret = "tc-" + secrets.token_urlsafe(18)
    done = self.accounts(
      node, "create", "--role", role, "--username", username, "--password-stdin",
      stdin=secret + "\n",
    )  # fmt: skip
    assert done.returncode == 0, done.stderr
    return secret

  def logs(self, node: str) -> str:
    return self.compose("logs", "--no-color", node).stdout


def _url(node: str, path: str) -> str:
  return f"http://127.0.0.1:{8000 + int(node[-1])}{path}"


def call(
  node: str, path: str, body: dict[str, Any] | None = None, token: str | None = None
) -> tuple[int, dict[str, Any]]:
  headers = {"content-type": "application/json"}
  if token is not None:
    headers["authorization"] = f"Bearer {token}"
  data = None if body is None else json.dumps(body).encode()
  request = urllib.request.Request(_url(node, path), data=data, headers=headers)
  try:
    with urllib.request.urlopen(request, timeout=10) as response:
      return response.status, json.load(response)
  except urllib.error.HTTPError as exc:
    return exc.code, json.loads(exc.read() or b"{}")


def login(node: str, username: str, secret: str) -> tuple[int, dict[str, Any]]:
  return call(node, "/auth/login", {"username": username, "password": secret})


def wait(predicate: Any, what: str, timeout: float = TIMEOUT_S) -> Any:
  deadline = time.monotonic() + timeout
  while time.monotonic() < deadline:
    try:
      result = predicate()
    except OSError:
      result = None
    if result:
      return result
    time.sleep(1)
  raise AssertionError(f"timed out waiting for {what}")


def serving(node: str) -> bool:
  status, info = call(node, "/node/info")
  return status == 200 and info.get("serving") is True


def issue(node: str, token: str | None, tag: str) -> tuple[int, dict[str, Any], str]:
  digest = hashlib.sha256(f"{tag}-{time.time_ns()}".encode()).hexdigest()
  deadline = time.monotonic() + TIMEOUT_S
  while True:  # 503 no_primary is the documented transient answer while view 0 is agreed
    status, body = call(node, "/documents", {"hash": digest, "metadata": {"t": tag}}, token)
    if not (status == 503 and body.get("error", {}).get("code") == "no_primary"):
      return status, body, digest
    if time.monotonic() > deadline:
      return status, body, digest
    time.sleep(1)


def finalized_everywhere(digest: str) -> bool:
  return all(call(n, f"/documents/{digest}")[0] == 200 for n in NODES)


def _up(project: str, mode: str) -> Iterator[Net]:
  _prerequisites()
  net = Net(project, mode)
  try:
    net.compose("--profile", "init", "run", "--rm", "init")
    net.compose("up", "-d", "node1", "node2", "node3", "node4")
    wait(lambda: all(serving(n) for n in NODES), "all four nodes serving")
    yield net
  finally:
    net.compose("down", "-v", "--remove-orphans", check=False)


@pytest.fixture(scope="module")
def pbft() -> Iterator[Net]:
  yield from _up("diploma-tc", "pbft")


# --- PBFT: one project for the scenarios below, in file order ---------------------------------


def test_nodes_boot_without_accounts_and_pick_them_up_live_tc_ac_21_10_21_3(pbft: Net) -> None:
  """Booted before any account exists: every node logs the zero-operator WARNING; accounts
  created afterwards on node2 only work at node2 without a restart and are unknown to the
  other nodes (issuance there `401`)."""
  for node in NODES:
    assert "no active operator account exists" in pbft.logs(node), node
  pbft.create("node2", "op2", "operator")
  secret = pbft.create("node2", "reg2")
  status, session = login("node2", "reg2", secret)
  assert status == 200, session
  token = session["token"]
  for node in ("node1", "node3", "node4"):
    assert login(node, "reg2", secret)[0] == 401
    status, body, _ = issue(node, token, "elsewhere")
    assert status == 401 and body["error"]["code"] == "unauthenticated", (node, body)
  status, body, digest = issue("node2", token, "home")
  assert status == 202, body
  wait(lambda: finalized_everywhere(digest), "the node2 document on all four nodes")


def test_cli_services_touch_only_their_own_volume_tc_ac_21_5_22_5(pbft: Net) -> None:
  pbft.create("node3", "reg3")
  before = {n: pbft.digest(n) for n in NODES}
  steps = [
    ("list",),
    ("disable", "--username", "reg3"),
    ("reset-password", "--username", "reg3", "--password-stdin"),
    ("audit-verify",),
  ]
  for argv in steps:
    done = pbft.accounts("node3", *argv, stdin="tc-" + secrets.token_urlsafe(18) + "\n")
    assert done.returncode == 0, (argv, done.stderr)
  after = {n: pbft.digest(n) for n in NODES}
  assert after["node3"] != before["node3"]
  assert {n: after[n] for n in ("node1", "node2", "node4")} == {
    n: before[n] for n in ("node1", "node2", "node4")
  }
  # TC-AC-22.5: a torn tail on node2's volume is repaired there and nowhere else
  assert (
    pbft.shell("node2", 'printf \'{"seq":99,"torn\' >> /data/accounts/audit.log').returncode == 0
  )
  others = {n: pbft.digest(n) for n in ("node1", "node3", "node4")}
  assert pbft.accounts("node2", "audit-verify").returncode != 0
  repaired = pbft.accounts("node2", "audit-repair")
  assert repaired.returncode == 0, repaired.stderr
  assert pbft.accounts("node2", "audit-verify").returncode == 0
  assert {n: pbft.digest(n) for n in ("node1", "node3", "node4")} == others


def _volumes() -> str:
  done = subprocess.run(
    ["docker", "volume", "ls", "--format", "{{.Name}}"], capture_output=True, text=True, check=True
  )
  return done.stdout


def test_unknown_accounts_service_is_rejected_tc_ac_21_7(pbft: Net) -> None:
  volumes = _volumes()
  done = pbft.accounts("node9", "list")
  assert done.returncode != 0
  assert "node9" in done.stderr and "service" in done.stderr.lower()
  after = _volumes()
  assert after == volumes and "node9" not in after


def test_insecure_volume_mode_is_refused_with_the_fix_tc_ac_21_8(pbft: Net) -> None:
  assert pbft.shell("node4", "chmod 0755 /data/accounts").returncode == 0
  try:
    done = pbft.accounts(
      "node4", "create", "--role", "issuer", "--username", "reg4", "--password-stdin",
      stdin="tc-" + secrets.token_urlsafe(18) + "\n",
    )  # fmt: skip
    assert done.returncode == 2, done.stderr
    assert "chmod" in done.stderr
  finally:
    assert pbft.shell("node4", "chmod 0700 /data/accounts").returncode == 0
  assert "reg4" not in pbft.accounts("node4", "list").stdout


def test_password_source_without_a_terminal_tc_ac_21_9(pbft: Net) -> None:
  """`-T` (no TTY) without `--password-stdin`: exit `2`, nothing created. The pseudo-TTY
  prompt path needs an interactive terminal on the host and is checked on POSIX only."""
  done = pbft.accounts("node1", "create", "--role", "issuer", "--username", "notty1")
  assert done.returncode == 2, (done.stdout, done.stderr)
  assert "notty1" not in pbft.accounts("node1", "list").stdout
  if sys.platform == "win32":
    return
  import pty

  secret = "tc-" + secrets.token_urlsafe(18)
  argv = ["docker", "compose", "-p", pbft.project, "--profile", "accounts", "run", "--rm",
          "accounts-node1", "create", "--role", "issuer", "--username", "tty1"]  # fmt: skip
  pid, fd = pty.fork()
  if pid == 0:  # pragma: no cover - the child
    os.chdir(ROOT)
    os.execvpe("docker", argv, pbft.env)
  seen = b""
  deadline = time.monotonic() + 120
  for answer in range(2):
    while seen.lower().count(b"password:") <= answer and time.monotonic() < deadline:
      try:
        seen += os.read(fd, 1024)
      except OSError:
        break
    os.write(fd, secret.encode() + b"\n")
  while time.monotonic() < deadline:
    try:
      chunk = os.read(fd, 1024)
    except OSError:
      break
    if not chunk:
      break
    seen += chunk
  _, status = os.waitpid(pid, 0)
  assert os.waitstatus_to_exitcode(status) == 0, seen
  assert secret.encode() not in seen
  assert login("node1", "tty1", secret)[0] == 200


def _degrade_node3(net: Net, damage: str, restore: str, token: str) -> None:
  assert net.shell("node3", damage).returncode == 0
  try:
    for path in ("/chain", "/node/info", "/peers", "/metrics/consensus"):
      assert call("node3", path)[0] == 200, path
    status, body = login("node3", "reg3b", "whatever-password-1")
    assert status == 503, body
    status, body, _ = issue("node3", token, "degraded")
    assert status == 503, body
    assert call("node3", "/admin/accounts", token=token)[0] == 503
    status, body, digest = issue("node2", net.token2, "during-node3-outage")  # type: ignore[attr-defined]
    assert status == 202, body
    wait(lambda: finalized_everywhere(digest), "the node2 document on all four, node3 included")
    _, info = call("node3", "/node/info")
    assert info["chain_valid"] is True and info["serving"] is True
  finally:
    assert net.shell("node3", restore).returncode == 0
  wait(lambda: login("node3", "reg3b", net.secret3)[0] == 200, "node3 to recover")  # type: ignore[attr-defined]


def test_a_degraded_store_degrades_only_its_node_tc_ac_15_7(pbft: Net) -> None:
  """Node3 degraded by three causes in turn (unreadable directory, corrupt `accounts.json`,
  insecure permissions): it keeps validating, syncing and taking part in PBFT, its public
  GETs are normal, and only its login, issuance and admin routes answer `503`."""
  pbft.secret3 = pbft.create("node3", "reg3b")  # type: ignore[attr-defined]
  pbft.create("node3", "op3", "operator")
  token3 = login("node3", "reg3b", pbft.secret3)[1]["token"]  # type: ignore[attr-defined]
  secret2 = pbft.create("node2", "reg2b")
  pbft.token2 = login("node2", "reg2b", secret2)[1]["token"]  # type: ignore[attr-defined]
  causes = [
    ("chmod 000 /data/accounts", "chmod 0700 /data/accounts"),
    (
      "cp /data/accounts/accounts.json /data/accounts.bak && "
      "printf '{broken' > /data/accounts/accounts.json",
      "cat /data/accounts.bak > /data/accounts/accounts.json && rm /data/accounts.bak",
    ),
    ("chmod 0644 /data/accounts/accounts.json", "chmod 0600 /data/accounts/accounts.json"),
  ]
  for damage, restore in causes:
    _degrade_node3(pbft, damage, restore, token3)


def test_removed_accounts_dir_of_node1_tc_ac_20_10_15_6(pbft: Net) -> None:
  """Node1's accounts dir removed: issuance at node1 `503 auth_store_unavailable`, node2 is
  unaffected (its own accounts still log in; node1's account never could), all four nodes keep
  finalizing. Runs last: node1 stays degraded until the project is removed."""
  secret1 = pbft.create("node1", "reg1")
  token1 = login("node1", "reg1", secret1)[1]["token"]
  assert pbft.shell("node1", "rm -rf /data/accounts").returncode == 0
  status, body, _ = issue("node1", token1, "removed")
  assert status == 503 and body["error"]["code"] == "auth_store_unavailable", body
  assert login("node2", "reg1", secret1)[0] == 401  # TC-AC-15.6: no replication
  assert login("node2", "reg2b", "tc-wrong-password-123")[0] == 401
  status, body, digest = issue("node2", pbft.token2, "node1-store-gone")  # type: ignore[attr-defined]
  assert status == 202, body
  wait(lambda: finalized_everywhere(digest), "finalization on all four with node1 degraded")


# --- PoW: a second, separate project ------------------------------------------------------------


@pytest.fixture
def pow_net(pbft: Net) -> Iterator[Net]:
  pbft.compose("down", "-v", "--remove-orphans", check=False)  # the ports are shared
  yield from _up("diploma-tc-pow", "pow")


def test_pow_issuance_at_node2_is_mined_and_adopted_tc_ac_10_4_15_5(pow_net: Net) -> None:
  _, info = call("node2", "/node/info")
  assert info["algorithm"] == "pow"
  secret = pow_net.create("node2", "reg2")
  token = login("node2", "reg2", secret)[1]["token"]
  assert issue("node2", None, "anonymous")[0] == 401  # the same authorization as PBFT
  status, body, digest = issue("node2", token, "pow")
  assert status == 202 and body["issuer_id"] == "issuer2", body
  wait(lambda: finalized_everywhere(digest), "the mined block adopted by all four nodes", 180)
