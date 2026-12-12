"""docker-compose.yml: static checks (no Docker needed) for the 4-institution demo network.

The live part (bring the network up, submit a document, assert convergence) is added in the
later Slice 19 steps and is skipped when Docker is not available.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
NODES = ["node1", "node2", "node3", "node4"]


@pytest.fixture(scope="module")
def compose() -> dict:
  return yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))


def _svc(compose: dict, name: str) -> dict:
  return compose["services"][name]


def _env(service: dict) -> dict[str, str]:
  env = service.get("environment", {})
  assert isinstance(env, dict), "use the mapping form of `environment`"
  return {key: str(value) for key, value in env.items()}


def test_four_node_services(compose: dict) -> None:
  nodes = [name for name in compose["services"] if name in NODES]
  assert nodes == NODES
  for name in NODES:
    assert _env(_svc(compose, name))["NODE_ID"] == name


def test_one_distinct_issuer_per_institution(compose: dict) -> None:
  issuers = [_env(_svc(compose, name))["ISSUER_ID"] for name in NODES]
  assert issuers == ["issuer1", "issuer2", "issuer3", "issuer4"]
  assert len(set(issuers)) == 4


def test_each_service_mounts_only_its_own_keys(compose: dict) -> None:
  sources = []
  for name in NODES:
    volumes = [str(v) for v in _svc(compose, name)["volumes"]]
    key_mounts = [v for v in volumes if "/run/keys-src" in v]
    assert key_mounts == [f"./data/keys/{name}:/run/keys-src:ro"]
    sources.append(key_mounts[0])
    for volume in volumes:
      assert "trust-anchor" not in volume
      for other in NODES:
        if other != name:
          assert f"keys/{other}" not in volume
      assert not volume.startswith("./data/keys:") and not volume.startswith("./data:")
  assert len(set(sources)) == 4


def test_four_distinct_data_volumes_declared(compose: dict) -> None:
  mounted = []
  for name in NODES:
    data = [str(v) for v in _svc(compose, name)["volumes"] if str(v).endswith(":/data")]
    assert len(data) == 1
    mounted.append(data[0].split(":")[0])
  assert len(set(mounted)) == 4
  assert set(mounted) <= set(compose["volumes"])


def test_registries_are_mounted_read_only_and_identical(compose: dict) -> None:
  for name in NODES:
    volumes = [str(v) for v in _svc(compose, name)["volumes"]]
    assert "./config/validators.json:/app/config/validators.json:ro" in volumes
    assert "./config/issuers.json:/app/config/issuers.json:ro" in volumes


def test_ports_are_distinct_and_loopback_only(compose: dict) -> None:
  published = []
  for name in NODES:
    ports = [str(p) for p in _svc(compose, name)["ports"]]
    assert len(ports) == 1
    host, host_port, container_port = ports[0].split(":")
    assert host == "127.0.0.1"
    assert container_port == _env(_svc(compose, name))["NODE_PORT"]
    published.append(host_port)
  assert len(set(published)) == 4  # CN-TC-10.3: no two services share a host port


def test_nodes_reach_each_other_by_service_name(compose: dict) -> None:
  for name in NODES:
    env = _env(_svc(compose, name))
    assert env["NODE_HOST"] == name
    others = sorted(f"{other}:{env['NODE_PORT']}" for other in NODES if other != name)
    assert sorted(env["SEED_PEERS"].split(",")) == others


def test_no_node_starts_a_new_chain_and_none_waits_for_another(compose: dict) -> None:
  for name in NODES:
    service = _svc(compose, name)
    assert "INIT_CHAIN" not in _env(service)  # the one-shot init service owns first start
    assert "depends_on" not in service  # CN-TC-10.4 / MI.14: simultaneous, independent start
    assert "profiles" not in service


def test_init_service_is_a_one_shot_profile_mounting_every_data_volume(compose: dict) -> None:
  init = _svc(compose, "init")
  assert init["profiles"] == ["init"]
  assert init.get("restart", "no") == "no"
  mounted = {str(v).split(":")[0] for v in init["volumes"]}
  assert mounted == {f"{name}-data" for name in NODES}


def test_startup_settings_and_explicit_cors(compose: dict) -> None:
  for name in NODES:
    env = _env(_svc(compose, name))
    assert float(env["STARTUP_SYNC_TIMEOUT_S"]) > 0
    assert env["CORS_ORIGINS"] and "*" not in env["CORS_ORIGINS"]
    assert env["CONSENSUS_MODE"].startswith("${CONSENSUS_MODE")


def test_healthcheck_waits_for_serving_not_just_liveness(compose: dict) -> None:
  for name in NODES:
    health = _svc(compose, name)["healthcheck"]
    command = " ".join(health["test"])
    assert "/node/info" in command and "serving" in command
    assert "curl" not in command  # not installed in the slim image
    start_period = float(str(health["start_period"]).rstrip("s"))
    assert start_period > float(_env(_svc(compose, name))["STARTUP_SYNC_TIMEOUT_S"])


def test_containers_are_locked_down(compose: dict) -> None:
  for name in NODES:
    service = _svc(compose, name)
    assert "no-new-privileges:true" in service["security_opt"]
    assert service["cap_drop"] == ["ALL"]
    assert set(service["cap_add"]) == {"CHOWN", "DAC_OVERRIDE", "FOWNER", "SETUID", "SETGID"}
    assert any(str(t).startswith("/run/node-keys:mode=0700,uid=10001") for t in service["tmpfs"])
    env = _env(service)
    assert env["NODE_KEY_PATH"] == "/run/node-keys/node.pem"
    assert env["ISSUER_KEY_PATH"] == "/run/node-keys/issuer.pem"
    assert env["CHAIN_PATH"] == "/data/chain.json"  # PBFT state file lands in the same volume


# --------------------------------------------------------------------------------------------
# Live checks. They expect the demo network to be up (see the header of docker-compose.yml:
# gen_demo_keys, `--profile init run --rm init`, `up -d`) and are skipped when it is not
# reachable - for instance on a machine without Docker. They run in whichever mode the network
# was started in (CONSENSUS_MODE=pbft or pow).
# --------------------------------------------------------------------------------------------

import hashlib  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import time  # noqa: E402
import urllib.error  # noqa: E402
import urllib.request  # noqa: E402

BASE_PORT = 8000
CONVERGENCE_TIMEOUT_S = 60.0


def _url(node: str, path: str) -> str:
  return f"http://127.0.0.1:{BASE_PORT + int(node[-1])}{path}"


def _get(node: str, path: str) -> tuple[int, dict]:
  try:
    with urllib.request.urlopen(_url(node, path), timeout=5) as response:
      return response.status, json.load(response)
  except urllib.error.HTTPError as exc:
    return exc.code, json.loads(exc.read() or b"{}")


def _post(node: str, path: str, body: dict, token: str | None = None) -> tuple[int, dict]:
  headers = {"content-type": "application/json"}
  if token is not None:
    headers["authorization"] = f"Bearer {token}"
  request = urllib.request.Request(
    _url(node, path), data=json.dumps(body).encode(), headers=headers, method="POST"
  )
  try:
    with urllib.request.urlopen(request, timeout=10) as response:
      return response.status, json.load(response)
  except urllib.error.HTTPError as exc:
    return exc.code, json.loads(exc.read() or b"{}")


def _wait(predicate, what: str):
  deadline = time.monotonic() + CONVERGENCE_TIMEOUT_S
  last = None
  while time.monotonic() < deadline:
    last = predicate()
    if last:
      return last
    time.sleep(0.5)
  raise AssertionError(f"timed out waiting for {what}")


def _unavailable(reason: str) -> None:
  """Skip a live check - or fail it when REQUIRE_LIVE=1, so a Verify run cannot go green
  without having tested the network."""
  if os.environ.get("REQUIRE_LIVE") == "1":
    pytest.fail(reason)
  pytest.skip(reason)


@pytest.fixture(scope="module")
def network() -> dict[str, dict]:
  infos: dict[str, dict] = {}
  for node in NODES:
    try:
      status, info = _get(node, "/node/info")
    except OSError:
      _unavailable("the demo network is not running (docker compose up -d)")
    if status != 200:
      _unavailable("the demo network is not serving")
    infos[node] = info
  return infos


def test_live_every_node_logs_its_set_and_is_serving(network: dict[str, dict]) -> None:
  # CN-TC-10.1, CN-TC-1.6: four nodes on distinct ports, each with n = 4, f = 1
  for node, info in network.items():
    assert info["node_id"] == node
    assert (info["n"], info["f"]) == (4, 1)
    assert info["serving"] is True and info["chain_valid"] is True
  assert len({info["algorithm"] for info in network.values()}) == 1


def test_live_full_peer_awareness(network: dict[str, dict]) -> None:
  def aware():
    for node in NODES:
      _, info = _get(node, "/node/info")
      # a superset: the Sybil walkthrough step may have added fake non-validator peers; the
      # other three institutions' nodes must be reachable ("up"), not merely known
      health = info["peer_health"]
      if any(health.get(other) != "up" for other in set(NODES) - {node}):
        return False
    return True

  _wait(aware, "every node to reach the other three (peer_health up)")


def test_live_institutions_are_distinct(network: dict[str, dict]) -> None:
  assert [info["issuer_id"] for info in network.values()] == [
    "issuer1",
    "issuer2",
    "issuer3",
    "issuer4",
  ]
  assert len({info["issuer_name"] for info in network.values()}) == 4


def _issuer_token(node: str) -> str:
  """Epic 3b: create a one-off issuer with the node's offline accounts CLI (the running
  project's `accounts-<node>` service) and log in over HTTP."""
  import secrets
  import shutil
  import subprocess

  if shutil.which("docker") is None:
    _unavailable("the docker CLI is needed to provision an issuer account")
  username = f"smoke-{time.time_ns() % 10**12}"
  secret = "smoke-" + secrets.token_urlsafe(18)
  root = Path(__file__).resolve().parents[2]
  created = subprocess.run(
    ["docker", "compose", "--profile", "accounts", "run", "--rm", "-T", f"accounts-{node}",
     "create", "--role", "issuer", "--username", username, "--password-stdin"],
    cwd=root, input=secret + "\n", capture_output=True, text=True, timeout=180, check=False,
  )  # fmt: skip
  assert created.returncode == 0, created.stderr
  status, session = _post(node, "/auth/login", {"username": username, "password": secret})
  assert status == 200, session
  token: str = session["token"]
  return token


def test_live_document_issued_at_b_is_verified_at_c_and_on_all_nodes(
  network: dict[str, dict],
) -> None:
  # CN-TC-MI.4 / MI.5, T6 scenario: node2 (institution B, not the view-0 primary) issues,
  # node3 (institution C) verifies and sees B as the issuer; every node converges.
  token = _issuer_token("node2")
  digest = hashlib.sha256(f"smoke-{time.time_ns()}".encode()).hexdigest()
  deadline = time.monotonic() + CONVERGENCE_TIMEOUT_S
  while True:  # 503 (no primary yet / retry shortly) is the documented transient answer
    body = {"hash": digest, "metadata": {"title": "Diploma"}}
    status, ack = _post("node2", "/documents", body, token)
    if status != 503 or time.monotonic() > deadline:
      break
    time.sleep(1)
  assert status == 202 and ack["issuer_id"] == "issuer2", ack

  def found_everywhere():
    results = {}
    for node in NODES:
      code, body = _get(node, f"/documents/{digest}")
      if code != 200:
        return None
      results[node] = body
    return results

  results = _wait(found_everywhere, "the document on all four nodes")
  assert {body["merkle_root"] for body in results.values()} == {results["node3"]["merkle_root"]}
  assert {body["block_index"] for body in results.values()} == {results["node3"]["block_index"]}
  assert results["node3"]["issuer_id"] == "issuer2"
  assert results["node3"]["issuer_name"] == network["node2"]["issuer_name"]
  assert all(body["chain_valid"] for body in results.values())


def test_readme_documents_the_six_walkthrough_steps_and_the_commands() -> None:
  readme = (ROOT / "README.md").read_text(encoding="utf-8")
  for step in range(1, 7):
    assert f"**Крок {step}." in readme
  for command in (
    "docker/gen_demo_keys.py",
    "docker compose --profile init run --rm init",
    "docker compose --profile flood run --rm flood",
    "CONSENSUS_MODE=pow",
    "docker compose down -v",
    "first_invalid_index",
    "/node/info",
  ):
    assert command in readme


def test_no_fixed_container_names_and_a_stable_project_name(compose: dict) -> None:
  # a fixed container_name collides with a second project (CN-TC-10.4 test, Slice 35b scaling);
  # the project name keeps volume names (diploma_node3-data) independent of the checkout dir
  assert compose["name"] == "diploma"
  assert all("container_name" not in service for service in compose["services"].values())


def test_mode_default_and_one_shared_pow_difficulty(compose: dict) -> None:
  values = {_env(_svc(compose, name))["EXPECTED_DIFFICULTY"] for name in NODES}
  assert len(values) == 1  # the same anchor on every node
  assert {_env(_svc(compose, name))["CONSENSUS_MODE"] for name in NODES} == {
    "${CONSENSUS_MODE:-pbft}"
  }


def test_entrypoint_runs_one_worker_with_the_frame_limit_and_the_advertised_port() -> None:
  script = (ROOT / "docker" / "entrypoint.sh").read_text(encoding="utf-8")
  for required in (
    "set -eu",
    "--workers 1",
    "--ws-max-size 8388608",
    '--port "$NODE_PORT"',
    "setpriv --reuid=10001 --regid=10001 --clear-groups",
    "install -m 0600 -o 10001 -g 10001",
  ):
    assert required in script


def test_example_registries_are_committed_and_load() -> None:
  from node.registries import load_issuer_registry, load_validator_registry

  validators = load_validator_registry(ROOT / "config" / "validators.example.json")
  issuers = load_issuer_registry(ROOT / "config" / "issuers.example.json")
  assert (validators.n, validators.f) == (4, 1)
  assert len(issuers.entries) == 4
  assert "PRIVATE" not in (ROOT / "config" / "validators.example.json").read_text("utf-8")


# --- Epic 3b: offline account administration, one service per node (TC-AC-21.2, 17.11) ---

ACCOUNT_SERVICES = [f"accounts-{name}" for name in NODES]


def _volumes(service: dict) -> list[str]:
  return [str(v).split(":", 1)[0] for v in service.get("volumes", [])]


def test_one_accounts_service_per_node_tc_ac_21_2(compose: dict) -> None:
  services = compose["services"]
  assert [name for name in services if name.startswith("accounts")] == ACCOUNT_SERVICES
  assert "accounts" not in services  # no single service taking the node as an argument
  shapes = []
  for node in NODES:
    service = services[f"accounts-{node}"]
    assert service["profiles"] == ["accounts"]
    assert service["network_mode"] == "none"
    assert service["restart"] == "no"
    assert _volumes(service) == [f"{node}-data"]
    assert service["volumes"] == [f"{node}-data:/data"]
    assert _env(service) == {"ACCOUNTS_DIR": "/data/accounts"}
    assert service["entrypoint"][:5] == [
      "setpriv",
      "--reuid=10001",
      "--regid=10001",
      "--clear-groups",
      "--inh-caps=-all",
    ]
    assert service["entrypoint"][5:] == ["python", "-m", "node.accounts"]
    assert service["cap_drop"] == ["ALL"] and set(service["cap_add"]) == {"SETUID", "SETGID"}
    assert "no-new-privileges:true" in service["security_opt"]
    assert "ports" not in service and "networks" not in service
    shapes.append({k: v for k, v in service.items() if k != "volumes"})
  assert all(shape == shapes[0] for shape in shapes)  # one shared anchor


def test_each_data_volume_is_shared_only_by_its_node_and_accounts_service(compose: dict) -> None:
  for node in NODES:
    users = sorted(
      name
      for name, service in compose["services"].items()
      if name != "init" and f"{node}-data" in _volumes(service)
    )
    assert users == sorted([node, f"accounts-{node}"])


def test_node_accounts_dir_defaults_into_its_own_volume(compose: dict) -> None:
  for node in NODES:
    env = _env(_svc(compose, node))
    assert env["CHAIN_PATH"] == "/data/chain.json"  # accounts default: /data/accounts
    assert "ACCOUNTS_DIR" not in env or env["ACCOUNTS_DIR"] == "/data/accounts"


def test_no_password_or_token_literals_tc_ac_17_11() -> None:
  import re

  sources = [ROOT / "docker-compose.yml", ROOT / "README.md"]
  sources += [p for p in (ROOT / "docker").iterdir() if p.is_file()]
  sources += list((ROOT / "src").rglob("*.py"))
  name = r"\b[A-Z_]*(PASSWORD|TOKEN|SECRET)[A-Z_]*"
  argument = r"|--password(?!-stdin)[ =]\S+"
  # config files: `ADMIN_PASSWORD=...` / `TOKEN: ...`; Python: a string literal bound to such a
  # constant (a compiled pattern such as `_TOKEN = re.compile(...)` or a snake_case enum label
  # such as `PASSWORD_CHANGED = "password_changed"` is not a credential)
  in_config = re.compile(name + r"\s*[=:]\s*['\"]?[^\s'\"$]{4,}" + argument)
  in_python = re.compile(name + r"\s*=\s*['\"](?![a-z_]+['\"])[^'\"]{4,}['\"]" + argument)
  for path in sources:
    text = path.read_text(encoding="utf-8", errors="replace")
    forbidden = in_python if path.suffix == ".py" else in_config
    for match in forbidden.finditer(text):
      raise AssertionError(f"{path.name}: possible credential literal {match.group(0)[:40]!r}")


def test_no_committed_credential_or_password_build_arg_tc_ac_21_6() -> None:
  """No account store, session, audit log, key or env file is committed; the image takes no
  build argument at all (so none can carry a password) and the build context excludes keys
  and data (`.dockerignore`)."""
  import re
  import shutil
  import subprocess

  if shutil.which("git") is None:
    pytest.skip("git is not installed (a container run without the repository tools)")
  tracked = subprocess.run(
    ["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True
  ).stdout.splitlines()
  forbidden = re.compile(
    r"(^|/)(accounts\.json|sessions\.json|audit\.log|auth\.lock|node\.lock|\.env)$|\.(pem|key)$"
  )
  assert [p for p in tracked if forbidden.search(p)] == []
  dockerfile = (ROOT / "docker" / "node.Dockerfile").read_text(encoding="utf-8")
  assert not re.search(r"^\s*ARG\b", dockerfile, re.M)
  assert not re.search(r"^\s*ENV\b[^\n]*(PASSWORD|TOKEN|SECRET)", dockerfile, re.M)
  ignored = (ROOT / ".dockerignore").read_text(encoding="utf-8").split()
  for pattern in ("data/", "**/*.pem", "**/*.key", "config/*.json", "tests/"):
    assert pattern in ignored, pattern


def test_live_image_layers_hold_no_credential_tc_ac_21_6() -> None:
  import re
  import shutil
  import subprocess

  if shutil.which("docker") is None:
    _unavailable("docker is not available")
  done = subprocess.run(
    ["docker", "history", "--no-trunc", "--format", "{{.CreatedBy}}", "diploma-node:latest"],
    capture_output=True,
    text=True,
  )
  if done.returncode != 0:
    _unavailable("the diploma-node:latest image is not built (docker compose build)")
  layers = done.stdout
  assert "src" in layers  # the history really was read
  assert not re.search(r"(PASSWORD|TOKEN|SECRET)[A-Z_]*=\S", layers)
  assert not re.search(r"--password(?!-stdin)", layers)
