"""Issuance follow-ups of the Epic 3b traceability audit (PRD §3b FR-13, FR-15.2, FR-16;
QA TC-AC-9.15, 10.18, 10.19, 10.20, 11.17, 11.19, 11.20, 11.21, 16.5, 16.6, 16.8, 17.10)."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import signal
import subprocess
import sys
import textwrap
import threading
import time
import uuid
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from auth_helpers import (
  Node,
  accounts_dir,
  add_account,
  audit_entries,
  bearer,
  password,
  run_cli,
  running_node,
)
from fastapi.testclient import TestClient
from node_helpers import NodeEnv

from node.accounts.audit import verify_file
from node.accounts.sessions import token_hash
from node.api import documents as documents_api
from node.config import load_config
from node.main import create_app

POW = {"CONSENSUS_MODE": "pow", "EXPECTED_DIFFICULTY": "1"}
SRC = Path(__file__).resolve().parents[2] / "src"


def h(n: int) -> str:
  return f"{n:064x}"


@pytest.fixture
def pow_node(node_env: NodeEnv) -> Iterator[Node]:
  with running_node(node_env.env, **POW) as node:
    yield node


def _issue_events(env: dict[str, str], document_hash: str) -> list[dict[str, Any]]:
  return [e for e in audit_entries(env) if e.get("document_hash") == document_hash]


def _pairs(env: dict[str, str], document_hash: str) -> list[tuple[str, Any, Any]]:
  return [(e["event"], e["status"], e["error_code"]) for e in _issue_events(env, document_hash)]


# --- a pause after authentication ----------------------------------------------------------------


class Pause:
  """Holds `_submit` (the step after authentication and `issue_requested`) until released."""

  def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
    self.reached, self.release = threading.Event(), threading.Event()
    original = documents_api._submit

    async def paused(*args: Any) -> Any:
      self.reached.set()
      while not self.release.is_set():
        await asyncio.sleep(0.005)
      return await original(*args)

    monkeypatch.setattr(documents_api, "_submit", paused)

  def run(self, call: Callable[[], Any]) -> tuple[threading.Thread, list[Any]]:
    out: list[Any] = []
    worker = threading.Thread(target=lambda: out.append(call()))
    worker.start()
    assert self.reached.wait(30)
    return worker, out


def test_password_change_during_an_issuance_tc_ac_9_15(
  pow_node: Node, monkeypatch: pytest.MonkeyPatch
) -> None:
  """The in-flight issuance was authenticated before the change: it completes as a whole and
  is audited as a pair; the revoked token is refused afterwards (never a half state)."""
  secret = add_account(pow_node.env, "reg1")
  token = pow_node.token("reg1", secret)
  other = pow_node.token("reg1", secret)
  pause = Pause(monkeypatch)
  worker, out = pause.run(
    lambda: pow_node.client.post(
      "/documents", json={"hash": h(1), "metadata": {}}, headers=bearer(token)
    )
  )
  change = pow_node.client.post(
    "/auth/change-password",
    json={"current_password": secret, "new_password": password()},
    headers=bearer(other),
  )
  assert change.status_code == 204
  pause.release.set()
  worker.join(30)
  assert out[0].status_code == 202
  assert _pairs(pow_node.env, h(1)) == [
    ("issue_requested", None, None),
    ("issue_result", 202, None),
  ]
  assert len(pow_node.app.state.context.mempool) == 1
  late = pow_node.client.post(
    "/documents", json={"hash": h(2), "metadata": {}}, headers=bearer(token)
  )
  assert late.status_code == 401 and _issue_events(pow_node.env, h(2)) == []


def test_cli_disable_during_an_issuance_tc_ac_10_18(
  pow_node: Node, monkeypatch: pytest.MonkeyPatch
) -> None:
  token = pow_node.token("reg1", add_account(pow_node.env, "reg1"))
  pause = Pause(monkeypatch)
  worker, out = pause.run(
    lambda: pow_node.client.post(
      "/documents", json={"hash": h(1), "metadata": {}}, headers=bearer(token)
    )
  )
  assert run_cli(pow_node.env, "disable", "--username", "reg1") == 0
  pause.release.set()
  worker.join(30)
  assert out[0].status_code == 202
  assert _pairs(pow_node.env, h(1)) == [
    ("issue_requested", None, None),
    ("issue_result", 202, None),
  ]
  following = pow_node.client.post(
    "/documents", json={"hash": h(2), "metadata": {}}, headers=bearer(token)
  )
  assert following.status_code == 401


# --- the cost of authentication on the issuance path ---------------------------------------------


def test_issuance_never_hashes_a_password_tc_ac_10_19(
  pow_node: Node, monkeypatch: pytest.MonkeyPatch
) -> None:
  """100 issuances: Argon2id is never called; authentication costs one change-key probe
  (`os.lstat` of `accounts.json`) per request and no re-parse of the file."""
  token = pow_node.token("reg1", add_account(pow_node.env, "reg1"))
  service = pow_node.service
  calls = {"hash": 0, "probe": 0, "load": 0}
  pool = service._pool

  def counting(name: str, fn: Any) -> Any:
    def wrapped(*args: Any, **kwargs: Any) -> Any:
      calls[name] += 1
      return fn(*args, **kwargs)

    return wrapped

  for method in ("hash", "verify_or_dummy", "_verify_sync", "needs_rehash"):
    monkeypatch.setattr(pool, method, counting("hash", getattr(pool, method)))
  store = service.store
  monkeypatch.setattr(store, "current_key", counting("probe", store.current_key))
  monkeypatch.setattr(store, "read", counting("load", store.read))
  for n in range(100):
    response = pow_node.client.post(
      "/documents", json={"hash": h(n + 1), "metadata": {}}, headers=bearer(token)
    )
    assert response.status_code == 202
  assert calls["hash"] == 0 and calls["load"] == 0, calls
  # one probe by authentication and one by the fail-closed precondition of `issue_requested`
  assert calls["probe"] == 200, calls
  before = calls["probe"]
  service.authenticate_sync(token_hash(token))
  assert calls["probe"] - before == 1  # authentication alone: exactly one probe


@pytest.mark.slow
def test_authentication_overhead_and_audit_fsyncs_tc_ac_10_20_11_17(
  node_env: NodeEnv, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
  """NFR-P2 inputs, reported (not a pass/fail on fsync latency): exactly two audit `fsync`s per
  issuance (TC-AC-11.17); the in-process cost of authentication on the issuance path is
  measured by timing the authentication dependency itself, p95 below 5 ms (TC-AC-10.20)."""
  from node.accounts import audit as audit_mod

  fsyncs: list[float] = []
  original_fsync = audit_mod.os.fsync

  def timed_fsync(fd: int) -> None:
    start = time.perf_counter()
    original_fsync(fd)
    fsyncs.append(time.perf_counter() - start)

  monkeypatch.setattr(audit_mod.os, "fsync", timed_fsync)
  with running_node(node_env.env, **POW) as node:
    token = node.token("reg1", add_account(node.env, "reg1"))
    service = node.service
    auth_times: list[float] = []
    original = service.authenticate

    async def timed(*args: Any, **kwargs: Any) -> Any:
      start = time.perf_counter()
      try:
        return await original(*args, **kwargs)
      finally:
        auth_times.append(time.perf_counter() - start)

    monkeypatch.setattr(service, "authenticate", timed)
    fsyncs.clear()
    latencies = []
    for n in range(100):
      start = time.perf_counter()
      response = node.client.post(
        "/documents", json={"hash": h(n + 1), "metadata": {}}, headers=bearer(token)
      )
      latencies.append(time.perf_counter() - start)
      assert response.status_code == 202
  assert len(fsyncs) == 200  # two audit appends per issuance, each fsynced once
  assert len(auth_times) == 100

  def p95(values: list[float]) -> float:
    return sorted(values)[int(len(values) * 0.95) - 1] * 1000

  assert p95(auth_times) < 5.0, p95(auth_times)
  with capsys.disabled():
    print(
      f"\n[NFR-P2 inputs] auth p95 {p95(auth_times):.2f} ms; audit fsync p95 "
      f"{p95(fsyncs):.2f} ms (n={len(fsyncs)}); issuance p95 {p95(latencies):.2f} ms"
    )


# --- the result entry is written whatever happens to the client ------------------------------


def test_result_is_audited_when_the_client_disconnects_tc_ac_11_19(node_env: NodeEnv) -> None:
  env = {**node_env.env, **POW}
  secret = add_account(env, "reg1")
  app = create_app(load_config(env), mine=False)
  release = asyncio.Event()

  async def scenario() -> list[dict[str, Any]]:
    async with app.router.lifespan_context(app):
      transport = httpx.ASGITransport(app=app)
      async with httpx.AsyncClient(transport=transport, base_url="http://node") as client:
        login = await client.post("/auth/login", json={"username": "reg1", "password": secret})
        token = login.json()["token"]
      original = documents_api._submit

      async def paused(*args: Any) -> Any:
        await release.wait()
        return await original(*args)

      documents_api._submit = paused  # type: ignore[assignment]
      try:
        body = json.dumps({"hash": h(7), "metadata": {}}).encode()
        sent: list[dict[str, Any]] = []
        received = [False]

        async def receive() -> dict[str, Any]:
          if not received[0]:
            received[0] = True
            return {"type": "http.request", "body": body, "more_body": False}
          await asyncio.sleep(0.05)  # the client goes away while the handler is paused
          release.set()
          return {"type": "http.disconnect"}

        async def send(message: dict[str, Any]) -> None:
          sent.append(message)

        scope = {
          "type": "http",
          "asgi": {"version": "3.0"},
          "http_version": "1.1",
          "method": "POST",
          "scheme": "http",
          "path": "/documents",
          "raw_path": b"/documents",
          "query_string": b"",
          "root_path": "",
          "client": ("192.0.2.5", 40000),
          "server": ("node", 80),
          "headers": [
            (b"host", b"node"),
            (b"content-type", b"application/json"),
            (b"authorization", f"Bearer {token}".encode()),
            (b"content-length", str(len(body)).encode()),
          ],
        }
        try:
          await asyncio.wait_for(app(scope, receive, send), timeout=30)
        except Exception:  # noqa: BLE001 - a cancelled or failed send to a gone client
          pass
        for _ in range(200):  # the result append runs on the accounts executor
          if len(_issue_events(env, h(7))) == 2:
            break
          await asyncio.sleep(0.01)
      finally:
        documents_api._submit = original  # type: ignore[assignment]
      return _issue_events(env, h(7))

  entries = asyncio.run(scenario())
  assert [e["event"] for e in entries] == ["issue_requested", "issue_result"]
  result = entries[1]
  assert result["request_id"] == entries[0]["request_id"]
  assert result["status"] in (202, 500) and (result["error_code"] is None) is (
    result["status"] == 202
  )


def test_source_ip_and_a_fresh_request_id_per_attempt_tc_ac_11_20(pow_node: Node) -> None:
  token = pow_node.token("reg1", add_account(pow_node.env, "reg1"))
  client = TestClient(pow_node.app, client=("192.0.2.77", 51000))
  headers = {**bearer(token), "X-Forwarded-For": "203.0.113.9"}
  pow_node.app.state.accepting = False
  failed = client.post("/documents", json={"hash": h(1), "metadata": {}}, headers=headers)
  assert failed.status_code == 503
  pow_node.app.state.accepting = True
  retried = client.post("/documents", json={"hash": h(1), "metadata": {}}, headers=headers)
  other = client.post("/documents", json={"hash": h(2), "metadata": {}}, headers=headers)
  assert retried.status_code == other.status_code == 202
  entries = [e for e in audit_entries(pow_node.env) if e["event"].startswith("issue_")]
  assert {e["source_ip"] for e in entries} == {"192.0.2.77"}
  ids = [e["request_id"] for e in entries]
  assert len(entries) == 6 and len(set(ids)) == 3  # one id per attempt, shared by its pair
  assert all(uuid.UUID(i).version == 4 for i in ids)
  attempts = [(e["document_hash"], e["status"], e["error_code"]) for e in entries[1::2]]
  assert attempts == [(h(1), 503, "not_ready"), (h(1), 202, None), (h(2), 202, None)]


_KILLED = textwrap.dedent(
  """
  import json, os, sys, time
  sys.path.insert(0, sys.argv[1])
  env = json.loads(sys.argv[2]); point = sys.argv[3]; ready = sys.argv[4]
  from fastapi.testclient import TestClient
  from argon2 import PasswordHasher
  from node.accounts import audit, service
  service.make_hasher = lambda: PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)
  from node.config import load_config
  from node.main import create_app
  original = audit.AuditLog.append_locked
  def hooked(self, fields):
    if fields.get("event") == "issue_result" and point == "between":
      open(ready, "w").close(); time.sleep(600)
    if fields.get("event") == "issue_requested" and point == "mid":
      real_write = os.write
      def half(fd, data):
        real_write(fd, data[: len(data) // 2]); os.fsync(fd)
        open(ready, "w").close(); time.sleep(600)
      os.write = half
    return original(self, fields)
  audit.AuditLog.append_locked = hooked
  with TestClient(create_app(load_config(env), mine=False)) as client:
    token = client.post("/auth/login", json={"username": "reg1", "password": env["SECRET"]})
    client.post("/documents", json={"hash": "ab" * 32, "metadata": {}},
                headers={"Authorization": "Bearer " + token.json()["token"]})
  """
)


@pytest.mark.slow
@pytest.mark.parametrize("point", ["between", "mid"])
def test_a_node_killed_inside_the_audit_pair_tc_ac_11_21(
  node_env: NodeEnv, tmp_path: Path, point: str
) -> None:
  """A real node process terminated between the two appends leaves a request without a
  result and a log that still verifies; terminated mid-append it leaves a torn tail, the node
  boots audit-degraded and `audit-repair` restores service (TC-AC-22.1)."""
  env = {**node_env.env, **POW, "ACCOUNTS_DIR": str(tmp_path / "acc")}
  secret = add_account(env, "reg1")
  ready = tmp_path / "ready"
  child = subprocess.Popen(
    [
      sys.executable,
      "-c",
      _KILLED,
      str(SRC),
      json.dumps({**env, "SECRET": secret}),
      point,
      str(ready),
    ],
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
  )
  try:
    deadline = time.monotonic() + 60
    while not ready.exists():
      assert child.poll() is None and time.monotonic() < deadline
      time.sleep(0.05)
  finally:
    child.send_signal(signal.SIGKILL if hasattr(signal, "SIGKILL") else signal.SIGTERM)
    child.wait(30)
  log = Path(env["ACCOUNTS_DIR"]) / "audit.log"
  if point == "between":
    events = [e["event"] for e in audit_entries(env)]
    assert events[-1] == "issue_requested"
    assert verify_file(log).ok
    return
  assert not log.read_bytes().endswith(b"\n")
  with running_node(env) as node:
    degraded = node.login("reg1", secret)
    assert degraded.status_code == 503
    assert degraded.json()["error"]["code"] == "audit_unavailable"
  assert run_cli(env, "audit-repair") == 0
  assert verify_file(log).ok
  with running_node(env) as node:
    assert node.login("reg1", secret).status_code == 200


# --- the ledger carries no account data ------------------------------------------------------


def test_audit_anonymisation_never_touches_the_chain_tc_ac_16_5(
  pow_node: Node, tmp_path: Path
) -> None:
  token = pow_node.token("reg1", add_account(pow_node.env, "reg1"))
  for n in range(3):
    pow_node.client.post(
      "/documents", json={"hash": h(n + 1), "metadata": {}}, headers=bearer(token)
    )
  chain_before = pow_node.client.get("/chain").content
  copy = tmp_path / "audit-anonymised.log"
  shutil.copyfile(accounts_dir(pow_node.env) / "audit.log", copy)
  lines = [json.loads(line) for line in copy.read_bytes().splitlines()]
  for entry in lines:
    if entry.get("username"):
      entry["username"] = "anon"
  copy.write_text("".join(json.dumps(e) + "\n" for e in lines), encoding="utf-8")
  context = pow_node.app.state.context
  assert context.validator.full(context.current_blocks()).valid
  assert pow_node.client.get("/chain").content == chain_before
  assert verify_file(accounts_dir(pow_node.env) / "audit.log").ok  # the original is untouched


def test_metadata_naming_the_issuer_is_stored_verbatim_tc_ac_16_6(pow_node: Node) -> None:
  token = pow_node.token("reg1", add_account(pow_node.env, "reg1"))
  metadata = {"issued_by": "reg1", "note": "the client's own choice"}
  response = pow_node.client.post(
    "/documents", json={"hash": h(5), "metadata": metadata}, headers=bearer(token)
  )
  assert response.status_code == 202
  [record] = pow_node.app.state.context.mempool.snapshot()
  assert dict(record.metadata) == metadata


def test_second_issuer_of_the_same_hash_gets_409_tc_ac_16_8(pow_node: Node) -> None:
  first = bearer(pow_node.token("reg1", add_account(pow_node.env, "reg1")))
  second = bearer(pow_node.token("reg2", add_account(pow_node.env, "reg2")))
  assert (
    pow_node.client.post(
      "/documents", json={"hash": h(9), "metadata": {}}, headers=first
    ).status_code
    == 202
  )
  again = pow_node.client.post("/documents", json={"hash": h(9), "metadata": {}}, headers=second)
  assert again.status_code == 409 and again.json()["error"]["code"] == "duplicate_hash"
  assert len(pow_node.app.state.context.mempool) == 1
  entries = _issue_events(pow_node.env, h(9))
  assert [(e["username"], e["event"], e["status"]) for e in entries] == [
    ("reg1", "issue_requested", None),
    ("reg1", "issue_result", 202),
    ("reg2", "issue_requested", None),
    ("reg2", "issue_result", 409),
  ]


def test_metrics_carry_no_account_data_tc_ac_17_10(pow_node: Node) -> None:
  secret = add_account(pow_node.env, "reg1")
  token = pow_node.token("reg1", secret)
  pow_node.login("reg1", "wrong-" + secret)
  pow_node.client.post("/documents", json={"hash": h(3), "metadata": {}}, headers=bearer(token))
  scraped = 0
  for path in ("/metrics/consensus", "/metrics"):
    response = pow_node.client.get(path)
    if response.status_code == 404:
      continue
    scraped += 1
    assert response.status_code == 200
    for needle in ("reg1", token, secret):
      assert needle not in response.text, (path, needle[:4])
  assert scraped >= 1
  raw = json.loads((accounts_dir(pow_node.env) / "accounts.json").read_bytes())
  for account in raw["accounts"]:
    assert account["account_id"] not in pow_node.client.get("/metrics/consensus").text


def test_issuance_runs_unchanged_with_the_account_directory_elsewhere(pow_node: Node) -> None:
  """A guard for the fixtures above: the node's accounts dir is the one the tests write."""
  assert accounts_dir(pow_node.env).is_dir()
  assert os.path.samefile(accounts_dir(pow_node.env), pow_node.service.directory)
