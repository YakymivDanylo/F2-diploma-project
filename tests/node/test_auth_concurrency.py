"""Concurrency, cross-process consistency and injected store faults (PRD §3b FR-6, FR-15,
FR-20, FR-23, FR-24; QA TC-AC-1.6, TC-AC-1.16, TC-AC-2.22, TC-AC-8.13, TC-AC-9.14,
TC-AC-11.15, TC-AC-12.26, TC-AC-14.4, TC-AC-20.12, TC-AC-23.9)."""

from __future__ import annotations

import io
import json
import logging
import os
import subprocess
import sys
import textwrap
import threading
import time
import tracemalloc
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import httpx
import pytest
from auth_helpers import (
  FAST,
  Clock,
  Node,
  accounts_dir,
  add_account,
  audit_entries,
  bearer,
  password,
  run_cli,
  running_node,
)
from node_helpers import NodeEnv
from uvicorn_helpers import serve

from blockchain_core import sha256_hex
from node.accounts import cli
from node.accounts import fileio as fileio_mod
from node.accounts import store as store_mod
from node.accounts.audit import AuditLog, verify_file
from node.accounts.fileio import FileLock, LockTimeout
from node.api.security import Unauth401Counter
from node.config import load_config
from node.main import create_app

SRC = Path(__file__).resolve().parents[2] / "src"
POW = {"CONSENSUS_MODE": "pow", "EXPECTED_DIFFICULTY": "1"}


def _cli(directory: Path, *argv: str, stdin: bytes = b"") -> tuple[int, str]:
  out = io.StringIO()
  code = cli.main(
    ["--accounts-dir", str(directory), *argv],
    stdin=io.BytesIO(stdin),
    stdout=out,
    stderr=out,
    env={},
    hasher=FAST,
    cli_user=lambda: "tester",
    platform="linux",
  )
  return code, out.getvalue()


def _usernames(directory: Path) -> set[str]:
  raw = json.loads((directory / "accounts.json").read_bytes())
  return {a["username"] for a in raw["accounts"]}


@pytest.fixture
def auth_pow_node(node_env: NodeEnv) -> Iterator[Node]:
  with running_node(node_env.env, **POW) as node:
    yield node


# --- CLI next to a running node ---------------------------------------------------------------


def test_cli_works_beside_a_running_node_tc_ac_1_6(
  auth_pow_node: Node, monkeypatch: pytest.MonkeyPatch
) -> None:
  """(a) `create` while the node runs never touches `node.lock`; (b) the new account logs in
  without a restart; (c) a CLI run waits while another holder has `auth.lock` and succeeds
  once it is released."""
  directory = accounts_dir(auth_pow_node.env)
  acquired: list[str] = []
  original = FileLock.acquire

  def spy(self: FileLock) -> None:
    acquired.append(self.path.name)
    original(self)

  monkeypatch.setattr(FileLock, "acquire", spy)
  secret = password()
  code, _ = _cli(
    directory, "create", "--role", "issuer", "--username", "newiss", "--password-stdin",
    stdin=secret.encode() + b"\n",
  )  # fmt: skip
  assert code == 0
  assert "node.lock" not in acquired and "auth.lock" in acquired
  assert auth_pow_node.login("newiss", secret).status_code == 200

  holder = FileLock(directory / "auth.lock", timeout_s=0)
  holder.acquire()
  result: list[int] = []
  worker = threading.Thread(
    target=lambda: result.append(_cli(directory, "disable", "--username", "newiss")[0])
  )
  worker.start()
  time.sleep(2.0)
  assert worker.is_alive() and result == []  # waiting for the lock
  holder.release()
  worker.join(timeout=15)
  assert result == [0]


@pytest.mark.parametrize("fault", ["replace", "fsync"])
def test_cli_create_with_a_failing_write_changes_nothing_tc_ac_1_16(
  tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fault: str
) -> None:
  directory = tmp_path / "acc"
  assert _cli(directory, "create", "--role", "operator", "--username", "op1", "--password-stdin",
              stdin=password().encode() + b"\n")[0] == 0  # fmt: skip
  before = (directory / "accounts.json").read_bytes()
  audit_before = (directory / "audit.log").read_bytes()

  def boom(*_args: Any, **_kwargs: Any) -> None:
    raise OSError(5, f"injected {fault} failure")

  monkeypatch.setattr(fileio_mod.os, fault, boom)
  code, text = _cli(
    directory, "create", "--role", "issuer", "--username", "reg1", "--password-stdin",
    stdin=password().encode() + b"\n",
  )  # fmt: skip
  monkeypatch.undo()
  assert code == 2, text
  assert (directory / "accounts.json").read_bytes() == before
  assert (directory / "audit.log").read_bytes() == audit_before  # nothing appended
  assert [p.name for p in directory.iterdir() if p.name.endswith(".tmp")] == []


def test_cli_reset_revokes_every_live_session_tc_ac_2_22(auth_pow_node: Node) -> None:
  secret = add_account(auth_pow_node.env, "reg1")
  tokens = [auth_pow_node.token("reg1", secret) for _ in range(3)]
  for token in tokens:
    assert auth_pow_node.client.get("/auth/me", headers=bearer(token)).status_code == 200
  fresh = password()
  assert run_cli(auth_pow_node.env, "reset-password", "--username", "reg1", "--password-stdin",
                 stdin=fresh.encode() + b"\n") == 0  # fmt: skip
  for token in tokens:
    assert auth_pow_node.client.get("/auth/me", headers=bearer(token)).status_code == 401
  assert auth_pow_node.login("reg1", secret).status_code == 401
  relogin = auth_pow_node.login("reg1", fresh)
  assert relogin.status_code == 200
  assert relogin.json()["account"]["must_change_password"] is True


def test_readers_never_see_a_rolled_back_write_tc_ac_23_9(
  tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
  """A `create` whose audit append fails is paused after its file write: a reader (`list`)
  blocks on `auth.lock` meanwhile and, once the writer rolled back, sees the old state."""
  directory = tmp_path / "acc"
  assert _cli(directory, "create", "--role", "issuer", "--username", "reg1", "--password-stdin",
              stdin=password().encode() + b"\n")[0] == 0  # fmt: skip
  written, resume = threading.Event(), threading.Event()

  def paused_failure(_self: AuditLog, fields: dict[str, Any]) -> dict[str, Any]:
    written.set()
    assert resume.wait(timeout=20)
    raise OSError(28, "injected audit failure")

  monkeypatch.setattr(AuditLog, "append_locked", paused_failure)
  writer_result: list[int] = []
  writer = threading.Thread(target=lambda: writer_result.append(_cli(
    directory, "create", "--role", "issuer", "--username", "reg2", "--password-stdin",
    stdin=password().encode() + b"\n",
  )[0]))  # fmt: skip
  writer.start()
  assert written.wait(timeout=20)
  assert "reg2" in _usernames(directory)  # the transient post-write state exists on disk
  reader_out: list[tuple[int, str]] = []
  reader = threading.Thread(target=lambda: reader_out.append(_cli(directory, "list")))
  reader.start()
  time.sleep(1.0)
  assert reader.is_alive() and reader_out == []  # blocked on auth.lock
  resume.set()
  writer.join(timeout=20)
  reader.join(timeout=20)
  assert writer_result == [2]
  [(code, listing)] = reader_out
  assert code == 0 and "reg1" in listing and "reg2" not in listing
  assert _usernames(directory) == {"reg1"}


# --- injected faults never become a 500 ------------------------------------------------------

ALLOWED_503 = {"auth_store_unavailable", "audit_unavailable", "login_busy", "not_ready"}


HITS: list[str] = []


def _raise(exc: BaseException) -> Callable[..., Any]:
  def fail(*_args: Any, **_kwargs: Any) -> Any:
    HITS.append(type(exc).__name__)
    raise exc

  return fail


SITES: dict[str, Callable[[pytest.MonkeyPatch], None]] = {
  "lock-timeout": lambda m: m.setattr(FileLock, "acquire", _raise(LockTimeout("injected"))),
  "lock-oserror": lambda m: m.setattr(FileLock, "acquire", _raise(OSError(5, "injected"))),
  "read": lambda m: m.setattr(store_mod, "read_bytes_nofollow", _raise(OSError(5, "injected"))),
  "write": lambda m: m.setattr(store_mod, "atomic_write", _raise(OSError(28, "injected"))),
  "replace": lambda m: m.setattr(fileio_mod.os, "replace", _raise(OSError(5, "injected"))),
  "audit-append": lambda m: (
    m.setattr(AuditLog, "append", _raise(OSError(28, "injected"))),
    m.setattr(AuditLog, "append_locked", _raise(OSError(28, "injected"))),
  ),
  "audit-read": lambda m: m.setattr(AuditLog, "read_page", _raise(OSError(5, "injected"))),
  "stat": lambda m: m.setattr(store_mod, "change_key", _raise(OSError(5, "injected"))),
}


@pytest.mark.parametrize("site", sorted(SITES))
def test_injected_store_faults_never_answer_500_tc_ac_20_12(
  node_env: NodeEnv, monkeypatch: pytest.MonkeyPatch, site: str
) -> None:
  with running_node(node_env.env, **POW) as node:
    op_secret = add_account(node.env, "op1", "operator")
    secret = add_account(node.env, "reg1")
    op = bearer(node.token("op1", op_secret))
    iss = bearer(node.token("reg1", secret))
    raw = json.loads((accounts_dir(node.env) / "accounts.json").read_bytes())
    target = next(a["account_id"] for a in raw["accounts"] if a["username"] == "reg1")
    HITS.clear()
    SITES[site](monkeypatch)
    calls: list[tuple[str, str, dict[str, str], Any]] = [
      ("POST", "/auth/login", {}, {"username": "reg1", "password": secret}),
      ("GET", "/auth/me", iss, None),
      ("POST", "/documents", iss, {"hash": sha256_hex(b"fault"), "metadata": {}}),
      ("POST", "/auth/change-password", iss,
       {"current_password": secret, "new_password": password()}),
      ("GET", "/admin/accounts", op, None),
      ("POST", "/admin/accounts", op, {"username": "reg9", "password": password()}),
      ("POST", f"/admin/accounts/{target}/disable", op, None),
      ("POST", f"/admin/accounts/{target}/enable", op, None),
      ("POST", f"/admin/accounts/{target}/reset-password", op, {"new_password": password()}),
      ("GET", "/admin/audit", op, None),
      ("POST", "/auth/logout", op, None),
    ]  # fmt: skip
    for method, path, headers, body in calls:
      response = node.client.request(method, path, json=body, headers=headers)
      assert response.status_code != 500, (site, method, path, response.text)
      if response.status_code == 503:
        assert response.json()["error"]["code"] in ALLOWED_503, (site, path, response.text)
      assert response.status_code in (200, 201, 202, 204, 401, 403, 409, 422, 429, 503)
    monkeypatch.undo()
    assert HITS, f"the {site} fault was never reached"
    assert node.client.get("/chain").status_code == 200


# --- an unauthenticated flood at scale -----------------------------------------------------


@pytest.mark.slow
def test_a_flood_of_bad_tokens_stays_bounded_tc_ac_8_13(
  auth_pow_node: Node, caplog: pytest.LogCaptureFixture
) -> None:
  """10,000 random tokens across `/auth/me` and the protected routes over 130 s of the
  monotonic clock: no audit entry, bounded memory, one WARNING per 60 s window with the
  count and without any token or header value."""
  add_account(auth_pow_node.env, "reg1")
  before = audit_entries(auth_pow_node.env)
  mono = Clock(1000.0)
  auth_pow_node.app.state.unauth_counter = Unauth401Counter(mono=mono)
  routes = [("GET", "/auth/me"), ("POST", "/auth/logout"), ("GET", "/admin/accounts"),
            ("POST", "/documents"), ("POST", "/auth/change-password")]  # fmt: skip
  caplog.set_level(logging.WARNING, logger="node")
  total, step = 10_000, 130.0 / 10_000
  tokens: list[str] = []
  peak_after_warmup = 0
  for n in range(total):
    token = os.urandom(32).hex()[:43]
    if n % 1000 == 0:
      tokens.append(token)
    method, path = routes[n % len(routes)]
    response = auth_pow_node.client.request(method, path, headers=bearer(token))
    assert response.status_code == 401
    mono.advance(step)
    if n == 1000:
      tracemalloc.start()
  current, peak_after_warmup = tracemalloc.get_traced_memory()
  tracemalloc.stop()
  assert peak_after_warmup < 8 * 1024 * 1024, peak_after_warmup
  assert audit_entries(auth_pow_node.env) == before
  warnings = [r.getMessage() for r in caplog.records if "unauthenticated request" in r.getMessage()]
  assert len(warnings) == 3  # windows starting at 0 s, 60 s and 120 s
  for line in warnings:
    assert not any(t in line for t in tokens) and "Bearer" not in line


# --- races over a real uvicorn -----------------------------------------------------------------


@pytest.fixture
def uvi(node_env: NodeEnv) -> Iterator[tuple[str, dict[str, str]]]:
  env = {**node_env.env, **POW, "LOGIN_MAX_FAILURES_PER_IP": "1000"}
  app = create_app(load_config(env), mine=False)
  with serve(app) as port:
    yield f"http://127.0.0.1:{port}", env


def _login(client: httpx.Client, username: str, secret: str) -> httpx.Response:
  return client.post("/auth/login", json={"username": username, "password": secret})


@pytest.mark.slow
def test_concurrent_password_changes_never_mix_tc_ac_9_14(
  uvi: tuple[str, dict[str, str]],
) -> None:
  base, env = uvi
  current = add_account(env, "reg1")
  with httpx.Client(base_url=base, timeout=30) as client, ThreadPoolExecutor(2) as pool:
    for _ in range(20):
      token = _login(client, "reg1", current).json()["token"]
      candidates = [password(), password()]
      before = sum(e["event"] == "password_changed" for e in audit_entries(env))

      def change(new: str, token: str = token, current: str = current) -> int:
        body = {"current_password": current, "new_password": new}
        return client.post("/auth/change-password", json=body, headers=bearer(token)).status_code

      statuses = sorted(pool.map(change, candidates))
      assert statuses[0] == 204 and statuses[1] in (204, 401, 403), statuses
      winners = [p for p in candidates if _login(client, "reg1", p).status_code == 200]
      after = sum(e["event"] == "password_changed" for e in audit_entries(env))
      if statuses == [204, 204]:  # serialised: the second ran after the first and also won
        assert len(winners) == 1 and after == before + 2
      else:
        assert len(winners) == 1 and after == before + 1
      current = winners[0]


@pytest.mark.slow
def test_two_operators_race_to_create_one_username_tc_ac_12_26(
  uvi: tuple[str, dict[str, str]],
) -> None:
  base, env = uvi
  secrets_ = {name: add_account(env, name, "operator") for name in ("op1", "op2")}
  with httpx.Client(base_url=base, timeout=30) as client, ThreadPoolExecutor(2) as pool:
    tokens = [_login(client, n, s).json()["token"] for n, s in secrets_.items()]
    for round_no in range(20):
      username = f"racer{round_no:02d}"

      def create(token: str, username: str = username) -> int:
        body = {"username": username, "password": password()}
        return client.post("/admin/accounts", json=body, headers=bearer(token)).status_code

      assert sorted(pool.map(create, tokens)) == [201, 409]
  usernames = [
    a["username"]
    for a in json.loads((accounts_dir(env) / "accounts.json").read_bytes())["accounts"]
  ]
  assert sorted(u for u in usernames if u.startswith("racer")) == [
    f"racer{n:02d}" for n in range(20)
  ]


def _assert_chain(env: dict[str, str]) -> list[dict[str, Any]]:
  entries = audit_entries(env)
  assert [e["seq"] for e in entries] == list(range(1, len(entries) + 1))
  assert verify_file(accounts_dir(env) / "audit.log").ok
  code, text = _cli(accounts_dir(env), "audit-verify")
  assert code == 0, text
  return entries


@pytest.mark.slow
def test_forty_concurrent_issuances_keep_one_chain_tc_ac_11_15(
  uvi: tuple[str, dict[str, str]],
) -> None:
  base, env = uvi
  secrets_ = {name: add_account(env, name) for name in ("reg1", "reg2")}
  with httpx.Client(base_url=base, timeout=30) as client, ThreadPoolExecutor(16) as pool:
    tokens = [_login(client, n, s).json()["token"] for n, s in secrets_.items()]

    def issue(n: int) -> int:
      body = {"hash": sha256_hex(f"race-{n}".encode()), "metadata": {}}
      return client.post("/documents", json=body, headers=bearer(tokens[n % 2])).status_code

    assert list(pool.map(issue, range(40))) == [202] * 40
  entries = _assert_chain(env)
  issue_entries = [e for e in entries if e["event"] in ("issue_requested", "issue_result")]
  by_request: dict[str, list[dict[str, Any]]] = {}
  for entry in issue_entries:
    by_request.setdefault(entry["request_id"], []).append(entry)
  assert len(by_request) == 40
  for pair in by_request.values():
    assert [e["event"] for e in pair] == ["issue_requested", "issue_result"]
    assert pair[0]["seq"] < pair[1]["seq"]
    assert pair[0]["document_hash"] == pair[1]["document_hash"]


_CLI_LOOP = textwrap.dedent(
  """
  import io, sys
  sys.path.insert(0, sys.argv[1])
  from argon2 import PasswordHasher
  from node.accounts import cli
  fast = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)
  for i in range(int(sys.argv[4])):
    action = "disable" if i % 2 == 0 else "enable"
    code = cli.main(["--accounts-dir", sys.argv[2], action, "--username", sys.argv[3]],
                    stdin=io.BytesIO(b""), stdout=io.StringIO(), stderr=io.StringIO(),
                    env={}, hasher=fast, cli_user=lambda: "proc", platform="linux")
    assert code == 0, code
  """
)


@pytest.mark.slow
def test_node_and_cli_processes_append_to_one_chain_tc_ac_14_4(
  uvi: tuple[str, dict[str, str]],
) -> None:
  """The node appends `login_success`/`login_failure` while four CLI processes append
  `account_disabled`/`account_enabled`: 200 appends, no gap or duplicate in `seq`."""
  base, env = uvi
  secret = add_account(env, "reg1")
  for n in range(4):
    add_account(env, f"cli{n}")
  directory = str(accounts_dir(env))
  start = len(audit_entries(env))
  procs = [
    subprocess.Popen(
      [sys.executable, "-c", _CLI_LOOP, str(SRC), directory, f"cli{n}", "25"],
      stdout=subprocess.PIPE,
      stderr=subprocess.PIPE,
    )
    for n in range(4)
  ]
  with httpx.Client(base_url=base, timeout=30) as client:
    for n in range(100):
      attempt = secret if n % 2 == 0 else "wrong-" + secret
      assert _login(client, "reg1", attempt).status_code in (200, 401)
  for proc in procs:
    _, err = proc.communicate(timeout=120)
    assert proc.returncode == 0, err.decode(errors="replace")
  entries = _assert_chain(env)
  assert len(entries) - start == 200
  cli_events = [e for e in entries if e["event"] in ("account_disabled", "account_enabled")]
  assert len(cli_events) == 100
