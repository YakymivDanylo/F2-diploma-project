"""Shared helpers for the `/auth/*` and `/admin/*` HTTP tests (Epic 3b).

`fast_hash` swaps the node's Argon2id hasher for cheap parameters (tests marked `[REAL-HASH]`
keep the production one); accounts are created through the real CLI with the same hasher.
"""

from __future__ import annotations

import io
import json
import secrets
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from argon2 import PasswordHasher
from fastapi.testclient import TestClient

from node.accounts import cli
from node.config import load_config
from node.main import create_app

FAST = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)


def password() -> str:
  return "pw-" + secrets.token_urlsafe(18)


def accounts_dir(env: dict[str, str]) -> Path:
  if env.get("ACCOUNTS_DIR"):
    return Path(env["ACCOUNTS_DIR"])
  return Path(env["CHAIN_PATH"]).parent / "accounts"


def run_cli(env: dict[str, str], *argv: str, stdin: bytes = b"", hasher: Any = FAST) -> int:
  return cli.main(
    ["--accounts-dir", str(accounts_dir(env)), *argv],
    stdin=io.BytesIO(stdin),
    stdout=io.StringIO(),
    stderr=io.StringIO(),
    env={},
    hasher=hasher,
    cli_user=lambda: "tester",
    platform="linux",
  )


def add_account(
  env: dict[str, str],
  username: str,
  role: str = "issuer",
  *,
  must_change: bool = False,
  hasher: Any = FAST,
) -> str:
  secret = password()
  extra = ("--require-password-change",) if must_change else ()
  args = ("create", "--role", role, "--username", username, "--password-stdin", *extra)
  assert run_cli(env, *args, stdin=secret.encode() + b"\n", hasher=hasher) == 0
  return secret


def audit_entries(env: dict[str, str]) -> list[dict[str, Any]]:
  path = accounts_dir(env) / "audit.log"
  return [json.loads(line) for line in path.read_bytes().splitlines()] if path.exists() else []


@dataclass
class Node:
  client: TestClient
  app: Any
  env: dict[str, str]

  def login(self, username: str, secret: str, **kwargs: Any) -> Any:
    return self.client.post(
      "/auth/login", json={"username": username, "password": secret}, **kwargs
    )

  def token(self, username: str, secret: str) -> str:
    response = self.login(username, secret)
    assert response.status_code == 200, response.text
    token: str = response.json()["token"]
    return token

  def from_ip(self, ip: str) -> TestClient:
    """A client with another transport address (the lifespan stays with `client`)."""
    return TestClient(self.app, client=(ip, 50000))

  @property
  def service(self) -> Any:
    return self.app.state.context.accounts


def bearer(token: str) -> dict[str, str]:
  return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def fast_hash(monkeypatch: pytest.MonkeyPatch) -> None:
  monkeypatch.setattr("node.accounts.service.make_hasher", lambda: FAST)


@contextmanager
def running_node(env: dict[str, str], **extra: str) -> Iterator[Node]:
  full = {**env, **extra}
  app = create_app(load_config(full), mine=False)
  with TestClient(app) as client:
    yield Node(client, app, full)


class Clock:
  """A settable clock (wall ms or monotonic seconds)."""

  def __init__(self, value: float) -> None:
    self.value = value

  def __call__(self) -> Any:
    return self.value

  def advance(self, delta: float) -> None:
    self.value += delta


@pytest.fixture
def auth_node(node_env: Any, fast_hash: None) -> Iterator[Node]:
  with running_node(node_env.env) as node:
    yield node


@pytest.fixture
def wall(monkeypatch: pytest.MonkeyPatch) -> Clock:
  """The node's wall clock (injected through `node.context.wall_ms`); set before booting."""
  import time

  clock = Clock(int(time.time() * 1000) + 60_000)  # ahead of accounts the CLI creates now
  monkeypatch.setattr("node.context.wall_ms", clock)
  return clock


def fail_on(event: str, original: Any) -> Any:
  """An `AuditLog.append` that raises for one event and delegates otherwise."""

  def append(fields: dict[str, Any]) -> Any:
    if fields.get("event") == event:
      raise OSError("injected audit failure")
    return original(fields)

  return append


# --- migration of the pre-Epic-3b tests: `POST /documents` needs an issuer session ---------

TEST_ISSUER = "issuer-test"
TEST_ISSUER_PASSWORD = "issuer-test-password"


def provision_issuer(app: Any) -> None:
  """Create the test issuer in the node's own accounts directory with the node's hasher
  (exit 1 = already present, e.g. after a restart on the same directory)."""
  service = app.state.context.accounts
  code = cli.main(
    [
      "--accounts-dir",
      str(service.directory),
      "create",
      "--role",
      "issuer",
      "--username",
      TEST_ISSUER,
      "--password-stdin",
    ],
    stdin=io.BytesIO(TEST_ISSUER_PASSWORD.encode() + b"\n"),
    stdout=io.StringIO(),
    stderr=io.StringIO(),
    env={},
    hasher=service._hasher,
    cli_user=lambda: "tester",
    platform="linux",
  )
  assert code in (0, 1)


def _login_body() -> dict[str, str]:
  return {"username": TEST_ISSUER, "password": TEST_ISSUER_PASSWORD}


def issuer_headers(client: TestClient) -> dict[str, str]:
  """`Authorization` of a logged-in issuer on the node behind `client` (cached per app)."""
  app: Any = client.app
  token = getattr(app.state, "test_issuer_token", None)
  if token is None:
    provision_issuer(app)
    response = client.post("/auth/login", json=_login_body())
    assert response.status_code == 200, response.text
    token = app.state.test_issuer_token = response.json()["token"]
  return bearer(token)


def authorize(client: TestClient) -> TestClient:
  """Send the test issuer's token on every request of `client`."""
  client.headers.update(issuer_headers(client))
  return client


async def issuer_headers_async(app: Any) -> dict[str, str]:
  """The same for an in-process cluster node driven through `httpx.ASGITransport`."""
  import httpx

  token = getattr(app.state, "test_issuer_token", None)
  if token is None:
    provision_issuer(app)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://node") as client:
      response = await client.post("/auth/login", json=_login_body())
    assert response.status_code == 200, response.text
    token = app.state.test_issuer_token = response.json()["token"]
  return bearer(token)
