"""Forged proxy headers over a REAL uvicorn started with the entrypoint's flags
(`--no-proxy-headers`), and no secret in the server's own logs (PRD §3b FR-9, FR-17,
NFR-SEC-11; QA TC-AC-25.1 to 25.3, TC-AC-25.5, TC-AC-17.9)."""

from __future__ import annotations

import logging
import secrets
from collections.abc import Iterator
from typing import Any

import httpx
import pytest
from auth_helpers import accounts_dir, add_account, audit_entries
from node_helpers import NodeEnv
from uvicorn_helpers import serve

from blockchain_core import sha256_hex
from node.config import load_config
from node.main import create_app

pytestmark = pytest.mark.slow
FORGED = "203.0.113.9"


@pytest.fixture
def server(node_env: NodeEnv) -> Iterator[tuple[str, dict[str, str]]]:
  env = {**node_env.env, "CONSENSUS_MODE": "pow", "EXPECTED_DIFFICULTY": "1"}
  app = create_app(load_config(env), mine=False)
  with serve(app) as port:
    yield f"http://127.0.0.1:{port}", env


def _login(client: httpx.Client, username: str, secret: str, **headers: str) -> httpx.Response:
  return client.post(
    "/auth/login", json={"username": username, "password": secret}, headers=headers
  )


def test_ip_lockout_keys_on_the_transport_address_tc_ac_25_1(
  server: tuple[str, dict[str, str]],
) -> None:
  """25 failures from one connection address, each with another `X-Forwarded-For` and
  another username (one failure per username): the per-IP limit (20) locks the transport
  address after the 20th failure; the forged header changes nothing."""
  base, _ = server
  with httpx.Client(base_url=base) as client:
    statuses = [
      _login(
        client, f"ghost{n:02d}", "x" * 12, **{"X-Forwarded-For": f"198.51.100.{n}"}
      ).status_code
      for n in range(25)
    ]
  assert statuses[:20] == [401] * 20
  assert statuses[20:] == [429] * 5


def test_forged_header_cannot_lock_out_a_victim_tc_ac_25_2(
  server: tuple[str, dict[str, str]],
) -> None:
  """The attacker names the victim's address in `X-Forwarded-For`; only the attacker's own
  transport address is locked, and the victim on `127.0.0.2` still logs in."""
  base, env = server
  secret = add_account(env, "victim1")
  with httpx.Client(base_url=base) as attacker:
    for n in range(25):
      _login(attacker, f"ghost{n:02d}", "x" * 12, **{"X-Forwarded-For": "127.0.0.2"})
    assert _login(attacker, "victim1", secret).status_code == 429  # attacker is locked
  transport = httpx.HTTPTransport(local_address="127.0.0.2")
  with httpx.Client(base_url=base, transport=transport) as victim:
    assert _login(victim, "victim1", secret).status_code == 200


@pytest.mark.parametrize(
  "headers",
  [
    {"X-Forwarded-For": FORGED},
    {"X-Forwarded-For": f"{FORGED}, 198.51.100.1, 127.0.0.1"},
    {"X-Real-IP": FORGED},
    {"Forwarded": f"for={FORGED};proto=https"},
  ],
  ids=["xff", "xff-chain", "x-real-ip", "forwarded"],
)
def test_audit_source_ip_is_the_transport_address_tc_ac_25_3_25_5(
  server: tuple[str, dict[str, str]], headers: dict[str, str]
) -> None:
  base, env = server
  secret = add_account(env, "reg1")
  with httpx.Client(base_url=base) as client:
    assert _login(client, "reg1", secret, **headers).status_code == 200
    assert _login(client, "reg1", "wrong-" + secret, **headers).status_code == 401
  entries = [e for e in audit_entries(env) if e["event"] in ("login_success", "login_failure")]
  assert [e["source_ip"] for e in entries] == ["127.0.0.1", "127.0.0.1"]
  assert FORGED not in (accounts_dir(env) / "audit.log").read_text(encoding="utf-8")


def test_server_logs_hold_no_secret_tc_ac_17_9(
  node_env: NodeEnv, caplog: pytest.LogCaptureFixture, capfd: pytest.CaptureFixture[str]
) -> None:
  """Real uvicorn with its access log on and everything at DEBUG: login, issue and a flood
  of bad tokens leave no `Authorization` value, body, password or token in any log line,
  on stdout or on stderr."""
  env = {**node_env.env, "CONSENSUS_MODE": "pow", "EXPECTED_DIFFICULTY": "1"}
  secret = add_account(env, "reg1")
  junk = ["J" * 43, secrets.token_urlsafe(32), "not-a-token"]
  caplog.set_level(logging.DEBUG)
  app = create_app(load_config(env), mine=False)
  overrides: dict[str, Any] = {"log_level": "debug", "access_log": True, "log_config": None}
  with serve(app, **overrides) as port, httpx.Client(base_url=f"http://127.0.0.1:{port}") as c:
    token = _login(c, "reg1", secret).json()["token"]
    body = {"hash": sha256_hex(b"uvi-17.9"), "metadata": {"note": "BODY-SENTINEL-17-9"}}
    auth = {"Authorization": f"Bearer {token}"}
    assert c.post("/documents", json=body, headers=auth).status_code == 202
    for value in junk * 10:
      assert c.get("/auth/me", headers={"Authorization": f"Bearer {value}"}).status_code == 401
    assert _login(c, "reg1", "wrong-" + secret).status_code == 401
  captured = capfd.readouterr()
  text = caplog.text + captured.out + captured.err
  assert "POST /auth/login" in text  # the access log really was on
  for needle in (secret, token, "BODY-SENTINEL-17-9", "Bearer ", *junk):
    assert needle not in text, needle
