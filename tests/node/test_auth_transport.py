"""Slice 3b-3: transport rules for /auth/* and /admin/* (PRD §3b FR-19; TC-AC-19.1, 19.3,
19.5, 19.10, 25.4)."""

from __future__ import annotations

import re
import select
import socket
import time
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from node_helpers import NodeEnv
from uvicorn_helpers import entrypoint_uvicorn_args, serve, uvicorn_options

from node.body_limit import AUTH_BODY_LIMIT, BodyLimitMiddleware, NoStoreMiddleware
from node.config import load_config
from node.main import create_app

ROOT = Path(__file__).resolve().parents[2]
ORIGIN = "http://localhost:5173"
LIMITED = [
  "/auth/login",
  "/auth/change-password",
  "/auth/logout",
  "/admin/accounts",
  "/admin/accounts/3f2b8c1e-4d5a-4b6c-8d7e-9f0a1b2c3d4e/reset-password",
  "/auth/no-such-route",
  "/admin/no-such-route",
]


@pytest.fixture
def client(node_env: NodeEnv) -> Iterator[TestClient]:
  app = create_app(load_config(node_env.env), mine=False)
  with TestClient(app) as test_client:
    yield test_client


# --- CORS (TC-AC-19.1) ---------------------------------------------------------------------


@pytest.mark.parametrize("path", ["/auth/login", "/documents"])
def test_cors_grants_exactly_authorization_and_content_type(client: TestClient, path: str) -> None:
  response = client.options(
    path,
    headers={
      "Origin": ORIGIN,
      "Access-Control-Request-Method": "POST",
      "Access-Control-Request-Headers": "Authorization, Content-Type",
    },
  )
  assert response.status_code == 200
  allowed = {h.strip().lower() for h in response.headers["access-control-allow-headers"].split(",")}
  assert {"authorization", "content-type"} <= allowed
  assert "access-control-allow-credentials" not in response.headers
  assert "set-cookie" not in response.headers


@pytest.mark.parametrize("header", ["X-Custom", "X-Requested-With"])
def test_cors_refuses_other_request_headers(client: TestClient, header: str) -> None:
  """Traceability: TC-AC-15.12."""
  response = client.options(
    "/auth/login",
    headers={
      "Origin": ORIGIN,
      "Access-Control-Request-Method": "POST",
      "Access-Control-Request-Headers": header,
    },
  )
  assert response.status_code == 400


@pytest.mark.parametrize("method", ["PUT", "DELETE", "PATCH"])
def test_cors_methods_are_get_and_post_only(client: TestClient, method: str) -> None:
  """Traceability: TC-AC-12.29."""
  response = client.options(
    "/auth/login", headers={"Origin": ORIGIN, "Access-Control-Request-Method": method}
  )
  assert response.status_code == 400


def test_foreign_origin_gets_no_cors_headers(client: TestClient) -> None:
  response = client.options(
    "/auth/login",
    headers={"Origin": "http://evil.example", "Access-Control-Request-Method": "POST"},
  )
  assert "access-control-allow-origin" not in response.headers


# --- body limits and no-store (TC-AC-19.3, 19.5) ------------------------------------------------


@pytest.mark.parametrize("path", LIMITED)
def test_4097_bytes_is_413_with_no_store(client: TestClient, path: str) -> None:
  response = client.post(
    path, content=b"x" * (AUTH_BODY_LIMIT + 1), headers={"content-type": "application/json"}
  )
  assert response.status_code == 413
  assert response.json()["error"]["code"] == "payload_too_large"
  assert response.headers["cache-control"] == "no-store"


@pytest.mark.parametrize("path", LIMITED)
def test_4096_bytes_reaches_the_router(client: TestClient, path: str) -> None:
  response = client.post(
    path, content=b"x" * AUTH_BODY_LIMIT, headers={"content-type": "application/json"}
  )
  assert response.status_code != 413
  assert response.headers["cache-control"] == "no-store"


def test_documents_limit_is_unchanged(client: TestClient, node_env: NodeEnv) -> None:
  """Traceability: TC-AC-10.7."""
  limit = 4 * load_config(node_env.env).max_metadata_bytes + 1024
  assert client.post("/documents", content=b"x" * (limit + 1)).status_code == 413
  assert limit > AUTH_BODY_LIMIT + 1
  assert client.post("/documents", content=b"x" * (AUTH_BODY_LIMIT + 1)).status_code != 413
  assert "cache-control" not in client.get("/node/info").headers


def test_no_store_wraps_the_body_limit(node_env: NodeEnv) -> None:
  app = create_app(load_config(node_env.env), mine=False)
  order = [m.cls for m in app.user_middleware]  # outermost first
  assert order.index(NoStoreMiddleware) < order.index(BodyLimitMiddleware)


# --- real uvicorn: chunked upload (TC-AC-19.10) ---


def test_chunked_upload_is_stopped_near_the_limit_uvi(node_env: NodeEnv) -> None:
  app = create_app(load_config(node_env.env), mine=False)
  with serve(app) as port, socket.create_connection(("127.0.0.1", port), timeout=10) as sock:
    sock.sendall(
      b"POST /auth/login HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n"
      b"Transfer-Encoding: chunked\r\n\r\n"
    )
    chunk = b"400\r\n" + b"x" * 1024 + b"\r\n"
    sent = 0
    answered = False
    try:
      while sent < 1024 * 1024:
        sock.sendall(chunk)
        sent += 1024
        if select.select([sock], [], [], 0.002)[0]:
          answered = True
          break
    except OSError:
      answered = True  # the server closed the connection after answering
    deadline = time.monotonic() + 10
    data = b""
    while b"\r\n\r\n" not in data and time.monotonic() < deadline:
      try:
        part = sock.recv(4096)
      except OSError:
        break
      if not part:
        break
      data += part
  assert answered
  assert data.startswith(b"HTTP/1.1 413")
  assert sent < 256 * 1024  # stopped near the limit, never the whole megabyte


# --- deployed command line (TC-AC-25.4, 18.10) ---------------------------------------------------


def test_entrypoint_runs_one_worker_without_proxy_headers() -> None:
  options = uvicorn_options(entrypoint_uvicorn_args())
  assert options["proxy_headers"] is False
  assert options["workers"] == 1


def test_readme_run_command_has_both_flags() -> None:
  readme = (ROOT / "README.md").read_text(encoding="utf-8")
  commands = [ln for ln in readme.splitlines() if re.search(r"python -m uvicorn node\.main", ln)]
  assert commands, "README has no direct node run command"
  for line in commands:
    assert "--no-proxy-headers" in line and "--workers 1" in line
