"""Run a node app under a REAL uvicorn with the flags of `docker/entrypoint.sh` (B-7, UVI).

The flags are parsed from the deployed entrypoint, so a test using this helper proves the
behaviour of the command line that actually ships (e.g. `--no-proxy-headers`)."""

from __future__ import annotations

import re
import shlex
import socket
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import uvicorn

ENTRYPOINT = Path(__file__).resolve().parents[2] / "docker" / "entrypoint.sh"


def entrypoint_uvicorn_args() -> list[str]:
  """The uvicorn arguments of the entrypoint's `exec` line (continuations joined)."""
  text = ENTRYPOINT.read_text(encoding="utf-8").replace("\\\n", " ")
  line = next(ln for ln in text.splitlines() if "python -m uvicorn" in ln)
  args = shlex.split(line.split("python -m uvicorn", 1)[1])
  return args


def uvicorn_options(args: list[str]) -> dict[str, Any]:
  """Translate the entrypoint flags into `uvicorn.Config` keyword arguments."""
  options: dict[str, Any] = {"proxy_headers": True}
  it = iter(args)
  for arg in it:
    if arg == "--no-proxy-headers":
      options["proxy_headers"] = False
    elif arg == "--proxy-headers":
      options["proxy_headers"] = True
    elif arg == "--workers":
      options["workers"] = int(next(it))
    elif arg == "--ws-max-size":
      options["ws_max_size"] = int(next(it))
    elif arg in ("--host", "--port"):
      next(it)
    elif re.fullmatch(r"--factory|[\w.]+:[\w]+", arg):
      continue
    else:
      raise AssertionError(f"unhandled entrypoint flag {arg!r}")
  return options


def free_port() -> int:
  with socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    port: int = sock.getsockname()[1]
    return port


@contextmanager
def serve(app: Any, host: str = "127.0.0.1", **overrides: Any) -> Iterator[int]:
  """Serve `app` on a free port with the entrypoint's options; yields the port.

  `overrides` are extra `uvicorn.Config` arguments (e.g. logging); they never replace an
  entrypoint flag."""
  options = uvicorn_options(entrypoint_uvicorn_args())
  options.pop("workers", None)  # one in-process server is one worker
  assert not set(overrides) & set(options), "overrides must not change entrypoint flags"
  config = {"log_level": "warning", **overrides}
  port = free_port()
  server = uvicorn.Server(uvicorn.Config(app, host=host, port=port, **options, **config))
  thread = threading.Thread(target=server.run, daemon=True)
  thread.start()
  try:
    for _ in range(200):
      if server.started:
        break
      threading.Event().wait(0.05)
    assert server.started, "uvicorn did not start"
    yield port
  finally:
    server.should_exit = True
    thread.join(timeout=30)
