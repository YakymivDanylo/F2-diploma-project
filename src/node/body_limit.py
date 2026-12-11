"""Reject oversized request bodies before they are parsed (memory/CPU guard)."""

from __future__ import annotations

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from blockchain_core import canonicalize
from node.errors import error_body


class _TooLarge(BaseException):  # not Exception: framework body readers must not swallow it
  pass


DEFAULT_BODY_LIMIT = 16 * 1024  # any HTTP path without its own limit
PEER_REGISTER_BODY_LIMIT = 8 * 1024  # a signed registration is well under 4 KiB
AUTH_BODY_LIMIT = 4 * 1024  # /auth/* and /admin/*: two 128-code-point passwords fit (FR-19)
AUTH_PREFIXES = ("/auth/", "/admin/")


class BodyLimitMiddleware:
  """413 for any HTTP request whose body exceeds the limit of its path (exact `limits`, then
  the first matching `prefix_limits` entry, else `default`), whatever the method: no route can
  be used to buffer an unbounded body. A prefix also covers unknown paths under it, so an
  oversized body to `/auth/anything` is `413`, not `404`.

  Checks Content-Length up front and counts streamed chunks, so a chunked upload without a
  length header is stopped as soon as it crosses the limit.
  """

  def __init__(
    self,
    app: ASGIApp,
    limits: dict[str, int],
    default: int = DEFAULT_BODY_LIMIT,
    prefix_limits: dict[str, int] | None = None,
  ) -> None:
    self.app = app
    self.limits = limits
    self.default = default
    self.prefix_limits = prefix_limits or {}

  def limit_for(self, path: str) -> tuple[int, bool]:
    """The limit of `path` and whether the body is read BEFORE routing (prefix limits: the
    router would answer an unknown path `404` without ever reading the body)."""
    if path in self.limits:
      return self.limits[path], False
    for prefix, limit in self.prefix_limits.items():
      if path.startswith(prefix):
        return limit, True
    return self.default, False

  async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
    if scope["type"] != "http":  # websockets carry their own frame limits
      await self.app(scope, receive, send)
      return
    limit, eager = self.limit_for(scope.get("path", ""))
    declared = dict(scope["headers"]).get(b"content-length")
    if declared is not None and declared.isdigit() and int(declared) > limit:
      await self._reject(send, limit)
      return
    if eager:
      await self._buffered(scope, receive, send, limit)
      return
    seen = 0
    started = False

    async def limited_receive() -> Message:
      nonlocal seen
      message = await receive()
      if message["type"] == "http.request":
        seen += len(message.get("body", b""))
        if seen > limit:
          raise _TooLarge
      return message

    async def tracking_send(message: Message) -> None:
      nonlocal started
      started = started or message["type"] == "http.response.start"
      await send(message)

    try:
      await self.app(scope, limited_receive, tracking_send)
    except _TooLarge:
      if not started:
        await self._reject(send, limit)

  async def _buffered(self, scope: Scope, receive: Receive, send: Send, limit: int) -> None:
    """Read the whole body (at most `limit` bytes) first, then replay it as one message."""
    chunks: list[bytes] = []
    seen = 0
    while True:
      message = await receive()
      if message["type"] != "http.request":  # client went away: nothing to answer
        return
      chunk = message.get("body", b"")
      seen += len(chunk)
      if seen > limit:
        await self._reject(send, limit)
        return
      chunks.append(chunk)
      if not message.get("more_body", False):
        break
    pending: list[Message] = [
      {"type": "http.request", "body": b"".join(chunks), "more_body": False}
    ]

    async def replay() -> Message:
      return pending.pop() if pending else await receive()

    await self.app(scope, replay, send)

  @staticmethod
  async def _reject(send: Send, limit: int) -> None:
    body = canonicalize(
      error_body("payload_too_large", "request body is too large", {"max_bytes": limit})
    )
    headers = [
      (b"content-type", b"application/json"),
      (b"content-length", str(len(body)).encode()),
    ]
    await send({"type": "http.response.start", "status": 413, "headers": headers})
    await send({"type": "http.response.body", "body": body})


class NoStoreMiddleware:
  """`Cache-Control: no-store` on every HTTP response under `prefixes` (tokens and account data
  must not be cached). Installed OUTSIDE `BodyLimitMiddleware`, so a `413` carries it too."""

  def __init__(self, app: ASGIApp, prefixes: tuple[str, ...] = AUTH_PREFIXES) -> None:
    self.app = app
    self.prefixes = prefixes

  async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
    if scope["type"] != "http" or not scope.get("path", "").startswith(self.prefixes):
      await self.app(scope, receive, send)
      return

    async def with_no_store(message: Message) -> None:
      if message["type"] == "http.response.start":
        headers = [(k, v) for k, v in message.get("headers", []) if k.lower() != b"cache-control"]
        headers.append((b"cache-control", b"no-store"))
        message = {**message, "headers": headers}
      await send(message)

    await self.app(scope, receive, with_no_store)
