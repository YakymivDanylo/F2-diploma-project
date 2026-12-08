# Epic 3b — Issuer and Operator Accounts: Architecture Review

- Date: 2026-12-08
- Reviewed: `docs/PRD.md` §3b (v2.2), `docs/use-cases/issuer_operator_accounts_use_cases.md` (UC-AC-1..21, OQ-1..19)
- Verdict: **PASS WITH CHANGES**

The approach is sound: accounts are local to each institution's node, the institution key stays the only signer, nothing new goes on-chain, public and node-to-node surfaces are unchanged. `blockchain_core` stays untouched and must not import `node`; the node may use only the public `blockchain_core.canonicalize`.

## 1. Required changes to PRD / use cases

1. **Account-store failures never stop node boot (auth-degraded mode).** Any store problem (missing dir that cannot be created, unparseable JSON, unknown `format_version`, insecure permissions, damaged audit tail) puts the node into auth-degraded mode: login, issuance and `/admin/*` answer `503 auth_store_unavailable` / `503 audit_unavailable`; the cause is logged at ERROR with a hint (`chmod` / `audit-verify`). Consensus, sync and all GETs keep working. `ConfigError` stays only for syntactically invalid FR-18 variables (for `ACCOUNTS_DIR`: empty, or an existing path that is not a directory). Rewrite UC-AC-4-E1/E3/E4/E6/EC5 and UC-AC-20.
2. **Authentication before body parsing on every new endpoint.** FastAPI parses a declared Pydantic body before `Depends`, so no `/auth/*` (except `/auth/login`) or `/admin/*` route declares a body parameter. Order: auth dependency, then the handler calls a strict parser. Extract `parse_submit_body` from `src/node/api/documents.py` into shared `src/node/api/json_body.py: parse_strict(raw, content_type, model)` which rejects duplicate keys (UC-AC-19-E1). `/auth/login` also uses `parse_strict`.
3. **Body limits.** `BodyLimitMiddleware` matches exact paths only; add prefix limits for `/auth/` and `/admin/`. Password length = **12..128 Unicode code points after JSON decoding**. Body limit **4 KiB** for `/auth/*` and `/admin/*` (two 128-char non-BMP passwords escaped as `\uXXXX\uXXXX` ≈ 3.1 KiB).
4. **Proxy headers.** Uvicorn defaults `proxy_headers=True`, `forwarded_allow_ips=127.0.0.1`; behind loopback this trusts `X-Forwarded-For` and lets an attacker bypass per-IP lockout and spoof audit `source_ip`. Mandatory: `--no-proxy-headers` in `docker/entrypoint.sh` and the README run command, plus a test. Document: in compose (docker userland proxy) all host clients share the bridge-gateway IP, so per-IP lockout is effectively global there (acceptable for the loopback demo). Same applies to `src/node/network/ws_blocks.py` (out of scope, mention only).
5. **CLI leaks.** `argparse.ArgumentParser(allow_abbrev=False)`; override `error()` so it never echoes unrecognised argument values; if stdin is not a TTY and `--password-stdin` is absent → exit 2 (no echoing `getpass` fallback).
6. **Dependency.** No lockfile exists. Use `argon2-cffi>=23.1,<26` in `pyproject.toml`; explicit parameters `PasswordHasher.from_parameters(argon2.profiles.RFC_9106_LOW_MEMORY)` (t=3, m=65536 KiB, p=4, salt 16, hash 32), not library defaults.
7. **Audit placement in `POST /documents`.** Order: auth → authz → `parse_strict` + `validate_metadata_size` (all 422) → **append `issue_requested`** → `accepting` / `chain_valid` / `no_primary` → `submission_lock` {duplicate, mempool_full, sign, queue} → forward → **append `issue_result`** (in `try/finally`, records every `ApiError`). Appends happen strictly **outside** `submission_lock` (keep the "no await inside the critical section" invariant). AC-10 becomes "every request that passes authentication, authorization and body validation".
8. **Hash-chain limitation.** AC-11 becomes "deleting/editing/reordering any line except removal of a tail suffix or of the whole file". The node keeps the last known head `seq` in memory; if on append (under lock) the on-disk seq is lower → tamper: ERROR + `audit_unavailable`. Offline truncation is documented limitation L6.
9. **Cross-process consistency.** Change key `(st_ino, st_mtime_ns, st_size)` (`os.replace` creates a new inode/file-id). Every writer (node and CLI) does read-modify-write with a fresh read under `auth.lock`; reads of `accounts.json` are also under the lock (Windows `os.replace` fails if another process holds the file open). The node holds an exclusive `ACCOUNTS_DIR/node.lock` for its lifetime; if taken → `BootError` (configuration error, not store state).
10. Align UC wording with the OQ table below (UC-AC-4-EC5, UC-AC-6-EC7, UC-AC-8-E3, UC-AC-9-EC1, UC-AC-3-EC2, UC-AC-2-EC2, UC-AC-20-E1, UC-AC-21 compose syntax).
11. **Small fixes.** CORS in `main.py` is `allow_headers=["*"]`; narrow to `["Authorization","Content-Type"]` and re-run CORS tests. `Cache-Control: no-store` middleware for `/auth/` and `/admin/` placed **outside** `BodyLimitMiddleware` (header also on 413). Unauthenticated 401s are counted and logged as a rate-limited WARNING (one line per 60 s with a counter), not per request. Invariant `--workers 1` (sessions and limiter live in memory).

## 2. Binding resolutions OQ-1..OQ-19

| OQ | Resolution |
| --- | --- |
| 1 | FR-15.2 wins: `issue_requested` after auth, authz and all body 422 checks, BEFORE readiness/dup/mempool/sign. 413/422/401/403 produce no `issue_requested`; 403 produces `authz_denied`. Readiness, `chain_invalid`, `no_primary`, 409, `mempool_full` and forward outcomes get a requested+result pair. Ordering tests vs. the Epic 6 limiter are deferred to Epic 6. |
| 2 | Document the limitation, no anchoring (future work). Add runtime head-seq regression check (change 8). Tests cover edit, middle delete, reorder, insert; a tail-truncation test pins the limitation. |
| 3 | Node creates missing `ACCOUNTS_DIR` (0700) at boot; failure → degraded. Any store problem → degraded mode, never abort. Corrupt `sessions.json` → ERROR and start with an empty set (fail-safe). Corrupt `accounts.json` at runtime → fail closed `503 auth_store_unavailable`, no last-good cache. Unreadable audit on `GET /admin/audit` → `503 audit_unavailable`. `POST /documents`: missing/malformed `Authorization` → 401 (no store needed); syntactically valid Bearer with unavailable store → `503 auth_store_unavailable` + `Retry-After: 5`. |
| 4 | State changes (create/disable/enable/reset/password_changed, HTTP and CLI) are atomic with their audit entry: under lock write `accounts.json` → append audit; on append failure restore previous `accounts.json` bytes and return `503 audit_unavailable` (CLI exit 2). `login_success` fails closed (no token, 503). `login_failure`, `login_lockout`, `authz_denied`, `logout` are best-effort (ERROR log, response unchanged). |
| 5 | Each entry = one `os.write(canonical_line + b"\n")` on an `O_APPEND` fd + `fsync`. Line = `canonicalize(entry)` incl. `entry_hash`; the verifier requires exact canonical bytes. Tail without `\n` or invalid last line → `audit_unavailable` (degraded) + ERROR with line number; no auto-repair. New CLI subcommand `audit-repair` cuts only an incomplete fragment without `\n` and appends `audit_tail_repaired` (`cli_user`, bytes removed). A complete but invalid line is never repaired (tamper; operator archives the file, runbook in README). |
| 6 | Password length in Unicode code points (12..128) after JSON decoding; body limit 4 KiB for `/auth/*` and `/admin/*`. Lone surrogates: on login → `401 invalid_credentials` via the dummy-hash path; on create/reset/change → 422. |
| 7 | First `re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{2,63}", raw, re.ASCII)` on the raw input, THEN `.lower()` (not `$`, which matches before a trailing `\n`). Kelvin sign rejected. No Unicode normalisation of passwords; UTF-8 bytes compared as-is (documented). |
| 8 | Sliding window: per key `deque(maxlen=threshold)` of failure timestamps; lockout when full and `now - dq[0] < W`. At lockout start the deque is cleared; refused attempts are not counted and do not extend the lock. 413, 422, `login_busy` are not counted. Lockout checked BEFORE acquiring a hash slot and AGAIN after (overshoot ≤ `LOGIN_MAX_CONCURRENT_HASHES`). Usernames failing the pattern share one `"<invalid>"` bucket and take the dummy-hash path. Failed change-password counts for the session username + IP, audited as `login_failure` with `error_code=invalid_current_password`; a locked key → 429 on change-password too. CLI `reset-password` does not clear the in-memory lockout (other process) — documented. Both keys locked → `Retry-After = max`. |
| 9 | Disable/enable are idempotent (200 / exit 0) and share one code path: disable always bumps `sessions_valid_after`, audit written every time. Disabling the last operator is allowed (CLI can always recover) with a CLI warning; boot WARNING when zero **active** operators. New password equal to current in change-password → 422. |
| 10 | Change key `(st_ino, st_mtime_ns, st_size)`; all read-modify-write and reads under `auth.lock` with a fresh read. No lost updates. |
| 11 | On revocation `sessions_valid_after = now_ms + 1`. Clock moving backwards is a documented limitation; wall clock is injected. |
| 12 | Logout: in-memory revocation always; persistence failure → `503 auth_store_unavailable` (session may resurrect after restart until TTL — documented). Rehash write failure → login succeeds, WARNING. Lock timeout: node 2 s → `503 auth_store_unavailable` + `Retry-After: 2`; CLI 10 s → exit 2. |
| 13 | `Retry-After`: `login_busy` = 1, `audit_unavailable` = 5, `auth_store_unavailable` = 5. `login_busy` is returned by every hashing endpoint: login, change-password, `POST /admin/accounts`, reset-password. |
| 14 | `authz_denied` has `document_hash = null`. `403 operator_account_protected` → `authz_denied` with `target_account_id` and `error_code`. HTTP admin actions audited as `account_*` / `password_reset` with acting-operator fields and `cli_user = null`. |
| 15 | Account object `{account_id, username, role, status, must_change_password, created_at, updated_at, created_by}`. `GET /admin/accounts` lists operators too (read-only). `/admin/audit`: default limit 50, max `MAX_PAGE_SIZE`, above → 422. `total` counts filtered entries. `account_id` filter matches acting OR target. Streaming read with `deque(maxlen=offset+limit)` in a thread. |
| 16 | No trusted proxy. Transport IP only + uvicorn `--no-proxy-headers`. TLS proxy and `TRUSTED_PROXIES` are an Epic 6 obligation (add to cross-epic impact). |
| 17 | On Windows permissions are not checked and ACLs not set; one WARNING at node start and in the CLI. POSIX permission tests use `skipif(sys.platform == "win32")` and run in Linux CI / container. README: `icacls` instructions. |
| 18 | Accepted as limitation L7: `login_failure` growth is bounded by per-IP and per-username lockout; IP rotation bypasses it. Refused attempts (429) are not logged. Log rotation is a non-goal. |
| 19 | Prompt mismatch → exit 1. Empty stdin → exit 1 (weak password). Non-TTY without `--password-stdin` → exit 2. CLI `create` default `must_change_password = false`; `--require-password-change` sets true; `reset-password` always true. Directory: `--accounts-dir`, else env `ACCOUNTS_DIR`, else `dirname(CHAIN_PATH)/accounts`, else exit 2. CLI does not need a full NodeConfig. |

Other decisions:

- `Authorization` header: scheme case-insensitive (RFC 7235), exactly one space, token `^[A-Za-z0-9_-]{43}$`. Multiple `Authorization` headers → 401. Fix UC-AC-8-E3.
- Compose (FR-20): four one-shot services `accounts-node1..4` via a YAML anchor, each mounting ONLY its own volume, `network_mode: none`, running as uid 10001 via `setpriv`. Invocation: `docker compose --profile accounts run --rm -T accounts-node1 create ... --password-stdin`.

## 3. Module layout

```text
src/node/accounts/            # no FastAPI/Starlette: the CLI imports it offline
  __init__.py                 # AccountService, Principal, domain exceptions
  __main__.py                 # python -m node.accounts -> cli.main()
  model.py                    # Account, Session, Role, Status; normalize_username, check_password
  fileio.py                   # FileLock (fcntl/msvcrt, timeout), atomic_write, fsync_dir,
                              #   POSIX perms check, symlink refusal; no private core imports
  store.py                    # AccountStore (load/format_version/change-key/mutate under lock), SessionFile
  passwords.py                # RFC_9106_LOW_MEMORY hasher, dummy hash, dedicated ThreadPoolExecutor
                              #   (workers=LOGIN_MAX_CONCURRENT_HASHES) + asyncio.Semaphore (2 s wait)
  sessions.py                 # in-memory index token_hash->Session, issue/validate/revoke/purge
  audit.py                    # AuditLog: append, head tracking, verify_file, read_page, Event enum
  rate_limit.py               # LoginLimiter: two LRU sliding trackers, injected monotonic clock
  service.py                  # facade: availability state, authenticate/login/logout/change/admin ops;
                              #   own single-thread "auth-io" executor (NOT the default executor,
                              #   which ChainState/store.save use)
  cli.py                      # argparse(allow_abbrev=False), exit 0/1/2, synchronous
src/node/api/
  json_body.py                # parse_strict(raw, content_type, model), extracted from documents.py
  security.py                 # bearer_token(), require_session, require_role(role) -> Principal;
                              #   source_ip(request); maps domain exceptions to ApiError
  auth.py                     # /auth/login, /auth/logout, /auth/me, /auth/change-password
  admin.py                    # /admin/accounts..., /admin/audit
  documents.py                # + Depends(require_role("issuer")), audit wrapper
src/node/config.py            # AuthConfig (nested frozen dataclass, default_factory) + FR-18 parsing
src/node/context.py           # NodeContext.accounts: AccountService (opened in build_node_context after
                              #   the chain store; open() never raises on store problems, only on a
                              #   taken node.lock; closed on the error path)
src/node/main.py              # include auth/admin routers, no-store middleware, prefix body limits,
                              #   narrowed CORS, accounts.close() in lifespan finally after background
src/node/body_limit.py        # prefix limits
docker/entrypoint.sh, docker-compose.yml, README
```

Dependency direction: `node.api.* → node.accounts → {stdlib, argon2, blockchain_core.canonicalize}`. `node.accounts` does NOT import `fastapi`, `starlette`, `node.api`, `node.main`, `node.context`, `node.consensus`, `node.network`. `blockchain_core` unchanged. Both rules enforced by an AST import test.

REST errors: reuse `ApiError` (with `headers`) and the `{"error":{code,message,details}}` envelope. RPC-style `POST .../disable|enable|reset-password` is acceptable. The `RequestValidationError` handler does not copy `input`, so passwords are not echoed; check custom validator messages.

## 4. Security pre-review during implementation

1. `passwords.py` + login flow: uniform response and timing, dummy hash, semaphore + dedicated executor, lockout re-check after slot, lone surrogates.
2. `sessions.py` + `api/security.py`: header grammar, SHA-256-only storage, `sessions_valid_after` (+1 ms), cross-process reload by `(ino, mtime_ns, size)`, 401/503 ordering.
3. `audit.py` + `documents.py` integration: fail-closed before signing, append outside `submission_lock`, canonical lines, torn tail, head regression, `audit-repair`, state rollback on audit failure, no secrets.
4. `fileio.py` / `store.py`: locking on POSIX and Windows (`msvcrt` non-blocking loop + timeout), atomic replace + `fsync_dir`, 0700/0600 permissions, symlink refusal, `node.lock`.
5. `cli.py`: password leaks via argv/abbrev/error, non-TTY, exit codes, compose run as uid 10001.
6. `admin.py`: privilege escalation (`role` → 422, protected operator targets, issuer-only creation).
7. Transport: `--no-proxy-headers`, CORS narrowing, `no-store` on 413, rate-limited 401 WARNING, never log bodies or `Authorization`.

## 5. Dependency

`argon2-cffi` (approved by the user 2026-12-08) is the only new runtime dependency; it pulls `argon2-cffi-bindings`, to be covered by Trivy in Epic 6. Version range in `pyproject.toml`, explicit profile parameters. File locking uses stdlib only (`fcntl`/`msvcrt`) in node-local `fileio.py`; do not import the private `_acquire_lock` from `blockchain_core`.
