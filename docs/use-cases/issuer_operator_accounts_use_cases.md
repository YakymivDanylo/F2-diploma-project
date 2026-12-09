# Use Cases: Issuer and Operator Accounts (Epic 3b)

> Based on [PRD](../PRD.md) Epic 3b: Issuer and Operator Accounts (section 3b, v2.2 numbering FR-1..FR-21 and acceptance criteria AC-1..AC-18 in the order of the Epic 3b checklist; v2.3 is being written in parallel with the decisions of the architecture review, so items that are new in v2.3 are referenced by name)
>
> Architecture review (binding for this document): [epic3b_accounts_architecture_review.md](../research/epic3b_accounts_architecture_review.md)
>
> Created 2026-12-08: UC-AC-1 through UC-AC-21 for Epic 3b. This is a NEW file (no existing use-case file covers authentication, accounts or audit). It amends, but does not renumber, `consensus_network_use_cases.md` UC-4 (`POST /documents`, now authenticated; see UC-AC-10) and `web_interface_use_cases.md` (the "no authentication system" sentence there is superseded by this epic; the SPA login flow is specified in Epic 4 FR-8 and is out of scope of this file except where a UC states the API contract the SPA relies on).
>
> Updated 2026-12-08 (revision 2, after architecture review, verdict PASS WITH CHANGES): added UC-AC-22 through UC-AC-25 (`audit-repair` CLI, atomic state change with audit, cross-process consistency and single node instance, transport source IP and proxy headers). Rewrote UC-AC-4 (error flows E1-E6, EC5) and UC-AC-20 around auth-degraded mode (account-store problems never abort node boot; a taken `node.lock` is the only account-related `BootError`). Changed in every affected UC: authentication before body parsing with strict duplicate-key parsing, 4 KiB prefix body limits for `/auth/*` and `/admin/*`, password length in Unicode code points, username regex-then-lower, sliding-window limiter, audit placement and requested/result pairs in `POST /documents`, atomic state change plus audit with rollback, best-effort versus fail-closed events, torn-tail handling, head-seq regression, `Retry-After` values, idempotent disable/enable, new-equals-current password, account object shape, `/admin/audit` paging and filter, `Authorization` header grammar (UC-AC-8-E3 fixed), `--no-proxy-headers`, CLI argparse hardening, compose services `accounts-node1..4`, Windows permission WARNING, CORS narrowing, `no-store` on 413, rate-limited 401 WARNING. The section "Assumptions and open points" is replaced by "Resolved decisions" (OQ ids kept). UC and flow IDs are stable: nothing was renumbered, new IDs were appended.
>
> Updated 2026-12-09 (revision 3, as built, D3b doc sync after Slices 3b-1…3b-9): the binding implementation decisions B-2…B-9 are applied (UC-AC-4 step 5 and E2, UC-AC-12-E9, UC-AC-13-E5, UC-AC-14-E8, UC-AC-22, UC-AC-25-EC4); the traceability table now cites PRD v2.4 FR numbers (FR-1..FR-22); the derived details D-1..D-12 are confirmed as implemented. No UC or flow ID was renumbered.

This document covers staff accounts (roles `issuer` and `operator`), the CLI bootstrap, login and Bearer sessions, authorization of `POST /documents` and `/admin/*`, the local tamper-evident audit log and its repair, the auth-degraded mode, and the explicit guarantee that public verification, node-to-node channels and the chain itself are unchanged. Accounts live on each institution's own node; there is no central account service and no replication.

**ID conventions.** `UC-AC-<n>` primary use case; `UC-AC-<n>-A<k>` alternative flow; `UC-AC-<n>-E<k>` error flow; `UC-AC-<n>-EC<k>` edge case. `OQ-<n>` references a row of the "Resolved decisions" table at the end (the former open point, now resolved by the architecture review; the id is kept for traceability). `D-<n>` references a "Derived detail" listed after that table: a consequence of the binding decisions that the review does not spell out and that QA should confirm.

## Common conventions used in all flows

- Error envelope: every HTTP error uses the Epic 3 FR-19 envelope `{"error": {"code", "message", "details"}}`. Codes named below are the `error.code` values.
- `Cache-Control: no-store` is present on every response under the `/auth/` and `/admin/` prefixes, success and error, including `413` (the no-store middleware sits OUTSIDE the body-limit middleware).
- "Token" means the opaque Bearer token returned by `POST /auth/login`: 43 characters from `token_urlsafe(32)`.
- "Valid session" means all of: token hash found, `now < expires_at`, account exists and is `active`, `session.created_at >= account.sessions_valid_after` (FR-11). Revocation sets `sessions_valid_after = now_ms + 1` (OQ-11).
- "Controlled clock" means the test injects the node's wall-clock and monotonic time sources (needed for TTL, lockout and window tests; no real sleeping).
- "Accounts dir" means `ACCOUNTS_DIR` containing `accounts.json`, `sessions.json`, `audit.log`, `auth.lock` and `node.lock` (the last one is held by the running node for its whole lifetime, see UC-AC-24).
- "Test issuer / test operator" are accounts created by the test harness with random passwords; no well-known credentials exist in the repository (FR-20).
- "Principal" is the authenticated identity produced by the auth dependency (account id, username, role, `must_change_password`).

### Request evaluation order on every new endpoint (binding)

1. Body size cap: exact-path limit for `POST /documents` (existing), prefix limit of 4 KiB for everything under `/auth/` and `/admin/` (`413 payload_too_large`, before any credential check, with `no-store` on `/auth/` and `/admin/`).
2. Epic 6 per-IP limiter, when delivered (`429`); ordering tests are deferred to Epic 6.
3. Authentication dependency (except `POST /auth/login`, which is public): `401 unauthenticated` for a missing, malformed or invalid credential; `503 auth_store_unavailable` for a syntactically valid Bearer while the store is unavailable.
4. `password_change_required` check, then role check (`403`).
5. Only now the handler reads the raw body and calls the strict parser `parse_strict(raw, content_type, model)`: rejects duplicate keys, unknown fields, wrong types, wrong content type with `422 validation_error`.

No route under `/auth/` (except `/auth/login`) or `/admin/` declares a body parameter, because the framework would parse a declared body BEFORE the auth dependency runs. `/auth/login` also uses `parse_strict`.

### Authorization header grammar (binding)

The credential is accepted only as `Authorization: Bearer <token>` where: the scheme is matched case-insensitively (RFC 7235, so `bearer` and `BEARER` are accepted), followed by exactly one space, followed by a token that fully matches `^[A-Za-z0-9_-]{43}$`. Everything else is "no credential": missing header, other scheme (`Basic`), no token, two or more spaces, trailing whitespace or newline, wrong token length or characters, and MULTIPLE `Authorization` headers (ambiguity) all yield `401 unauthenticated` with `WWW-Authenticate: Bearer`. A token in a query string or body is never read.

### Error codes and `Retry-After` values (binding, OQ-13)

| Code | Status | `Retry-After` | Returned by |
| --- | --- | --- | --- |
| `login_busy` | 503 | 1 | every hashing endpoint: login, change-password, `POST /admin/accounts`, `POST /admin/accounts/{id}/reset-password` |
| `audit_unavailable` | 503 | 5 | issuance, login success, admin and change-password state changes, `GET /admin/audit` |
| `auth_store_unavailable` | 503 | 5 | any request that needs the account/session store while it is unavailable |
| `auth_store_unavailable` (lock timeout) | 503 | 2 | node could not take `auth.lock` within 2 s |
| `login_rate_limited` | 429 | remaining lock seconds, integer, at least 1 (the maximum when both keys are locked) | login, change-password |
| `unauthenticated` | 401 | none; header `WWW-Authenticate: Bearer` | protected endpoints |

### Auth-degraded mode (binding, OQ-3; details in UC-AC-4 and UC-AC-20)

Any account-store problem (accounts dir missing and not creatable, unparseable JSON, unknown `format_version`, insecure POSIX permissions, damaged audit tail, tail regression) puts the node into auth-degraded mode instead of stopping boot. The cause is logged at ERROR with a hint (`chmod`, `audit-verify`, `audit-repair`). Consensus, sync, PBFT, WebSocket links and all public GET endpoints keep working. Response matrix while the ACCOUNT STORE (accounts/sessions) is unavailable:

| Request | Response |
| --- | --- |
| `POST /auth/login` (body passes size and strict parsing) | `503 auth_store_unavailable`, `Retry-After: 5`; nothing counted by the limiter |
| `POST /documents`, `GET /auth/me`, `POST /auth/logout`, `POST /auth/change-password`, any `/admin/*` with missing or malformed `Authorization` | `401 unauthenticated` (no store needed) |
| the same endpoints with a syntactically valid Bearer | `503 auth_store_unavailable`, `Retry-After: 5` (never `401`, never access) |
| public GET endpoints, `POST /peers/register`, WebSockets | unchanged |

While only the AUDIT log is unavailable (accounts and sessions fine): `GET /auth/me` works, `POST /auth/logout` works (best-effort audit), login, issuance (after authentication, authorization and body validation), every account state change, change-password and `GET /admin/audit` answer `503 audit_unavailable`, `Retry-After: 5`.

### Audit event policy (binding, OQ-4)

- Fail closed (action is refused or rolled back when the append fails): `issue_requested`, `login_success`, `account_created`, `account_disabled`, `account_enabled`, `password_reset`, `password_changed`.
- Best effort (append failure is logged at ERROR, the response is unchanged): `issue_result`, `login_failure`, `login_lockout`, `authz_denied`, `logout`.
- Never audited per request: unauthenticated `401` (counted and logged as one rate-limited WARNING line per 60 s with a counter), `429` refusals, `413`, `422`.

## Actors

| Actor | Description | Credential | Reaches |
| --- | --- | --- | --- |
| **Issuer staff member** | Registrar-office employee of the institution, account role `issuer` | username + password, then Bearer session token | `POST /documents`, `/auth/*` self-service |
| **Node operator** | Administrator of the institution's node, account role `operator`; also has shell access to the node host (CLI) | CLI: OS access to the accounts dir. HTTP: username + password, then Bearer token | CLI (all subcommands), `/admin/*`, `/auth/*` self-service |
| **Anonymous client / attacker** | Anyone who can open a TCP connection to the node without a valid session; also a holder of a stolen, expired or revoked token; also a client that forges `X-Forwarded-For` | none, or an invalid token | `/auth/login` (public), all public reads; everything else is refused |
| **Visitor / verifier** | Anyone verifying a document; needs no account (unchanged) | none | `GET /documents/{hash}`, `GET /chain`, `GET /node/info`, `GET /peers`, `GET /metrics/consensus` |
| **Peer node** | Another institution's node; authenticated only by `NodeKeyPair` ECDSA signatures (unchanged) | node signature | `POST /peers/register`, `WS /ws/blocks`, logical `WS /ws/pbft` incl. `forward_record` |
| **Host attacker** (limit case) | Someone with shell/write access to the node host | OS access | Out of protection (L1); only the detectability limits of the audit chain are specified |

---

## UC-AC-1: CLI Bootstrap of the First Operator Account

**Actor**: Node operator (shell access to the node host)
**Preconditions**: Chain initialised (Epic 3 FR-27); accounts dir either absent or empty; the node may be stopped (the CLI works offline) or running; standard input is a terminal or a pipe
**Trigger**: `python -m node.accounts create --role operator --username op1` (FR-3, AC-2)

### Primary Flow (Happy Path)

1. Operator runs the command without any password argument. The accounts dir is resolved (UC-AC-1-A5).
2. CLI creates the accounts dir with mode `0700` if absent (POSIX), opens `auth.lock` and takes the exclusive OS lock (waits at most 10 s).
3. CLI prompts for the password with `getpass` and a second time for confirmation; both entries are identical.
4. CLI validates the username (FR-5: `re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{2,63}", raw, re.ASCII)` on the RAW input, THEN `.lower()`; OQ-7) and the password (12-128 Unicode code points, differs from the username).
5. Under the lock the CLI re-reads `accounts.json` fresh (read-modify-write, OQ-10), hashes the password with Argon2id (explicit RFC 9106 low-memory parameters, FR-7) and writes the account with `role=operator`, `status=active`, `must_change_password=false`, `created_by="cli"`, `sessions_valid_after=created_at`, a fresh UUID4 `account_id`; the file is written atomically (temp file in the same directory, `fsync`, `os.replace`, directory `fsync`) with mode `0600`.
6. CLI appends an `account_created` audit entry in the same critical section (`seq=1`, `prev_hash` = 64 zeros, `cli_user` = OS user, `target_account_id` = the new id, `account_id`/`username`/`role` = null) as one canonical line with `fsync` (UC-AC-23). If the append fails, the previous `accounts.json` bytes are restored (UC-AC-1-EC6).
7. CLI releases the lock, prints a confirmation (account id and username, no secrets) and exits `0`.

**Postconditions**: `accounts.json` holds one active operator whose `password_hash` starts with `$argon2id$`; `audit.log` has one valid entry; the password appears nowhere (argv, output, logs, files except as the Argon2id hash). A running node picks the change up on its next authenticated request without restart (UC-AC-4, UC-AC-24).

### Alternative Flows

- **UC-AC-1-A1: Password via `--password-stdin`** — step 3 reads exactly one line from standard input (no prompt, no confirmation); the trailing newline is stripped, nothing else is trimmed (byte-exact otherwise). Same result and exit `0`.
- **UC-AC-1-A2: `--require-password-change`** — the created account gets `must_change_password=true`; first login returns `account.must_change_password=true` (UC-AC-9). Without the flag the CLI default is `false` (OQ-19); `reset-password` always sets `true`.
- **UC-AC-1-A3: Node already running** — CLI and node share `auth.lock`; the CLI waits for the lock (at most 10 s) if the node is mid-write, then writes; the node reloads on the next authenticated request (changed `(st_ino, st_mtime_ns, st_size)`, UC-AC-24). The CLI does not need `node.lock`.
- **UC-AC-1-A4: Create issuer accounts via CLI** — identical flow with `--role issuer` (see UC-AC-2).
- **UC-AC-1-A5: Accounts dir resolution** — the CLI does not need a full NodeConfig. Order: `--accounts-dir`, else environment `ACCOUNTS_DIR`, else `dirname(CHAIN_PATH)/accounts`, else exit `2` (OQ-19). The explicit flag wins over the environment.

### Error Flows

- **UC-AC-1-E1: Password supplied as a command-line argument** — `--password x`, `-p x` or any positional password. argparse rejects it as an unknown argument/usage error: exit `2`, nothing written. The error text NEVER echoes the supplied value or any unrecognised argument (the parser's `error()` is overridden; AC-2, FR-3).
- **UC-AC-1-E2: Username already taken** — including a case variant (`OP1` when `op1` exists). Exit `1`, message names the refusal reason without a hash, no file change, no audit entry.
- **UC-AC-1-E3: Weak or invalid password** — shorter than 12 or longer than 128 code points, or equal to the username. Exit `1`; the message states the rule and never echoes the password. No file change.
- **UC-AC-1-E4: Invalid username** — pattern violation, too short (2) or too long (65), non-ASCII, whitespace, trailing newline. Exit `1`.
- **UC-AC-1-E5: Prompt entries differ** — the two `getpass` entries do not match. Exit `1` (OQ-19), nothing written.
- **UC-AC-1-E6: Role missing or not in `{issuer, operator}`** — usage error, exit `2`.
- **UC-AC-1-E7: Store error** — accounts dir not writable, `accounts.json` corrupt or with an unknown `format_version`, `fsync`/rename failure. Exit `2`; if the failure happens after the temp file is written, the original `accounts.json` is untouched (atomic replace) and no partial file remains.
- **UC-AC-1-E8: Insecure permissions on POSIX** — accounts dir or any file in it is group/other readable or writable (or the dir/file is a symlink). CLI refuses, prints the `chmod` fix, exit `2`, no change (FR-17, AC-13). The CLI refuses where the node would only degrade (UC-AC-4-E3).
- **UC-AC-1-E9: Empty standard input with `--password-stdin`** — password is empty, rejected as a weak password: exit `1` (OQ-19).
- **UC-AC-1-E10: Standard input is not a TTY and `--password-stdin` is absent** — exit `2` with a message naming `--password-stdin`; the CLI does NOT fall back to an echoing `getpass` read and does not consume stdin (OQ-19, review change 5).
- **UC-AC-1-E11: No accounts dir can be determined** — no `--accounts-dir`, no `ACCOUNTS_DIR`, no `CHAIN_PATH`: exit `2`, usage message, nothing created.
- **UC-AC-1-E12: Abbreviated option** — `--req` for `--require-password-change`, `--user` for `--username`, `--password-s` for `--password-stdin`: `allow_abbrev=False`, so exit `2`; nothing written and no value echoed. This also closes the hole that `--password` could otherwise abbreviate to a real option.
- **UC-AC-1-E13: `auth.lock` not obtained within 10 s** — another process holds it: exit `2`, nothing written.

### Edge Cases

- **UC-AC-1-EC1**: Username with upper-case input (`Op1`) matches the pattern, is lower-cased AFTER the match, and is stored and compared as `op1`; `list` shows `op1`.
- **UC-AC-1-EC2**: Password of exactly 12 and exactly 128 Unicode code points is accepted; 11 and 129 are refused. A password with leading/trailing spaces is accepted byte-exact (the spaces are significant at login). Length is counted in code points, not bytes: 12 emoji (4 bytes each, 48 bytes) are accepted, 129 ASCII characters are refused.
- **UC-AC-1-EC3**: Non-ASCII password (for example 12 Cyrillic characters) is accepted and later verifies byte-exact (no Unicode normalisation: a visually identical NFD form does not log in; documented, OQ-7).
- **UC-AC-1-EC4**: A username containing U+212A KELVIN SIGN (which lower-cases to ASCII `k`) is refused: the ASCII regex runs on the raw input BEFORE any lower-casing, so it is never silently folded into an ASCII username (OQ-7).
- **UC-AC-1-EC5**: Two CLI processes create the same username concurrently: each does a fresh read inside `auth.lock`, so exactly one succeeds (exit `0`), the other exits `1`; `accounts.json` holds one record. Two processes creating different usernames both succeed (no lost update).
- **UC-AC-1-EC6**: The audit append fails after the account was written (disk full, injected failure): the CLI restores the previous `accounts.json` bytes, exits `2` and reports that nothing was created (UC-AC-23); a re-run after recovery succeeds. A concurrent reader never observes the transient state because reads are under the lock.
- **UC-AC-1-EC7**: Windows host: no ACL is set and no permission check is performed; the CLI prints one WARNING saying so and pointing to the README `icacls` instructions (OQ-17). POSIX permission assertions are POSIX-only tests (`skipif(sys.platform == "win32")`, run in Linux CI / container).
- **UC-AC-1-EC8**: With `--password-stdin` the input is not valid UTF-8: exit `1` (rejected password), nothing written, no echo of the bytes (derived, D-9).
- **UC-AC-1-EC9**: `--username "op1\n"` (trailing newline) is refused: `re.fullmatch` is used, not `$` (which would match before a trailing newline).

### Data Requirements

- **Input**: `--role`, `--username`, optional `--accounts-dir`, `--password-stdin`, `--require-password-change`; password via prompt or stdin line.
- **Output**: exit code and a message with `account_id`/`username`; no secret.
- **Side Effects**: `accounts.json` (new record), `audit.log` (`account_created`), `auth.lock` created; dir `0700`, files `0600`.

---

## UC-AC-2: CLI Local Administration (create issuer, list, disable, enable, reset-password)

**Actor**: Node operator (shell)
**Preconditions**: At least the accounts dir exists; target accounts exist for disable/enable/reset
**Trigger**: `python -m node.accounts <create|list|disable|enable|reset-password> ...` (FR-3, FR-4, FR-11, AC-2)

### Primary Flow (Happy Path)

1. Operator creates an issuer: `create --role issuer --username registrar1` (password via prompt or `--password-stdin`); same steps as UC-AC-1.
2. `list` prints one row per account with `account_id`, `username`, `role`, `status`, `created_at`; it prints no password hash and no `sessions_valid_after`; exit `0`.
3. `disable --username registrar1` sets `status=disabled`, sets `sessions_valid_after=now_ms+1`, `updated_at=now`; writes `account_disabled` (`cli_user`, `target_account_id`) in the same critical section; exit `0`.
4. `enable --username registrar1` sets `status=active`, writes `account_enabled`; exit `0`. Sessions revoked at step 3 do NOT come back (their `created_at < sessions_valid_after`).
5. `reset-password --username registrar1 [--password-stdin]` sets a new Argon2id hash, `must_change_password=true` (always), `sessions_valid_after=now_ms+1`; writes `password_reset`; exit `0`.

**Postconditions**: Each state change is persisted atomically under `auth.lock` together with exactly one audit entry (UC-AC-23); the running node enforces the change on its next request (cross-process revocation, UC-AC-7).

### Alternative Flows

- **UC-AC-2-A1: Disable/enable/reset on an operator account** — allowed in the CLI (HTTP is not, UC-AC-12-E4): CLI is the only way to manage operators.
- **UC-AC-2-A2: `list` on an empty store or missing accounts file** — prints a header (or "no accounts") and exits `0`; no file is created by a read-only command.
- **UC-AC-2-A3: Disable then reset on the same account** — both entries appear in order; account stays disabled; login still `401 invalid_credentials`.
- **UC-AC-2-A4: Create issuer with `--require-password-change`** — flag set at creation (CLI default is `false` when the flag is omitted, OQ-19).
- **UC-AC-2-A5: `--accounts-dir`** — every subcommand accepts it with the resolution order of UC-AC-1-A5.

### Error Flows

- **UC-AC-2-E1: Unknown username** for disable/enable/reset-password — exit `1`, "unknown account", no change, no audit entry.
- **UC-AC-2-E2: Weak password on reset-password** — exit `1`, hash and sessions unchanged.
- **UC-AC-2-E3: Password as argv on reset-password or create** — exit `2` (same as UC-AC-1-E1), value not echoed.
- **UC-AC-2-E4: Store/permission/lock error** — exit `2` as in UC-AC-1-E7/E8/E13.
- **UC-AC-2-E5: Unknown subcommand or missing required argument** — exit `2`; an abbreviated subcommand option is not accepted (UC-AC-1-E12).
- **UC-AC-2-E6: Audit append fails after the state change** — the previous `accounts.json` bytes are restored, exit `2`, the message states that the change was NOT applied; the account is unchanged (UC-AC-23-E1).
- **UC-AC-2-E7: `--username` that violates the pattern** — cannot exist, handled as "unknown account": exit `1`, no echo beyond the generic message (derived, D-9).

### Edge Cases

- **UC-AC-2-EC1**: `disable` on an already disabled account and `enable` on an already active one are idempotent (OQ-9): exit `0`, an audit entry is still written every time, and disable ALWAYS bumps `sessions_valid_after` (disable and enable share one code path; enable never bumps it).
- **UC-AC-2-EC2**: Disabling the LAST operator is allowed (the CLI can always recover, OQ-9); the CLI prints a warning to stderr that no active operator remains. The node logs the boot WARNING when there are zero ACTIVE operators (UC-AC-4-EC1), so a disabled-only operator set triggers it at the next boot.
- **UC-AC-2-EC3**: `list` output is stable and parseable; usernames are listed lower-case; a very long list (hundreds of accounts) prints completely.
- **UC-AC-2-EC4**: `reset-password` of an account with live sessions from another node process: all sessions die at the node's next request (UC-AC-7-A3).
- **UC-AC-2-EC5**: Accounts are never deleted: there is no `delete` subcommand (usage error, exit `2`).
- **UC-AC-2-EC6**: The audit entry's `account_id`/`username`/`role` are null for CLI events and `cli_user` is the OS user name.
- **UC-AC-2-EC7**: CLI `reset-password` does NOT clear an in-memory login lockout held by the running node (a different process); only lock expiry or node restart does (OQ-8, UC-AC-6-A6).
- **UC-AC-2-EC8**: Two CLI invocations racing on the same account (disable and reset) are serialised by `auth.lock` with a fresh read each; the final state equals one of the two serial orders and each has exactly one audit entry.

### Data Requirements

- **Input**: subcommand, `--username`, optional `--accounts-dir`, optional password source.
- **Output**: exit code, listing without hashes.
- **Side Effects**: `accounts.json` update, one audit entry per state change.

---

## UC-AC-3: CLI `audit-verify`

**Actor**: Node operator
**Preconditions**: `audit.log` exists (may be absent)
**Trigger**: `python -m node.accounts audit-verify` (FR-3, FR-15.3, AC-11)

### Primary Flow (Happy Path)

1. CLI takes `auth.lock` (waits at most 10 s) and reads `audit.log` line by line in streaming fashion.
2. For each entry it checks: the line is exactly the canonical bytes `canonicalize(entry) + "\n"` (including `entry_hash`; no extra whitespace, no CR, no BOM, key order canonical), valid JSON object, `seq` increments by 1 from 1, `prev_hash` equals the previous `entry_hash` (64 zeros for the first), `entry_hash` equals SHA-256 over the canonical serialization (Epic 2 FR-4 rules) of the entry without `entry_hash`.
3. All entries pass; CLI prints the number of entries and the head `entry_hash`; exit `0`.

**Postconditions**: No file modified.

### Alternative Flows

- **UC-AC-3-A1: Absent or empty `audit.log`** — verifies trivially, prints 0 entries, exit `0` (OQ-2: whole-file deletion is not detectable).
- **UC-AC-3-A2: Node running during verification** — the CLI holds `auth.lock`, so it sees a consistent prefix; a half-written trailing line cannot be observed from a live writer (UC-AC-14-A1).
- **UC-AC-3-A3: Log containing `audit_tail_repaired`** — a chain repaired by UC-AC-22 verifies with exit `0`.

### Error Flows

- **UC-AC-3-E1: Edited entry** — any field of any line changed (for example `username`, `outcome`): exit non-zero (`1`) naming the line number and the failed check (`entry_hash mismatch`).
- **UC-AC-3-E2: Deleted entry in the middle** — `seq` gap and `prev_hash` mismatch at the line after the gap: exit non-zero naming that line.
- **UC-AC-3-E3: Reordered entries** — two lines swapped: exit non-zero naming the first line whose `seq`/`prev_hash` is wrong.
- **UC-AC-3-E4: Entry inserted** — a forged line with an arbitrary `entry_hash`: exit non-zero (hash or `prev_hash` mismatch at or after the insertion).
- **UC-AC-3-E5: Malformed line** — not JSON, not an object, missing field, wrong type: exit non-zero naming the line.
- **UC-AC-3-E6: Whole file rewritten consistently** — attacker recomputes every hash using the canonical form: verifies OK (exit `0`). Documented limitation L6 / FR-15.3, not a defect; the test documents the limit.
- **UC-AC-3-E7: Wrong permissions / unreadable file** — exit `2`.
- **UC-AC-3-E8: Non-canonical but otherwise consistent line** — a line whose JSON is semantically unchanged but whose bytes differ (extra space, reordered keys, `\r\n`, `\u`-escaped characters that canonical form does not use) fails at that line, because the verifier requires the exact canonical bytes (OQ-5).
- **UC-AC-3-E9: Torn tail (last line without `\n`)** — reported as a damaged tail naming the line number and the byte count of the fragment; exit `1`; the message points to `audit-repair` (UC-AC-22). A COMPLETE but invalid last line (ends with `\n`) is reported as tampering (hash/format error) and the message does NOT suggest repair.
- **UC-AC-3-E10: `auth.lock` not obtained within 10 s** — exit `2`.

### Edge Cases

- **UC-AC-3-EC1**: The first broken entry is reported, not all of them; exit code distinguishes "tamper or damage detected" (`1`) from "usage/store error" (`2`).
- **UC-AC-3-EC2**: Tail truncation (the last N complete lines removed) leaves a valid shorter chain and verifies OK. This is the documented limitation L6 (AC-11 now reads: deleting, editing or reordering any line EXCEPT removal of a tail suffix or of the whole file); tests assert detection of middle deletion, edit, reorder and insert, and a dedicated test pins the tail-truncation limitation (OQ-2). The running node additionally detects a regression of the head `seq` at its next append (UC-AC-14-E8).
- **UC-AC-3-EC3**: A trailing line without newline (torn write) is reported as a damaged tail naming the line (see E9; OQ-5).
- **UC-AC-3-EC4**: CRLF line endings or a UTF-8 BOM inserted by an editor make verification fail at that line (canonical form is strict, E8).
- **UC-AC-3-EC5**: A very large log (100k entries) verifies in streaming fashion without loading the whole file into memory.
- **UC-AC-3-EC6**: A blank line in the middle of the file (empty line) fails at that line as a malformed line.

### Data Requirements

- **Input**: `audit.log`.
- **Output**: exit code, entry count, head hash or the broken line number.
- **Side Effects**: none.

---

## UC-AC-4: Node Boot with the Account Store (auth-degraded mode, never abort)

**Actor**: Node process; node operator (supervisor)
**Preconditions**: Node configured with `CHAIN_PATH`; accounts dir at `ACCOUNTS_DIR` or its default `<parent of CHAIN_PATH>/accounts`
**Trigger**: Node start (FR-6, FR-17, FR-18, NFR availability, AC-13, AC-15, auth-degraded mode)

### Primary Flow (Happy Path)

1. Node validates the Epic 3b configuration variables (UC-AC-18); only syntactically invalid values abort boot.
2. Node opens the account service after the chain store: takes the exclusive `ACCOUNTS_DIR/node.lock` (a taken lock is the only account-related `BootError`, UC-AC-4-E7), creates the accounts dir with mode `0700` if it is missing, checks permissions on POSIX (dir `0700`, files `0600`, no group/other access, no symlinks), and loads `accounts.json` (checks `format_version == 1`).
3. Node loads `sessions.json`, purges expired sessions, and generates the dummy Argon2id hash used for timing equalisation (FR-9) with the production parameters (explicit RFC 9106 low-memory profile).
4. Node reads the last entry of `audit.log`, verifies its `seq`, `entry_hash` and exact canonical bytes and that the file ends with `\n`, and remembers the head `seq` in memory (FR-15.3, UC-AC-14-E8).
5. Node counts ACTIVE operator accounts; if there are none it logs the WARNING "no active operator account exists; create one with python -m node.accounts create --role operator". On Windows it logs one WARNING that permissions are not checked (UC-AC-4-EC6).
6. Node serves requests; unexpired sessions from `sessions.json` are valid (UC-AC-7-A2).

**Postconditions**: Node ready; account store, sessions and audit head are in memory; the chain, consensus and public endpoints are unaffected by account-store content. `open()` never raises on store problems (only on a taken `node.lock`); every store problem leaves the node running in auth-degraded mode (see the response matrix in the common conventions).

### Alternative Flows

- **UC-AC-4-A1: Missing `accounts.json`** — treated as "no accounts": boot succeeds (this is NOT degraded), WARNING of step 5 is logged at every boot, every login fails `401 invalid_credentials`, every `POST /documents` is `401 unauthenticated` (FR-3, NFR availability).
- **UC-AC-4-A2: Zero issuer accounts but at least one operator** — boot normal; every issuance is `401` until an issuer is created.
- **UC-AC-4-A3: Missing `audit.log`** — treated as an empty log; the first appended entry has `seq=1` and 64-zero `prev_hash` (OQ-2: whole-file deletion is undetectable).
- **UC-AC-4-A4: Missing `sessions.json`** — empty session set; nobody is logged in; boot succeeds.
- **UC-AC-4-A5: Accounts dir missing** — the node creates it with mode `0700` at boot (OQ-3). If creation fails (parent missing or unwritable), the node starts in auth-degraded mode (UC-AC-4-E8).
- **UC-AC-4-A6: Config reload at runtime** — see UC-AC-7-A3 and UC-AC-24 for the `(st_ino, st_mtime_ns, st_size)` re-read triggered by authenticated requests.

### Error Flows

- **UC-AC-4-E1: `accounts.json` exists but cannot be parsed** — the node does NOT abort: it boots in auth-degraded mode, logs ERROR naming the file and the parse problem with a hint, no key material or hashes in the message (OQ-3). Login, issuance with a syntactically valid Bearer and `/admin/*` answer `503 auth_store_unavailable` (`Retry-After: 5`); consensus, sync and all GETs work. The corrupt file is never treated as "no accounts" and no access is ever granted.
- **UC-AC-4-E2: Unknown `format_version`** in `accounts.json` — degraded mode with ERROR naming the file and the version; same responses as E1. A `sessions.json` with an unknown `format_version` is treated like an unparseable one (E6): ERROR log and an empty session set, the node is NOT degraded (binding decision B-2, PRD v2.4 FR-6/FR-11/FR-22).
- **UC-AC-4-E3: Insecure permissions on POSIX** — dir or any file group/other readable or writable, or a symlink: the node does not read the files, boots in auth-degraded mode and logs ERROR naming the path and the `chmod` fix (FR-17). The CLI, in contrast, refuses with exit `2` (UC-AC-1-E8).
- **UC-AC-4-E4: Audit tail damaged** — last line has wrong `seq` or `entry_hash`, is non-canonical, is a torn fragment without `\n`, or is unparseable: the node boots with the audit marked unavailable (audit-degraded): login, issuance (after validation), account state changes and `GET /admin/audit` answer `503 audit_unavailable` (`Retry-After: 5`); ERROR names the line number and the hint (`audit-verify`; `audit-repair` when the tail is an incomplete fragment, UC-AC-22). The rest of the node runs normally (FR-15.3, AC-11).
- **UC-AC-4-E5: Invalid configuration value** — boot aborted with `ConfigError` naming the variable (UC-AC-18). For `ACCOUNTS_DIR` this means ONLY: empty value, or an existing path that is not a directory.
- **UC-AC-4-E6: `sessions.json` corrupt (unparseable, known or no version)** — ERROR logged and the node starts with an EMPTY session set (fail safe: everyone must log in again); this does not put the node into degraded mode (OQ-3). The next successful session persist overwrites the file.
- **UC-AC-4-E7: `node.lock` already held** — a second node process on the same accounts dir (including a second uvicorn worker, see UC-AC-24) exits at boot with `BootError` naming the lock path (a configuration error, not a store state). The first node and all files are unaffected.
- **UC-AC-4-E8: Accounts dir cannot be created** (parent missing, read-only volume, permission denied) — auth-degraded mode with ERROR; recovery when the dir becomes available (UC-AC-20, D-2).

### Edge Cases

- **UC-AC-4-EC1**: The boot WARNING is logged on EVERY boot while there are zero ACTIVE operators (a store whose only operators are disabled counts as zero), including a boot that follows a clean shutdown (OQ-9).
- **UC-AC-4-EC2**: Account store, sessions and audit file are node-local: a snapshot (Epic 6 FR-14) taken on the node contains the block list only, and a fresh node restored from a snapshot has no accounts.
- **UC-AC-4-EC3**: Accounts dir on a read-only volume at boot: reads work, the first write (login) answers `503 auth_store_unavailable` (UC-AC-20-A2).
- **UC-AC-4-EC4**: Expired sessions older than the TTL in `sessions.json` are purged at boot and the file rewritten; a purge write failure does not abort boot or degrade the node (the sessions are simply invalid by TTL).
- **UC-AC-4-EC5**: A damaged account store DOES partially start, by design: the node serves consensus, sync and all public GETs while login, issuance and `/admin/*` answer `503`. There is no abort on a store problem; this is the binding rule for boot as well as for runtime (UC-AC-20; OQ-3).
- **UC-AC-4-EC6**: Windows host: permissions are not checked and ACLs are not set; boot succeeds regardless of ACLs and logs one WARNING at node start (the CLI logs the same WARNING). POSIX permission tests are skipped on Windows and run in Linux CI / container (OQ-17).
- **UC-AC-4-EC7**: Boot in degraded mode logs a single ERROR line per cause (not per request) with the hint; the log contains no password hashes, tokens or file contents.
- **UC-AC-4-EC8**: `GET /node/info` and `/metrics/consensus` report the node healthy regardless of degraded mode (UC-AC-20-EC2).

### Data Requirements

- **Input**: environment variables, the accounts dir files.
- **Output**: log lines (boot status, WARNING, ERROR with hint), no secrets.
- **Side Effects**: creation of the accounts dir (0700) and `node.lock`; purge of expired sessions (file rewrite); none to accounts or audit.

---

## UC-AC-5: Login (`POST /auth/login`)

**Actor**: Issuer staff member or node operator
**Preconditions**: An `active` account exists; client is not rate limited (UC-AC-6); store available
**Trigger**: `POST /auth/login` with `{"username", "password"}` (FR-7, FR-8, FR-9, AC-1, AC-4)

### Primary Flow (Happy Path)

1. Client sends `{"username": "registrar1", "password": "<correct>"}` (Content-Type JSON, body at most 4 KiB; any `Authorization` header is ignored).
2. Node parses the raw body with the strict parser `parse_strict`: JSON object with exactly the two string fields, no unknown or duplicate keys (login is public, so parsing needs no prior auth).
3. Node normalises the username: `re.fullmatch` on the raw input then `.lower()`; a username that fails the pattern uses the shared `"<invalid>"` limiter bucket and the dummy-hash path (OQ-7, OQ-8).
4. Node checks the lockout state for the username key and the client's transport IP (UC-AC-6); neither is locked. This check happens BEFORE a hash slot is taken.
5. Node acquires an Argon2id slot (at most `LOGIN_MAX_CONCURRENT_HASHES` concurrent, waits at most 2 s) on a dedicated hash executor, then checks the lockout state AGAIN (overshoot is at most `LOGIN_MAX_CONCURRENT_HASHES`), looks up the account (`active`), and verifies the password off the event loop; match.
6. If `check_needs_rehash` is true the hash is recomputed and stored (a write failure here only logs a WARNING and the login succeeds, EC9).
7. Node creates the session: 32 random bytes token, stores only `SHA-256(token)` hex, `created_at=now`, `expires_at=created_at+SESSION_TTL_S`; revokes the oldest session if the account already has `MAX_SESSIONS_PER_ACCOUNT`; purges expired sessions; persists `sessions.json` atomically.
8. Node appends the `login_success` audit entry (fail closed, UC-AC-5-E11) and resets that username's failure counter.
9. Node answers `200` with `{"token", "token_type": "Bearer", "expires_at", "expires_in_s", "account": {"account_id", "username", "role", "must_change_password"}}` and `Cache-Control: no-store`.

**Postconditions**: One new session for the account; `expires_in_s == SESSION_TTL_S`; token is 43 characters; `accounts.json`, `sessions.json` and `audit.log` contain no plaintext password, token or token hash outside `sessions.json`'s hash field; the password hash is unchanged unless rehashed.

### Alternative Flows

- **UC-AC-5-A1: Case-insensitive username** — `Registrar1` logs in as `registrar1`; the response `account.username` is lower case.
- **UC-AC-5-A2: Account with `must_change_password=true`** — login succeeds, `account.must_change_password` is `true`; the session is restricted (UC-AC-9, UC-AC-10-E5).
- **UC-AC-5-A3: Operator login** — identical; `account.role="operator"`.
- **UC-AC-5-A4: Rehash on login** — an account whose stored hash uses outdated parameters is rehashed after the successful verification; the next login verifies against the new hash; the response is identical.
- **UC-AC-5-A5: Sixth concurrent session** — the oldest session is revoked (UC-AC-7-A4); the login itself succeeds.
- **UC-AC-5-A6: Two logins in the same millisecond** — two distinct tokens and `session_id`s.

### Error Flows

- **UC-AC-5-E1: Uniform invalid credentials** — unknown username, wrong password, disabled account, and a username/password violating FR-5 length or pattern (username `ab`, 65 characters, containing spaces, a trailing newline or U+212A; password shorter than 12 or longer than 128 code points) all return the byte-identical `401` `invalid_credentials` with the same message "Invalid username or password" and the same headers set; no `WWW-Authenticate` difference between cases (AC-4).
- **UC-AC-5-E2: Timing equality** — for an unknown, disabled or pattern-violating username (and for an out-of-range or lone-surrogate password) the node performs one Argon2id verification against the boot-time dummy hash; over at least 20 samples each, mean response time of unknown-user vs wrong-password logins shows no systematic difference beyond Argon2id jitter (AC-4, OQ-8).
- **UC-AC-5-E3: Malformed body** — not JSON, JSON array/string, missing field, field not a string, unknown extra field, duplicate keys (`{"username":"a","username":"b",...}`): `422 validation_error`; the error text never echoes the password value (the validation handler does not copy `input`).
- **UC-AC-5-E4: Body above 4 KiB** — `413 payload_too_large` (with `no-store`) before any parsing or password check; a body of exactly 4096 bytes is processed.
- **UC-AC-5-E5: Disabled account with the correct password** — `401 invalid_credentials`, counted as a failure (FR-9), no session, `login_failure` audit entry (best effort).
- **UC-AC-5-E6: Locked username or IP** — `429 login_rate_limited` with `Retry-After` (UC-AC-6); no hashing is performed.
- **UC-AC-5-E7: Argon2id slot not obtained in 2 s** — `503 login_busy` with `Retry-After: 1`; no failure counted for the username or IP (the password was not checked), no session, no audit `login_failure` (OQ-13, OQ-8).
- **UC-AC-5-E8: `sessions.json` cannot be written** — `503 auth_store_unavailable` (`Retry-After: 5`, or `2` on a lock timeout); NO token is returned and no in-memory-only session exists; a retry after the store recovers succeeds (FR-11).
- **UC-AC-5-E9: Wrong HTTP method or content type** — `405` for `GET /auth/login`; a non-JSON content type is `422 validation_error` from the strict parser.
- **UC-AC-5-E10: Account store unavailable (auth-degraded)** — a well-formed body gets `503 auth_store_unavailable` with `Retry-After: 5`; nothing is counted; no token (UC-AC-20).
- **UC-AC-5-E11: `login_success` audit append fails** — fail closed: `503 audit_unavailable` with `Retry-After: 5`, NO token is returned, and no usable session remains (the just-created session is removed; if that removal fails, an ERROR is logged and the orphan session, whose token nobody holds, expires by TTL; D-6). Account state is unchanged (OQ-4).
- **UC-AC-5-E12: Lone surrogate in the password** — JSON such as `{"password": "\ud800..."}` decodes to a string that cannot be UTF-8 encoded: `401 invalid_credentials` via the dummy-hash path, counted as a failure, no `500` (OQ-6).
- **UC-AC-5-E13: Lock engaged while waiting for a slot** — the key becomes locked between the first lockout check and obtaining the slot (concurrent failures): the second check returns `429` and the password is not verified (OQ-8).

### Edge Cases

- **UC-AC-5-EC1**: `login_failure` audit entry stores the submitted username only if it matches the FR-5 pattern, otherwise `null`; a password typed into the username field is never stored (FR-15.4).
- **UC-AC-5-EC2**: A password consisting only of spaces, or of exactly 128 code points, is processed byte-exact; a trailing space makes a different password. Length is in Unicode code points after JSON decoding: 128 non-BMP characters are valid (about 512 UTF-8 bytes), 129 are not.
- **UC-AC-5-EC3**: A password longer than 128 or shorter than 12 code points is `401` (not `422`) and still takes the dummy-hash path.
- **UC-AC-5-EC4**: Concurrency cap: with `LOGIN_MAX_CONCURRENT_HASHES=2`, 10 simultaneous logins never run more than 2 Argon2id operations at once; the event loop stays responsive (a `GET /node/info` issued meanwhile answers promptly; the dedicated hash executor is not the default executor used by the chain store); excess waiters beyond 2 s get `503 login_busy`.
- **UC-AC-5-EC5**: Memory bound: peak extra memory attributable to hashing stays around `LOGIN_MAX_CONCURRENT_HASHES x 64 MiB`.
- **UC-AC-5-EC6**: Token is returned only in this response; it is never logged, never in an audit entry, never echoed in a later response, and never accepted from a query string or body (UC-AC-17).
- **UC-AC-5-EC7**: A login by the same account from two IPs yields two sessions; each audit `login_success` carries the transport `source_ip` (never `X-Forwarded-For`, UC-AC-25).
- **UC-AC-5-EC8**: Login for an account created by the CLI a moment earlier (still running node, not restarted) works (reload by `(st_ino, st_mtime_ns, st_size)`, UC-AC-24).
- **UC-AC-5-EC9**: The rehash write fails: login still succeeds with the old hash retained and a WARNING is logged (OQ-12).
- **UC-AC-5-EC10**: Requests with `Authorization` already attached to `/auth/login` are ignored (login is public); an expired, malformed or duplicated token header does not cause `401 unauthenticated`.
- **UC-AC-5-EC11**: Username normalisation order: `Registrar1` matches the pattern and becomes `registrar1`; a username with U+212A fails the pattern BEFORE lower-casing and goes to the `"<invalid>"` bucket with a `401`.
- **UC-AC-5-EC12**: Two maximum-length passwords never reach the login endpoint together, but a single 128-code-point non-BMP password escaped as `\uXXXX\uXXXX` (about 1.5 KiB) is within the 4 KiB cap and is processed.
- **UC-AC-5-EC13**: A `429` refusal and a `503 login_busy` write no audit entry and do not move the limiter state (L7, OQ-18).

### Data Requirements

- **Input**: `{username, password}`.
- **Output**: token response (above).
- **Side Effects**: new session in `sessions.json`; possible eviction of the oldest session; possible rehash; `login_success` (fail closed) or `login_failure` (best effort) audit entry; failure counters updated.

---

## UC-AC-6: Login Rate Limiting and Lockout

**Actor**: Anonymous client / attacker (credential stuffing, brute force); legitimate staff member who mistypes
**Preconditions**: Default config (`LOGIN_MAX_FAILURES_PER_USERNAME=5`, `LOGIN_MAX_FAILURES_PER_IP=20`, `LOGIN_FAILURE_WINDOW_S=300`, `LOGIN_LOCKOUT_S=900`) unless a test overrides them; controlled monotonic clock
**Trigger**: Repeated failed `POST /auth/login` or failed `POST /auth/change-password` (FR-10, AC-5)

Limiter semantics (binding, OQ-8): per key a SLIDING window implemented as a `deque(maxlen=threshold)` of failure timestamps. A key is locked when the deque is full and `now - dq[0] < W` (`W = LOGIN_FAILURE_WINDOW_S`). At the start of a lockout the deque is cleared; refused attempts are not counted and do not extend the lock. Two trackers (username and IP) are LRU-bounded by `LOGIN_MAX_TRACKED_KEYS`.

### Primary Flow (Happy Path — username lockout)

1. Attacker sends 5 login attempts with wrong passwords for `registrar1` within 300 s; each returns `401 invalid_credentials` and adds a timestamp to the username deque and the IP deque.
2. On the 5th failure the deque is full with `now - dq[0] < 300`, so the username key is locked from that moment for 900 s, its deque is cleared, and one `login_lockout` audit entry (best effort) is written (not per refused attempt).
3. The 6th attempt, with the CORRECT password, is refused BEFORE a hash slot is taken and before any password check with `429 login_rate_limited`, header `Retry-After: <remaining seconds>` (integer, between 1 and 900) and the envelope.
4. After 900 s (controlled clock advanced) the same login with the correct password succeeds with `200`; the username counter is reset by the success.

**Postconditions**: The IP counter is not reset by the success; other usernames and other IPs were never affected; no password hashing was performed for refused attempts.

### Alternative Flows

- **UC-AC-6-A1: IP lockout** — 20 failures within 300 s from one transport IP across 20 different usernames locks that IP for 900 s; further logins from it for ANY username (including a valid one) return `429`; a second IP is unaffected.
- **UC-AC-6-A2: Non-existent username counted** — five failures for `ghost-user` (no such account) produce the same lockout and the same `429` as for a real account; the limiter does not reveal which usernames exist.
- **UC-AC-6-A3: Success resets username counter only** — 4 failures, then a success for `registrar1`: its deque is empty (next failure counts 1) while the IP deque keeps its entries.
- **UC-AC-6-A4: Failed change-password counts** — a wrong `current_password` on `POST /auth/change-password` returns `403 invalid_current_password`, increments the failure trackers for the SESSION's username and the IP (FR-12), and is audited as `login_failure` with `error_code=invalid_current_password`; reaching the threshold locks, and a locked key gets `429 login_rate_limited` on change-password too, before the current password is verified (OQ-8).
- **UC-AC-6-A5: Lockout expiry by time** — at `lockout_start + LOGIN_LOCKOUT_S` (boundary tested at -1 s and +0 s) the key unlocks without operator action; the correct password logs in; counting starts from an empty deque.
- **UC-AC-6-A6: Operator CLI during a lockout** — the CLI is unaffected; CLI `reset-password` does not clear the in-memory lockout of the node process (only expiry or restart does; documented, OQ-8).
- **UC-AC-6-A7: Pattern-violating usernames share one bucket** — usernames that fail the FR-5 pattern (200 characters, spaces, U+212A, trailing newline) all count against the single `"<invalid>"` bucket and take the dummy-hash path; five such failures lock that bucket for all pattern-violating usernames, never for a valid username; memory stays bounded because the raw string is never used as a key.
- **UC-AC-6-A8: Lock checked before and after the hash slot** — a request that passed the first check but waited for a slot is re-checked after obtaining it; if the key got locked meanwhile it returns `429` without verifying; the number of passwords verified beyond the threshold is at most `LOGIN_MAX_CONCURRENT_HASHES`.

### Error Flows

- **UC-AC-6-E1: Retry-After accuracy** — `Retry-After` decreases as time passes and is never `0` or negative while the lock is active; the header is present on every `429` of this code. When both the username and the IP are locked, the single `429` carries the larger remaining time.
- **UC-AC-6-E2: Locked username and correct password** — refused with `429`, never `200` (the correct password does not unlock early).
- **UC-AC-6-E3: Sliding-window boundaries** — failures at t = 0, 100, 200, 250, 299 s lock at 299 (`299 - 0 < 300`); failures at t = 0, 100, 200, 250, 300 s do NOT lock (`300 - 0` is not `< 300`), and one more failure at t = 301 s then locks (`301 - 100 < 300`). Four failures, advance 301 s, one failure: no lockout (OQ-8).
- **UC-AC-6-E4: Refused attempts do not extend the lock** — hammering during the lockout does not postpone its end and does not enter any deque.
- **UC-AC-6-E5: What is not counted** — `413`, `422` (including a duplicate-key body), `503 login_busy`, `503 auth_store_unavailable` and `429` refusals do not enter the failure deques. A lone-surrogate password and a pattern-violating username (both `401`) DO count.
- **UC-AC-6-E6: No audit growth from refusals** — a `429` writes no `login_failure` and no new `login_lockout`; growth of `login_failure` is bounded by the per-IP and per-username lockouts; IP rotation bypasses it (accepted limitation L7, OQ-18).

### Edge Cases

- **UC-AC-6-EC1**: LRU bound — 10,000 distinct usernames plus 1 (and at `LOGIN_MAX_TRACKED_KEYS` lowered to 100 in a test) never grow the tracker beyond the limit; the oldest key is evicted; eviction of a locked key unlocks it (accepted trade-off, documented).
- **UC-AC-6-EC2**: Counters and lockouts are in memory only: after a node restart a locked username can try again (L3). Sessions and the limiter live in one process (`--workers 1` invariant, UC-AC-24).
- **UC-AC-6-EC3**: `X-Forwarded-For` / `X-Real-IP` / `Forwarded` headers are ignored; an attacker cannot evade or frame another IP by setting them, because the node runs with `--no-proxy-headers` (UC-AC-25; same rule as Epic 6 FR-5(e)).
- **UC-AC-6-EC4**: Denial-of-login (L2): an attacker who knows `registrar1` locks it for 15 minutes; a different IP sees the same `429` for that username; the operator CLI and all public verification continue to work.
- **UC-AC-6-EC5**: Concurrent failures: 5 simultaneous wrong-password logins for one username result in at most one `login_lockout` entry and a consistent state (no double count, no lost count).
- **UC-AC-6-EC6**: Threshold of `1` (`LOGIN_MAX_FAILURES_PER_USERNAME=1`): the first failure locks (a deque of length 1 is full).
- **UC-AC-6-EC7**: Usernames differing only in case count against the same key (`Registrar1`/`registrar1`); the key is the lower-cased matched username.
- **UC-AC-6-EC8**: Interaction with the Epic 6 per-IP request limiter (when delivered): either limiter may answer first with `429`; the login limiter is independent; ordering tests are deferred to Epic 6 (OQ-1).
- **UC-AC-6-EC9**: When both IP and username are locked the single `429` is returned with `Retry-After = max(remaining)` (OQ-8).
- **UC-AC-6-EC10**: Behind docker's userland proxy (compose) all host clients appear with the bridge-gateway IP, so the per-IP lockout is effectively global there (acceptable for the loopback demo; documented in UC-AC-25-A1). A TLS reverse proxy and a `TRUSTED_PROXIES` setting are an Epic 6 obligation (OQ-16).
- **UC-AC-6-EC11**: After a lockout starts and the deque is cleared, five further failures made right after expiry lock again; one failure just before expiry (refused) was never counted.

### Data Requirements

- **Input**: repeated login or change-password attempts.
- **Output**: `401` ... then `429` + `Retry-After`.
- **Side Effects**: in-memory deques; one `login_lockout` audit entry per lockout start (best effort); `login_failure` audit entries (best effort) for the failures that preceded it.

---

## UC-AC-7: Session Lifecycle (absolute expiry, max sessions, persistence, revocation)

**Actor**: Issuer staff member or operator (session holder); node operator (revoking via CLI); node process (restart)
**Preconditions**: A session exists
**Trigger**: Any authenticated request; time passing; disable/reset/change-password; node restart (FR-11, AC-7)

### Primary Flow (Happy Path — absolute expiry)

1. Client logs in at `t0` (controlled clock); `expires_at = t0 + SESSION_TTL_S x 1000` (ms).
2. Client calls `GET /auth/me` at `t0 + TTL - 1 s` and repeatedly in between; each call returns `200` and the SAME `expires_at` (usage never extends it).
3. At `t0 + TTL` (and later) the same token returns `401 unauthenticated` with `WWW-Authenticate: Bearer` on `GET /auth/me`, `POST /documents`, `POST /auth/logout`.

**Postconditions**: The expired session is purged at the next login or boot.

### Alternative Flows

- **UC-AC-7-A1: Expiry boundary** — a request exactly at `expires_at` is `401` (`now < expires_at` fails); at `expires_at - 1 ms` it is `200`.
- **UC-AC-7-A2: Node restart keeps unexpired sessions** — login, restart the node process, the same token still works until `expires_at`; an expired one does not (AC-7). A corrupt `sessions.json` instead yields an empty session set (UC-AC-4-E6).
- **UC-AC-7-A3: Cross-process revocation by CLI** — the node is running; the operator runs `disable` or `reset-password`; the very next authenticated request with an old token returns `401` without a node restart (the changed `(st_ino, st_mtime_ns, st_size)` triggers a re-read under `auth.lock`; `sessions_valid_after` is `now_ms + 1`).
- **UC-AC-7-A4: Max sessions per account** — with `MAX_SESSIONS_PER_ACCOUNT=5`, six logins: the first token returns `401`, tokens 2-6 return `200`; another account's sessions are unaffected.
- **UC-AC-7-A5: Revocation by change-password** — see UC-AC-9; all sessions including the current one die.
- **UC-AC-7-A6: Revocation by HTTP operator disable/reset** — see UC-AC-12; effect at the next request of the target's token.
- **UC-AC-7-A7: Re-enable does not resurrect sessions** — disable, enable: the old token is still `401`; a new login is needed.
- **UC-AC-7-A8: New login after revocation works** — a login made after `sessions_valid_after` gives a session with `created_at >= sessions_valid_after` that is valid.
- **UC-AC-7-A9: 401 versus 503 for the same token** — with the store available an invalid token is `401`; with the account store unavailable a syntactically valid token is `503 auth_store_unavailable` (never `401`, never `200`), and a grammar-invalid or missing header stays `401` (auth-degraded matrix, UC-AC-20).

### Error Flows

- **UC-AC-7-E1: Unknown token** — a random 43-character token returns `401 unauthenticated`, the same body and header as an expired or revoked token (one message for all cases, FR-13).
- **UC-AC-7-E2: Session of a disabled account** — `401 unauthenticated`, not `403`.
- **UC-AC-7-E3: Session of an account removed from the store** (record deleted by a host attacker or manual edit) — `401 unauthenticated`.
- **UC-AC-7-E4: `sessions.json` persisted-write failure on login** — `503 auth_store_unavailable` (UC-AC-5-E8).
- **UC-AC-7-E5: Token presented in a query string or body** — ignored, request treated as having no credential: `401`.
- **UC-AC-7-E6: Header grammar violations** — wrong scheme, two spaces, trailing whitespace, token of 42 or 44 characters, characters outside `[A-Za-z0-9_-]`, two `Authorization` headers: `401` without touching the store (UC-AC-8-E3).

### Edge Cases

- **UC-AC-7-EC1**: Only `SHA-256(token)` is stored: grepping `sessions.json` for the raw token finds nothing; copying a `token_hash` value into the `Authorization` header does NOT authenticate (the server hashes the presented value again).
- **UC-AC-7-EC2**: `SESSION_TTL_S` bounds 60 and 86400 accepted, 59 and 86401 rejected at boot (UC-AC-18).
- **UC-AC-7-EC3**: Revocation sets `sessions_valid_after = now_ms + 1`, so a session created in the same millisecond as the revocation (or before it) has `created_at < sessions_valid_after` and is invalid; a session created at or after `now_ms + 1` is valid (OQ-11). A login that completes within the very same millisecond as a revocation therefore gets an already invalid token (practically unreachable because of Argon2id latency; testable with a controlled clock).
- **UC-AC-7-EC4**: System clock stepped back after a revocation: sessions created after the step have `created_at < sessions_valid_after` and are invalid until the clock passes it; sessions with `expires_at` in the future stay valid longer than TTL when the clock moves back. This is a documented limitation; the wall clock is injectable in tests (OQ-11).
- **UC-AC-7-EC5**: `accounts.json` replaced by `os.replace` with an IDENTICAL size and a restored identical `mtime_ns` but different content IS detected, because the change key includes `st_ino` (a new inode/file id per replace); a test restores size and mtime and asserts the reload (OQ-10, UC-AC-24-A2).
- **UC-AC-7-EC6**: Concurrent requests at the expiry instant all see a consistent decision (no request is `200` after another saw `401` for the same token with a monotonic clock).
- **UC-AC-7-EC7**: Two concurrent logins that both exceed the session cap leave exactly `MAX_SESSIONS_PER_ACCOUNT` active sessions (no over-count).
- **UC-AC-7-EC8**: Many accounts each with 5 sessions: the in-memory index and `sessions.json` size remain bounded by accounts x cap; expired entries are purged on each login.
- **UC-AC-7-EC9**: `sessions.json` write on logout/revocation fails: the in-memory revocation ALWAYS applies, and the request returns `503 auth_store_unavailable`; after a restart the revoked session may resurrect until its TTL (documented limitation, OQ-12).
- **UC-AC-7-EC10**: A corrupt `sessions.json` at boot: all previously issued tokens return `401`; users log in again (UC-AC-4-E6).

### Data Requirements

- **Input**: Bearer token; clock; account changes.
- **Output**: `200`, `401 unauthenticated` + `WWW-Authenticate: Bearer`, or `503 auth_store_unavailable`.
- **Side Effects**: `sessions.json` rewritten on login/logout/purge; no write on mere use.

---

## UC-AC-8: Logout and Who-Am-I (`POST /auth/logout`, `GET /auth/me`)

**Actor**: Issuer staff member or operator
**Preconditions**: A valid session (also one with `must_change_password=true`)
**Trigger**: `POST /auth/logout` or `GET /auth/me` with `Authorization: Bearer <token>` (FR-12, AC-7, AC-17)

### Primary Flow (Happy Path)

1. Client calls `GET /auth/me`; node answers `200` `{"account_id", "username", "role", "must_change_password", "expires_at"}`; no password hash, no token echoed.
2. Client calls `POST /auth/logout` with no body (the route declares no body parameter; any body that fits the 4 KiB cap is ignored and never parsed); node revokes exactly that session in memory, persists `sessions.json`, appends a `logout` audit entry (best effort), answers `204` (no body).
3. The same token on any endpoint now returns `401 unauthenticated`.

**Postconditions**: Other sessions of the same account stay valid.

### Alternative Flows

- **UC-AC-8-A1: Session with `must_change_password=true`** — both endpoints are allowed (UC-AC-9).
- **UC-AC-8-A2: Operator session** — same behaviour; `role="operator"` in `/auth/me`.
- **UC-AC-8-A3: SPA state restore** — a page reload calls `/auth/me` with the stored token; `200` restores state, `401` returns the user to login (AC-17).
- **UC-AC-8-A4: Logout from one of several sessions** — only that token dies; the other four keep working.
- **UC-AC-8-A5: Logout with the audit unavailable** — the `logout` entry is best effort: the response is still `204`, the failure is logged at ERROR (UC-AC-23-E5).

### Error Flows

- **UC-AC-8-E1: Repeated logout** — the second call with the same token returns `401 unauthenticated` (not `204`).
- **UC-AC-8-E2: Invalid, expired, revoked or missing token** — `401 unauthenticated` + `WWW-Authenticate: Bearer` on both endpoints; no audit entry is written for the `401` (FR-15); the occurrence is only counted for the rate-limited WARNING (EC4).
- **UC-AC-8-E3: Malformed `Authorization` header (grammar fixed)** — the scheme is case-insensitive, so `bearer <token>` and `BEARER <token>` are ACCEPTED (`200`/`204`); the following are `401`: `Bearer` with no token, `Bearer` (trailing space only), `Basic xxx`, `Bearer  <token>` (two spaces), `Bearer <token>` (trailing whitespace), a token that is not exactly 43 characters from `[A-Za-z0-9_-]`, a token containing a newline, and two `Authorization` headers (even if both are valid). No `500`.
- **UC-AC-8-E4: Store unavailable** — a syntactically valid Bearer while the account store is unavailable gets `503 auth_store_unavailable` (`Retry-After: 5`), not `401`; a missing or malformed header stays `401`.
- **UC-AC-8-E5: Logout persistence failure** — `sessions.json` cannot be written after the in-memory revocation: `503 auth_store_unavailable` is returned, but the token is already dead in memory (`GET /auth/me` then returns `401`); after a node restart the session may reappear until its TTL (documented, OQ-12).
- **UC-AC-8-E6: Oversized body** — `POST /auth/logout` with a body above 4 KiB is `413 payload_too_large` even without a token (size is checked before authentication).

### Edge Cases

- **UC-AC-8-EC1**: `GET /auth/me` returns the CURRENT state: after the CLI sets `must_change_password` via `reset-password`, the old session is revoked, so `/auth/me` is `401`, not a stale flag.
- **UC-AC-8-EC2**: `POST /auth/logout` with an unexpected body (up to 4 KiB, even malformed JSON or duplicate keys) is ignored; above 4 KiB `413`.
- **UC-AC-8-EC3**: `GET /auth/me` response never contains `password_hash`, `sessions_valid_after`, token or token hash.
- **UC-AC-8-EC4**: A flood of invalid-token requests against `/auth/me` and the other protected endpoints adds no audit entries; they are counted and reported as ONE rate-limited WARNING line per 60 s carrying the counter, not one log line per request; the line contains no token or header value.
- **UC-AC-8-EC5**: Logout during a persisted-store failure: see E5 and UC-AC-7-EC9.
- **UC-AC-8-EC6**: `GET /auth/me` while only the audit is unavailable works (`200`); `POST /auth/logout` works (`204`).

### Data Requirements

- **Input**: Bearer token.
- **Output**: `200` JSON / `204`.
- **Side Effects**: logout revokes one session and writes one `logout` audit entry (best effort).

---

## UC-AC-9: Change Password and Forced Password Change

**Actor**: Issuer staff member or operator
**Preconditions**: Valid session (the account may have `must_change_password=true`)
**Trigger**: `POST /auth/change-password` with `{"current_password", "new_password"}` (FR-12, FR-5, FR-11, AC-8)

### Primary Flow (Happy Path)

1. A new issuer account (created by the operator, `must_change_password=true`) logs in and receives a token (UC-AC-5-A2).
2. The session may call only `GET /auth/me`, `POST /auth/change-password` and `POST /auth/logout`; every other protected endpoint (`POST /documents`, all `/admin/*`) returns `403 password_change_required` (with a best-effort `authz_denied` entry).
3. Client posts `{"current_password": "<initial>", "new_password": "<new>"}` (body at most 4 KiB). The route declares no body parameter: the auth dependency runs first, then the handler parses the raw body with `parse_strict`.
4. Node (under `auth.lock`, fresh read) checks the lockout, obtains a hash slot, verifies the current password (Argon2id off the loop), validates the new one (12-128 code points, differs from the username AND from the current password), stores the new Argon2id hash, sets `must_change_password=false`, `sessions_valid_after=now_ms+1`, `updated_at=now`, appends `password_changed` in the same critical section (UC-AC-23), then revokes ALL sessions of the account including the presented one, and answers `204`.
5. The old token now returns `401`; the user logs in again with the new password and receives `must_change_password=false`; `POST /documents` is now allowed for an issuer.

**Postconditions**: Old password no longer works; all previous sessions dead; flag cleared.

### Alternative Flows

- **UC-AC-9-A1: Voluntary change** — an account with `must_change_password=false` changes its password the same way; revocation still applies to all sessions.
- **UC-AC-9-A2: Operator changes own password** — same flow; operators can also be forced via `--require-password-change` or CLI `reset-password`.
- **UC-AC-9-A3: Change while holding several sessions** — all of them (other devices) die.
- **UC-AC-9-A4: Logout allowed during forced change** — the user may abandon with `POST /auth/logout`.

### Error Flows

- **UC-AC-9-E1: Wrong `current_password`** — `403 invalid_current_password` (deliberately not `401`, so the SPA does not treat it as session expiry); counted as a failure for UC-AC-6 (session username + IP); the session stays valid; no state change; a `login_failure` entry with `error_code=invalid_current_password` is written (best effort; OQ-8).
- **UC-AC-9-E2: Weak new password** — shorter than 12, longer than 128 code points, equal to the username: `422 validation_error`; the response does not echo either password; hash and sessions unchanged; not counted as a failure.
- **UC-AC-9-E3: Locked key** — `429 login_rate_limited` + `Retry-After` (UC-AC-6-A4), before the current password is verified.
- **UC-AC-9-E4: No/invalid token** — `401 unauthenticated`; an invalid body with no token is `401`, not `422` (authentication before body parsing).
- **UC-AC-9-E5: Body above 4 KiB, or unknown/duplicate/missing fields, or non-JSON content type** — `413` / `422` (a duplicate-key body with a valid session is `422`).
- **UC-AC-9-E6: Store not writable** — `503 auth_store_unavailable`; password unchanged.
- **UC-AC-9-E7: Forced-change session calling `POST /documents`** — `403 password_change_required` (not `403 forbidden`, not `401`); for an operator-role session with the flag the same code appears before the role check (FR-13 order).
- **UC-AC-9-E8: Forced-change session calling `/admin/*` or `GET /admin/audit`** — `403 password_change_required`.
- **UC-AC-9-E9: Audit append of `password_changed` fails** — the previous `accounts.json` bytes are restored under the same lock, the answer is `503 audit_unavailable` (`Retry-After: 5`), the password is unchanged, `must_change_password` is unchanged and NO session is revoked (UC-AC-23-E1).
- **UC-AC-9-E10: New password equals the current password** — `422 validation_error`, checked after the current password was verified successfully; nothing changes and the attempt is not counted as a lockout failure (OQ-9). A new password differing only in case or by one character is accepted.
- **UC-AC-9-E11: Lone surrogate in either password field** — `422 validation_error`, no echo, no state change (OQ-6).
- **UC-AC-9-E12: Hash slot not obtained in 2 s** — `503 login_busy` with `Retry-After: 1`; nothing counted.

### Edge Cases

- **UC-AC-9-EC1**: New password differing from the current only by case or one trailing character is accepted (the equality check is exact, byte-for-byte after JSON decoding).
- **UC-AC-9-EC2**: Two concurrent change-password calls with the same token: serialised under `auth.lock` with a fresh read; one `204`, the other `401` (session already revoked) or `403 invalid_current_password` (current changed); never two successful different final passwords.
- **UC-AC-9-EC3**: Change racing with an in-flight `POST /documents` using the old token: the issuance either completes entirely (and is audited) or is refused at authentication; no half state.
- **UC-AC-9-EC4**: `must_change_password` set by CLI `reset-password` while the user has a live session: that session is revoked at the same time; the user must log in with the new password and then change it.
- **UC-AC-9-EC5**: Two 128-code-point non-BMP passwords (each escaped as `\uXXXX\uXXXX`, about 3.1 KiB in total with the field names) fit into the 4 KiB `/auth/*` body limit and are accepted (OQ-6); a body of exactly 4096 bytes is processed, 4097 is `413`.
- **UC-AC-9-EC6**: After the change the old password logs in with `401`; the new one with `200`; the audit shows `password_changed` with `account_id`, `username`, `role`, `source_ip`.
- **UC-AC-9-EC7**: The in-memory session purge of the account happens only after the audit append succeeded; on rollback the sessions stay usable (E9).

### Data Requirements

- **Input**: `{current_password, new_password}`.
- **Output**: `204` or error envelope.
- **Side Effects**: new hash, flag cleared, `sessions_valid_after`, all sessions revoked, `password_changed` audit entry (atomic with the state change).

---

## UC-AC-10: Issue a Document as an Authenticated Issuer (`POST /documents` authorization)

**Actor**: Issuer staff member; Operator (negative); Anonymous client (negative)
**Preconditions**: Node ready (Epic 3 readiness); an `issuer` account with a valid session and `must_change_password=false`; hash of the document computed client-side
**Trigger**: `POST /documents` with `Authorization: Bearer <token>` and `{hash, metadata}` (FR-13, FR-15, FR-16, AC-6, AC-10)

### Primary Flow (Happy Path)

1. Request body size is within the existing Epic 3 cap (check 1).
2. Epic 6 per-IP limiter (when delivered) lets the request through (check 2).
3. Node validates the session from the `Authorization: Bearer` header (check 3); the account is an active `issuer`; the session is valid.
4. `must_change_password` is `false` (check 4); the role is `issuer` (check 5).
5. Node parses the body with the shared strict parser (`parse_strict`, duplicate keys rejected) and runs `validate_metadata_size`; all `422` conditions are decided here (check 6a).
6. Node appends and fsyncs `issue_requested` (UC-AC-11) OUTSIDE `submission_lock`.
7. Node runs the Epic 3 readiness checks (accepting, chain valid, primary known), then inside `submission_lock` (no `await` inside the critical section): duplicate check, mempool-full check, signing with the institution's `IssuerKeyPair`, queueing; under PBFT at a non-primary it forwards the signed record with `forward_record` after the lock.
8. In a `try/finally`, node appends `issue_result` (records every `ApiError` and the success) outside `submission_lock`, then answers with the Epic 3 accepted/queued acknowledgment, byte-identical in shape to its pre-Epic-3b form.

**Postconditions**: The record is queued/forwarded and finalized by consensus as before; `record.issuer_id` is the institution's issuer; no account data in the record (UC-AC-16).

### Alternative Flows

- **UC-AC-10-A1: PBFT, request arrives at a non-primary** — the node authenticates the human, signs the record server-side, and `forward_record`s the already signed record to the primary; the primary sees no account; the block finalizes on all 4 nodes; the audit entries live on the node that received the HTTP request (FR-14, AC-9).
- **UC-AC-10-A2: PoW** — the node queues the record in its own mempool and mines it; same authorization.
- **UC-AC-10-A3: Operator token used elsewhere** — an operator may use `/admin/*` but not this endpoint (UC-AC-10-E6).
- **UC-AC-10-A4: Same account on two nodes** — an account of institution A is meaningless on node B: the token and username of A return `401 unauthenticated` / `401 invalid_credentials` on B (no replication).
- **UC-AC-10-A5: Readiness and registry outcomes are audited as pairs** — `503 not_ready`/`chain_invalid`/`no_primary`, `409 duplicate_hash`, `503 mempool_full`, `403 unregistered_issuer`, `503 not_primary` and view-change `503` after a valid body each produce `issue_requested` then `issue_result` (UC-AC-11-A1).

### Error Flows (evaluated in this order, first failure wins)

- **UC-AC-10-E1: Body too large (check 1)** — `413 payload_too_large`, even with a missing or invalid token (size is checked first); no audit entry.
- **UC-AC-10-E2: Per-IP limit (check 2, when Epic 6 is delivered)** — `429` from the Epic 6 limiter before any credential check; skipped as "not applicable" until that epic ships (OQ-1; ordering tests deferred to Epic 6).
- **UC-AC-10-E3: No credential (check 3)** — no `Authorization` header, a header violating the grammar (other scheme, empty token, wrong token length or characters, extra whitespace, two headers), unknown token hash, expired token, revoked token (logout, password change, disable, reset), token of a disabled or removed account: `401 unauthenticated` with `WWW-Authenticate: Bearer`, ONE identical message for every cause, no audit entry, counter only in the rate-limited WARNING (FR-15, AC-6).
- **UC-AC-10-E4: Authentication precedes validation** — an INVALID body (missing `hash`, bad hash pattern, oversized metadata, extra `signature` field, duplicate JSON key) with NO token returns `401`, not `422`; it reveals nothing about validation rules, duplicates or readiness; a duplicate hash with no token is `401`, not `409`; a not-ready node with no token is `401`, not `503 not_ready` (AC-6).
- **UC-AC-10-E5: Must-change session (check 4)** — valid session with `must_change_password=true` (issuer or operator): `403 password_change_required`; an `authz_denied` audit entry is written (best effort; `document_hash` null).
- **UC-AC-10-E6: Operator token (check 5)** — valid session of an `operator`: `403 forbidden`; `authz_denied` audit entry (best effort) with `account_id`, `username`, `role`, `source_ip`; `document_hash` is null because the body is not parsed before authorization (OQ-14).
- **UC-AC-10-E7: Epic 3 checks for an authenticated issuer** — `422 validation_error` (bad hash pattern, oversized metadata, `signature`/`issuer_id`/`account_id` field present, duplicate JSON key; decided BEFORE `issue_requested`, so these 422 produce no audit entry), then `503 not_ready`, `409 duplicate_hash`, `503 mempool_full`, `403 unregistered_issuer` from a primary, `503 not_primary`, `503` view change with `Retry-After`: status codes and bodies identical to Epic 3 FR-22 (AC-6, NFR compatibility); the post-validation ones produce a requested/result pair (UC-AC-11).
- **UC-AC-10-E8: `403` bodies and headers** — `403 forbidden` and `403 password_change_required` have no `WWW-Authenticate` header (they are authorisation, not authentication failures) and differ from `401` in code and status.
- **UC-AC-10-E9: Account store unavailable** — a syntactically valid Bearer while the account/session store is unavailable gets `503 auth_store_unavailable` with `Retry-After: 5`, even with an invalid body; a missing or malformed header stays `401` (no store needed). Nothing is signed or queued (OQ-3, UC-AC-20).
- **UC-AC-10-E10: Audit unavailable after validation** — authenticated issuer, valid body, but the `issue_requested` append fails (or the audit is degraded): `503 audit_unavailable` with `Retry-After: 5`; nothing signed, queued or forwarded (UC-AC-11-E1). An invalid body in the same situation is still `422` (validation precedes the append).
- **UC-AC-10-E11: Validation precedes readiness** — an authenticated issuer posting an invalid body to a node that is not ready gets `422` (validation is checked before readiness, because `issue_requested` follows validation and precedes readiness); a valid body on that node gets `503 not_ready` with a requested/result pair (D-1).

### Edge Cases

- **UC-AC-10-EC1**: Token in the query string (`?token=...`) or JSON body field is ignored and never logged: `401`.
- **UC-AC-10-EC2**: Token valid at the start of the request but the account disabled by the CLI in the middle of processing: the decision is made once at authentication; the in-flight request completes and is audited; the next request is `401`.
- **UC-AC-10-EC3**: Header variants per the grammar: `bearer <token>` (lower case) is valid; `Bearer` with two spaces, trailing whitespace, a token with a newline, a 42- or 44-character token are `401` (strict parsing); no `500`.
- **UC-AC-10-EC4**: Two `Authorization` headers: the request is refused `401` (ambiguity is treated as no credential).
- **UC-AC-10-EC5**: Expired token and invalid body at once: `401` (authentication first).
- **UC-AC-10-EC6**: 10,000 requests with random tokens add no audit entries and keep memory flat; they appear only as the counter in the single rate-limited WARNING line per 60 s.
- **UC-AC-10-EC7**: Latency: the added cost of authentication is a dictionary lookup and one `os.stat`; p95 overhead below 5 ms on the NFR-P2 benchmark; Argon2id is never invoked on this path (assert: no hashing call is made).
- **UC-AC-10-EC8**: Zero issuer accounts: every issuance is `401` (not `403`, not `503`).
- **UC-AC-10-EC9**: `INSECURE_DEV_MODE=true` (Epic 6) does NOT disable authentication; there is no configuration key that does (UC-AC-18-E3).
- **UC-AC-10-EC10**: Issuance with a CLI-reset account: a token created before `reset-password` is `401`; after login and the forced change it works.
- **UC-AC-10-EC11**: Appends happen strictly outside `submission_lock`: a test asserts the lock is not held while `issue_requested`/`issue_result` are appended and that no `await` occurs inside the critical section (the Epic 3 invariant is kept).
- **UC-AC-10-EC12**: `403` from an operator token with an invalid or oversized body: `403 forbidden` (authorization precedes body parsing); the body is never read.

### Data Requirements

- **Input**: Bearer token, `{hash, metadata}`.
- **Output**: Epic 3 accepted acknowledgment or the error above.
- **Side Effects**: audit entries per UC-AC-11; record queued as in Epic 3.

---

## UC-AC-11: Audit of Issuance (`issue_requested`/`issue_result` pairs, `authz_denied`, fail-closed)

**Actor**: Issuer staff member; node process; node operator (reader)
**Preconditions**: Authenticated issuer session; `audit.log` writable
**Trigger**: A `POST /documents` that passed authentication, authorization and body validation (FR-15, AC-10; AC-10 wording becomes "every request that passes authentication, authorization and body validation")

### Primary Flow (Happy Path)

1. After authentication, the role check and successful body validation (`parse_strict` and `validate_metadata_size`), the node generates a `request_id` (UUID4).
2. The node appends `issue_requested` (`account_id`, `username`, `role`, `document_hash`, `ts`, `source_ip`, `request_id`, `outcome="requested"`) as one canonical line (single `os.write` on an `O_APPEND` fd, then `fsync`) under `auth.lock`, outside `submission_lock`.
3. Only after the append succeeds does the node run the readiness checks, the `submission_lock` section (duplicate, mempool-full, sign, queue) and the forward.
4. When the outcome is known and before the response is sent, the node appends `issue_result` (in `try/finally`) with the SAME `request_id`, `document_hash`, `account_id`, `username`, `role`, `source_ip`, plus `outcome` (`accepted` | `rejected` | `error`), HTTP `status`, `error_code` (null on success).
5. The node responds to the client.

**Postconditions**: Two entries share a `request_id`; `seq` consecutive; chain valid (`audit-verify` exit `0`).

### Alternative Flows

- **UC-AC-11-A1: Every post-validation outcome is a requested/result pair** — for each of: `503 not_ready` (accepting false), `chain_invalid`, `no_primary`, `409 duplicate_hash`, `503 mempool_full`, `403 unregistered_issuer` (from a primary), `503 not_primary`, `503` view change, and the success: `issue_requested` followed by `issue_result` carrying that `status` and `error_code`. The `outcome` is `accepted` for 2xx, `rejected` for 4xx and `error` for 5xx (D-3).
- **UC-AC-11-A2: Authorization denials** — a `403 forbidden` or `403 password_change_required` writes one `authz_denied` entry (valid session, wrong role or pending change; `document_hash` null; best effort) and NO `issue_requested`; a `403 operator_account_protected` on `/admin/*` also writes `authz_denied` with `target_account_id` and `error_code` (UC-AC-12-E4).
- **UC-AC-11-A3: Forwarded record under PBFT** — `issue_result` records the mapped HTTP result of `forward_record` (UC-15 mapping), on the receiving node only; the primary writes nothing about the account.
- **UC-AC-11-A4: Operator reads the trail** — via `GET /admin/audit?account_id=<id>` (UC-AC-13) and finds both entries linked by `request_id`.
- **UC-AC-11-A5: Unexpected internal error** — an unhandled exception after `issue_requested` still produces `issue_result` with `status=500`, `outcome=error` (the `finally` block never swallows the original exception; D-4).

### Error Flows

- **UC-AC-11-E1: Audit append of `issue_requested` fails** (disk full, I/O error, lock not obtainable, torn tail, regression, injected failure) — the node does NOT sign, does NOT touch the mempool, does NOT forward; it answers `503 audit_unavailable` with `Retry-After: 5`; mempool and chain are unchanged (AC-10). A retry after recovery succeeds.
- **UC-AC-11-E2: Audit append of `issue_result` fails** — the response (success or the underlying error) is still sent; the failure is logged at ERROR; the `issue_requested` entry remains as evidence; the node keeps serving and the next append works (FR-15.2). If the failure was caused by a damaged tail, the next `issue_requested` fails closed (E5).
- **UC-AC-11-E3: Unauthenticated requests** — `401` produces NO audit entry, regardless of count (log growth by an anonymous flood is impossible); they are counted in the rate-limited WARNING (AC-10).
- **UC-AC-11-E4: Pre-validation failures** — `413`, `422` (all body validation failures including duplicate keys) and `401` produce no `issue_requested`/`issue_result`; `403` produces an `authz_denied` entry only (OQ-1: FR-15.2 wins over the broader AC-10 sentence; PRD v2.3 aligns AC-10).
- **UC-AC-11-E5: Audit tail damaged at runtime** (file replaced by garbage or a partial line left by a failed write after boot) — the next append fails closed with `503 audit_unavailable`, not a silent re-chain and no auto-repair; the ERROR names the cause and the hint `audit-verify` / `audit-repair` (OQ-5).
- **UC-AC-11-E6: Head regression** — the on-disk head `seq` is lower than the head the node remembers (tail truncated while running): the append is refused with `503 audit_unavailable` and an ERROR (UC-AC-14-E8, OQ-2).
- **UC-AC-11-E7: Authz denial audit fails** — the `authz_denied` append fails: the `403` response is unchanged, the failure is logged at ERROR (best effort).

### Edge Cases

- **UC-AC-11-EC1**: Ordering proof: with a fault-injection hook that raises in the signer, `issue_requested` is already durable (so the attempt is on record even if signing crashes); with a hook that fails the append, the signer is never called (spy on signer and mempool).
- **UC-AC-11-EC2**: Concurrent issuances by two issuers: entries interleave but `seq` has no gaps and `audit-verify` exits `0`; each request's two entries share their own `request_id`.
- **UC-AC-11-EC3**: Duplicate-hash submission by two issuers at once: one `accepted`, one `409 duplicate_hash`; both attempts have an `issue_requested`; the audit shows both pairs.
- **UC-AC-11-EC4**: `fsync` latency is bounded and reported with NFR-P2; the append happens once per entry (two per issuance).
- **UC-AC-11-EC5**: Entries never contain the password, password hash, token, token hash or `Authorization` header; `metadata` content is not copied into the audit (only `document_hash`).
- **UC-AC-11-EC6**: A client that disconnects after `issue_requested` but before the response: `issue_result` is still appended with the actual outcome.
- **UC-AC-11-EC7**: `source_ip` is the transport peer address, not any forwarded header (UC-AC-25); `request_id` is a v4 UUID, unique per attempt.
- **UC-AC-11-EC8**: A crash (kill -9) between `issue_requested` and `issue_result` leaves a request without a result: legitimate, shows the attempt; the log still verifies. A crash in the middle of an append leaves a torn tail: the node boots in audit-degraded mode and the operator runs `audit-repair` (UC-AC-22).
- **UC-AC-11-EC9**: Not attributable to a person on-chain: audit `username` stays local (UC-AC-16).
- **UC-AC-11-EC10**: Each entry is a single `os.write(canonical_line + b"\n")` on an `O_APPEND` descriptor followed by `fsync`, so concurrent appenders (node and CLI) cannot interleave partial lines (OQ-5).
- **UC-AC-11-EC11**: `issue_requested` followed by a validation-independent 503 (for example `not_ready`) leaves a result with `outcome=error` and the matching `status`; a retry creates a NEW `request_id` and a new pair.

### Data Requirements

- **Input**: authenticated request.
- **Output**: `503 audit_unavailable` on failure; otherwise the usual acknowledgment.
- **Side Effects**: up to two audit entries per issuance, or one `authz_denied` on 403; none on `401`, `413`, `422`.

---

## UC-AC-12: Operator Manages Issuer Accounts over HTTP (`/admin/accounts...`)

**Actor**: Node operator (HTTP, valid operator session)
**Preconditions**: Operator logged in, `must_change_password=false`
**Trigger**: `POST /admin/accounts`, `GET /admin/accounts`, `POST /admin/accounts/{account_id}/disable|enable|reset-password` (FR-1, FR-2, FR-4, FR-5, AC-3)

Account object (binding, OQ-15): `{account_id, username, role, status, must_change_password, created_at, updated_at, created_by}`. It never contains `password_hash` or `sessions_valid_after`.

### Primary Flow (Happy Path)

1. Operator posts `{"username": "registrar2", "password": "<initial>"}` to `POST /admin/accounts` (body at most 4 KiB).
2. Node authenticates (checks 1-4 of FR-13) then requires role `operator`; only then the handler parses the raw body with `parse_strict` (no body parameter is declared on the route) and validates fields (FR-5); it takes `auth.lock`, re-reads `accounts.json`, checks uniqueness, hashes (concurrency cap), stores an `issuer` account with `must_change_password=true`, `created_by=<operator account_id>`, and appends `account_created` in the same critical section.
3. Node answers `201` with the account object and the audit entry carries the operator as acting account (`account_id`, `username`, `role`), `cli_user=null` and the new id as `target_account_id`.
4. Operator hands the initial password to the staff member out of band; the staff member logs in, is forced to change it (UC-AC-9) and then issues (UC-AC-10).
5. Operator lists accounts with `GET /admin/accounts?limit=&offset=` -> `200` `{accounts: [...], total}` without hashes; operators are listed too, read-only.
6. Operator disables, enables or resets the password: `POST /admin/accounts/{account_id}/disable` -> `200` with the account, `status=disabled`, `sessions_valid_after=now_ms+1`, all sessions of the target die at their next request, `account_disabled` audit; `.../enable` -> `200`, `status=active`, `account_enabled`; `.../reset-password` with `{new_password}` -> `200`, new hash, `must_change_password=true`, sessions revoked, `password_reset`.

**Postconditions**: State persisted atomically under `auth.lock` together with exactly one audit entry naming the acting operator (UC-AC-23); CLI sees the same state.

### Alternative Flows

- **UC-AC-12-A1: Pagination** — `limit=1..MAX_PAGE_SIZE` (default 100) and `offset`; `total` is the full count; offset past the end returns an empty list with the same `total`.
- **UC-AC-12-A2: Case-insensitive username** — `Registrar2` (regex on the raw input, then lower-cased) is stored as `registrar2`; creating `REGISTRAR2` afterwards returns `409 username_taken`.
- **UC-AC-12-A3: Created issuer immediately usable via CLI list** — the CLI `list` shows the HTTP-created account.
- **UC-AC-12-A4: Reset password for an issuer with live sessions** — the sessions die at the next request (cross-effect with UC-AC-7).
- **UC-AC-12-A5: Idempotent disable and enable** — `disable` on a disabled account and `enable` on an active one return `200` with the unchanged account; an audit entry is written every time; disable always refreshes `sessions_valid_after` (shared code path with the CLI, OQ-9).

### Error Flows

- **UC-AC-12-E1: No/invalid token** — `401 unauthenticated` (any `/admin/*` endpoint); an invalid or oversized-within-limit body with no token is `401`, not `422`.
- **UC-AC-12-E2: Issuer token** — `403 forbidden` + `authz_denied` audit entry (best effort); the body is never parsed.
- **UC-AC-12-E3: Operator with `must_change_password=true`** — `403 password_change_required` (+ `authz_denied`).
- **UC-AC-12-E4: Target is an operator** — `POST /admin/accounts/{operator_id}/disable|enable|reset-password` -> `403 operator_account_protected`, no state change, an `authz_denied` entry with `target_account_id` and `error_code=operator_account_protected` (OQ-14); a stolen operator token therefore cannot lock real operators out nor reset their passwords (AC-3).
- **UC-AC-12-E5: `409 username_taken`** — the only place an authenticated user learns a username exists (FR-9).
- **UC-AC-12-E6: Validation `422 validation_error`** — username pattern/length, password 12-128 code points, password equals username, lone surrogate in a password, missing field, unknown field, duplicate key, wrong types, non-JSON content type. A `role` field (any value, including `operator` and `issuer`) is `422`; there is no way to create an operator over HTTP (AC-3).
- **UC-AC-12-E7: Malformed `account_id`** (not a UUID) -> `422`; unknown UUID -> `404 not_found`.
- **UC-AC-12-E8: Body above 4 KiB** -> `413 payload_too_large` (with `no-store`), before authentication.
- **UC-AC-12-E9: `limit` outside 1..`MAX_PAGE_SIZE` or non-integer `limit/offset`** -> `422` (never clamped). An OMITTED `limit` means `min(100, MAX_PAGE_SIZE)` (B-4).
- **UC-AC-12-E10: Store unwritable** -> `503 auth_store_unavailable`; no partial change.
- **UC-AC-12-E11: No public registration** — `POST /auth/register`, `POST /accounts`, `POST /admin/accounts` without credentials, and `DELETE /admin/accounts/{id}` do not create or delete anything: `404`/`405`/`401` as applicable; the OpenAPI schema lists no registration or deletion endpoint (AC-3).
- **UC-AC-12-E12: Hash slot not obtained in 2 s** — `POST /admin/accounts` and `.../reset-password` return `503 login_busy` with `Retry-After: 1`; no state change (OQ-13).
- **UC-AC-12-E13: Audit append fails** — create, disable, enable or reset: the previous `accounts.json` bytes are restored, the answer is `503 audit_unavailable` (`Retry-After: 5`), the target is unchanged and its sessions stay valid (UC-AC-23-E1).
- **UC-AC-12-E14: Account store unavailable** — a valid operator token with the store unavailable gets `503 auth_store_unavailable` (`Retry-After: 5`).

### Edge Cases

- **UC-AC-12-EC1**: Initial password policy is checked on the operator's input; the operator knows the password (documented trade-off: HTTP-created accounts always force a change on first login).
- **UC-AC-12-EC2**: See A5: disable and enable are idempotent `200`.
- **UC-AC-12-EC3**: Two operators create the same username simultaneously: each does a fresh read under `auth.lock`; one `201`, one `409`; one record.
- **UC-AC-12-EC4**: `GET /admin/accounts` includes operator accounts in the list (shown with `role="operator"`, never a hash, read-only, OQ-15).
- **UC-AC-12-EC5**: `username_taken` also for a username that equals an existing operator's.
- **UC-AC-12-EC6**: Operator disables the issuer who is mid-issuance: UC-AC-10-EC2 applies.
- **UC-AC-12-EC7**: Argon2id on create/reset shares the concurrency cap with login and change-password; a saturated cap answers `503 login_busy` (see E12; the code is now listed for every hashing endpoint, OQ-13).
- **UC-AC-12-EC8**: An operator disabling an issuer by UUID in different letter case: UUID path parameters are parsed case-insensitively or rejected consistently (no `500`).
- **UC-AC-12-EC9**: No operator administration screen exists in the SPA (non-goal); `/admin/*` responses carry `Cache-Control: no-store` and CORS allows only `GET`/`POST`.
- **UC-AC-12-EC10**: An operator cannot disable or reset THEIR OWN account over HTTP (the target is an operator): `403 operator_account_protected`.
- **UC-AC-12-EC11**: HTTP-originated audit events use the same event names as CLI events with the acting operator's `account_id`/`username`/`role` and `cli_user=null`; the CLI events have the inverse null pattern.

### Data Requirements

- **Input**: JSON bodies (at most 4 KiB), path UUID, pagination query.
- **Output**: account objects (shape above), lists with `total`.
- **Side Effects**: `accounts.json` update; audit entries `account_created`/`account_disabled`/`account_enabled`/`password_reset`; session revocation via `sessions_valid_after`.

---

## UC-AC-13: Operator Reads the Audit Log (`GET /admin/audit`)

**Actor**: Node operator
**Preconditions**: Operator session, `must_change_password=false`; audit has entries
**Trigger**: `GET /admin/audit?limit=&offset=&event=&account_id=` (FR-15.5, AC-11)

### Primary Flow (Happy Path)

1. Operator calls `GET /admin/audit?limit=50` (the default `limit` is 50 when omitted; the maximum is `MAX_PAGE_SIZE`).
2. Node authenticates, requires `operator`, validates the query.
3. Node streams the file in a worker thread keeping only a `deque(maxlen=offset+limit)` window, so memory is bounded by the page, not by the file, and answers `200` `{"entries": [...], "total": N}` with entries NEWEST FIRST (descending `seq`), each with the full schema (`seq`, `ts`, `event`, `request_id`, `account_id`, `username`, `role`, `cli_user`, `target_account_id`, `document_hash`, `outcome`, `status`, `error_code`, `source_ip`, `prev_hash`, `entry_hash`); no secret fields exist in any entry.

**Postconditions**: Read-only; no audit entry is written for the read itself.

### Alternative Flows

- **UC-AC-13-A1: Filter by `event`** — `event=issue_requested` returns only that event; `total` counts only matching entries.
- **UC-AC-13-A2: Filter by `account_id`** — matches entries where the account is the ACTING account OR the `target_account_id` (OQ-15); `total` counts the matching entries.
- **UC-AC-13-A3: Pagination** — `offset` moves through older entries; the last page is shorter; offset beyond `total` yields `entries: []`.
- **UC-AC-13-A4: Reconstruct an issuance** — filter by `account_id`, group by `request_id`, find `issue_requested` + `issue_result`.
- **UC-AC-13-A5: Verify chain externally** — an operator copies the file and runs `audit-verify` (UC-AC-3).
- **UC-AC-13-A6: Combined filters** — `event` and `account_id` together are ANDed; `total` reflects the combination.

### Error Flows

- **UC-AC-13-E1: Issuer token** — `403 forbidden` (+ `authz_denied` entry, best effort).
- **UC-AC-13-E2: No/invalid token** — `401 unauthenticated`.
- **UC-AC-13-E3: Unknown `event` value** — `422 validation_error` listing nothing sensitive; the known names include `audit_tail_repaired`.
- **UC-AC-13-E4: `account_id` not a UUID** — `422`.
- **UC-AC-13-E5: `limit` 0, negative, above `MAX_PAGE_SIZE` (rejected, not clamped), or non-integer; negative or non-integer `offset`** — `422`. An OMITTED `limit` means `min(50, MAX_PAGE_SIZE)` (B-4).
- **UC-AC-13-E6: Operator with `must_change_password=true`** — `403 password_change_required`.
- **UC-AC-13-E7: Audit file unreadable or damaged at runtime** — `503 audit_unavailable` with `Retry-After: 5` (OQ-3); the same answer while the audit is degraded by a torn tail or regression.
- **UC-AC-13-E8: Account store unavailable** — a valid operator token cannot be validated: `503 auth_store_unavailable`.

### Edge Cases

- **UC-AC-13-EC1**: Empty log -> `200` `{"entries": [], "total": 0}`.
- **UC-AC-13-EC2**: Large log (100k entries) with `limit=1` is answered by streaming in a thread without loading the whole file into memory and without blocking the event loop (a concurrent `GET /node/info` stays responsive).
- **UC-AC-13-EC3**: New entries appended between two page requests shift `offset` (newest-first paging is not snapshot-stable); documented behaviour, not an error.
- **UC-AC-13-EC4**: `total` with filters counts matching entries only; `limit` default when omitted is 50.
- **UC-AC-13-EC5**: A `login_failure` entry whose submitted username did not match the pattern shows `username: null`.
- **UC-AC-13-EC6**: `login_lockout` appears once per lockout, never once per refused attempt.
- **UC-AC-13-EC7**: Entry fields contain no password, hash, token or Authorization header (grep over the response).
- **UC-AC-13-EC8**: A very large `offset` (for example 10^9) returns `entries: []` quickly with bounded memory (the window never exceeds the number of entries actually read).
- **UC-AC-13-EC9**: `limit` exactly `MAX_PAGE_SIZE` is accepted, `MAX_PAGE_SIZE + 1` is `422`.
- **UC-AC-13-EC10**: An `audit_tail_repaired` entry (UC-AC-22) is returned like any other entry.

### Data Requirements

- **Input**: query parameters.
- **Output**: entries newest first, `total`.
- **Side Effects**: none.

---

## UC-AC-14: Audit Log Integrity (hash chain, durability, concurrent writers)

**Actor**: Node process, node CLI process, node operator (verifier), host attacker (limit case)
**Preconditions**: Audit log with entries; node and/or CLI writing
**Trigger**: Any audit append; any boot; any `audit-verify` (FR-15, FR-17, AC-11)

### Primary Flow (Happy Path)

1. A writer (node or CLI) takes the exclusive `auth.lock`, checks that the file ends with `\n` (or is empty) and re-reads the current head (`seq`, `entry_hash`), builds the next entry with `seq = head.seq + 1` and `prev_hash = head.entry_hash`, computes `entry_hash = SHA-256(canonical(entry without entry_hash))`, writes the line `canonicalize(entry incl. entry_hash) + "\n"` with ONE `os.write` on an `O_APPEND` fd, `fsync`s, releases the lock.
2. The first entry ever written has `seq=1` and `prev_hash` = 64 zeros.
3. Node and CLI writes interleave over time; the chain stays continuous.
4. The node remembers the head `seq` it last saw; on every append under the lock the on-disk head `seq` must be greater than or equal to it (a CLI may have advanced it).

**Postconditions**: `audit-verify` exit `0`; boot verification of the last entry passes.

### Alternative Flows

- **UC-AC-14-A1: Node and CLI append at the same time** — serialised by `auth.lock`; `seq` has no gaps or duplicates; each writer re-reads the head inside the lock (lost-update safe; OQ-10).
- **UC-AC-14-A2: Restart** — the node resumes from the on-disk head, not from a cached value (CLI entries written meanwhile are included).
- **UC-AC-14-A3: Backup** — copying `audit.log` for archival keeps it verifiable; it is never broadcast, gossiped, snapshotted or written to a block (FR-15.6).

### Error Flows

- **UC-AC-14-E1: Entry edited** — detected by `audit-verify` at that line (UC-AC-3-E1); the node does not notice at runtime unless the edited line is the tail at boot (UC-AC-4-E4, degraded) or the append-time tail check trips.
- **UC-AC-14-E2: Entry deleted (middle)** — detected (UC-AC-3-E2).
- **UC-AC-14-E3: Entries reordered** — detected (UC-AC-3-E3).
- **UC-AC-14-E4: Tail damaged (last line edited or garbage)** — at boot: auth-degraded with `audit_unavailable` naming the line (UC-AC-4-E4); at runtime: the next append fails closed (UC-AC-11-E5).
- **UC-AC-14-E5: Append failure leaves a partial line** (short write on a full disk) — the writer reports the failure; there is no automatic repair or truncation by the node: the file now ends without `\n`, every later append is refused (`audit_unavailable`, ERROR with line number) until the operator runs `audit-repair` (UC-AC-22). The chain never silently continues after a fragment (OQ-5).
- **UC-AC-14-E6: Host attacker rewrites all entries consistently** — not detected (L1, L6); the test documents the limitation.
- **UC-AC-14-E7: Tail truncation / file deletion while the node is stopped** — not detected by the hash chain alone (documented limitation L6, OQ-2); `audit-verify` and boot succeed on the shorter chain.
- **UC-AC-14-E8: Head-seq regression at runtime** — the node holds head `seq = N`; the file is truncated to fewer than N entries while the node runs; at the next append (under the lock) the on-disk `seq` is lower: the append is refused with `audit_unavailable`, an ERROR announces suspected tampering, issuance and the other fail-closed events answer `503`; the node stays audit-degraded for the rest of the process lifetime (a restart re-baselines from disk, which is the documented residual of L6; D-5, OQ-2). `audit-repair` (UC-AC-22) does NOT clear this state; only a restart does (B-5).
- **UC-AC-14-E9: A complete but invalid last line (ends with `\n`)** — treated as tampering, never repaired by `audit-repair` (UC-AC-22-E1); the operator archives the file and starts a new log following the README runbook.

### Edge Cases

- **UC-AC-14-EC1**: Canonical serialization is deterministic: key order, no whitespace variants; the same entry always yields the same `entry_hash` (Epic 2 FR-4 rules); a verifier implemented independently reproduces it; the line bytes equal the canonical bytes exactly.
- **UC-AC-14-EC2**: `seq` stays an integer without gaps over 100k appends from 8 concurrent writers.
- **UC-AC-14-EC3**: Non-ASCII usernames cannot occur (ASCII only), but `cli_user` (OS user) may be non-ASCII: serialization and verification stay stable (UTF-8).
- **UC-AC-14-EC4**: Lock held by a crashed process is released by the OS on exit (no stale lock file blocks the node; `auth.lock` content is irrelevant).
- **UC-AC-14-EC5**: Disk full during append: node answers `503 audit_unavailable` for issuance (UC-AC-11-E1) and for the other fail-closed events (login success, state changes, UC-AC-23).
- **UC-AC-14-EC6**: Node never rotates or truncates the log (rotation is out of scope).
- **UC-AC-14-EC7**: Log growth bound: `401` floods write nothing; `login_failure` growth is bounded per IP and per username by the lockout, and IP rotation bypasses it (accepted limitation L7, OQ-18); refused `429` attempts are not logged.
- **UC-AC-14-EC8**: A writer that finds the file ending without `\n` does not append (no data is glued to a fragment).
- **UC-AC-14-EC9**: A CLI writer that advances the head between two node appends does not trigger the regression check (the on-disk `seq` is higher, not lower).

### Data Requirements

- **Input**: audit events.
- **Output**: append-only file; verification results.
- **Side Effects**: one `os.write` plus `fsync` per entry; no network exposure.

---

## UC-AC-15: Public and Node-to-Node Surfaces Remain Account-Free (regression)

**Actor**: Visitor / verifier; Peer node; Anonymous client
**Preconditions**: A 4-node network (n=4, f=1) with at least one finalized document
**Trigger**: Any request to a public or node-to-node surface, with and without an `Authorization` header (FR-14, NFR compatibility, AC-9)

### Primary Flow (Happy Path)

1. Without any credential, a visitor calls `GET /documents/{hash}`, `GET /chain`, `GET /node/info`, `GET /peers`, `GET /metrics/consensus` (and `GET /metrics` when delivered).
2. Each answers exactly as before Epic 3b: same statuses and response shapes (including `404 not_found` for an unknown hash and paginated `GET /chain`); never `401` or `403`.
3. The same requests with a valid issuer token, an operator token, an expired token and a garbage or duplicated `Authorization` header return the SAME status and body as without it (the header is ignored on these endpoints and the account store is not consulted).
4. Peer nodes register with `POST /peers/register`, link on `WS /ws/blocks` and the logical `WS /ws/pbft` channel exactly as before, with no human session involved.

**Postconditions**: Verification without registration or trust in the node still works (SRS 6.2): a verifier checks the Merkle proof and the signature locally.

### Alternative Flows

- **UC-AC-15-A1: PBFT end-to-end** — an issuer logged in at node2 (non-primary) issues a document; the signed record is forwarded via `forward_record` with no account information; the block finalizes identically on all 4 nodes; `GET /documents/{hash}` on node3 returns `issuer_id=issuer2`, the Merkle proof and no staff data.
- **UC-AC-15-A2: PoW end-to-end** — an issuance at node2 is mined and adopted by all four nodes.
- **UC-AC-15-A3: Account stores are independent** — an account created on node1 cannot log in on node2; stopping or corrupting node1's accounts dir does not affect node2.
- **UC-AC-15-A4: Account-store failure does not affect consensus** — with node3 in auth-degraded mode (accounts dir unreadable, corrupt or with wrong permissions), node3 still validates, syncs and takes part in PBFT, and its public GETs answer normally.

### Error Flows

- **UC-AC-15-E1: Peer endpoint presented with a human session only** — `POST /peers/register` without a valid node signature but with an `Authorization: Bearer <issuer token>` is rejected exactly as without the header (`403 registration_unauthenticated`); the session grants nothing.
- **UC-AC-15-E2: WebSocket link with only a session** — a connection without a valid node signature handshake is refused as before; a `forward_record` message cannot be authenticated by a session token.
- **UC-AC-15-E3: Node signature does not grant human access** — a node signature (or knowledge of node keys) does not authenticate `POST /documents` or `/admin/*`: `401`.

### Edge Cases

- **UC-AC-15-EC1**: Response bytes of the public endpoints are compared before/after the epic using fixtures: identical.
- **UC-AC-15-EC2**: `GET /documents/{hash}` for a document issued by account A contains no `account_id`, `username` or any staff identifier (UC-AC-16).
- **UC-AC-15-EC3**: `OPTIONS` preflight for `/auth/*`, `/admin/*`, `POST /documents` allows exactly the request headers `Authorization` and `Content-Type` (the earlier wildcard `allow_headers=["*"]` is narrowed) and only `GET`/`POST`; no `Access-Control-Allow-Credentials`; a preflight requesting any other header (for example `X-Custom`) is not granted; public endpoints and the existing CORS tests are unchanged and re-run (UC-AC-19).
- **UC-AC-15-EC4**: Existing Epic 3/5/6 tests that call `POST /documents` are updated to log in with a test issuer account; a test asserts none of them relies on an unauthenticated issuance.
- **UC-AC-15-EC5**: A lockout of the staff login never blocks verification endpoints (they do not consult the limiter).
- **UC-AC-15-EC6**: Epic 5 attacker containers hold no node keys and no accounts; their unauthenticated `POST /documents` attempts now get `401`.
- **UC-AC-15-EC7**: Public endpoints carry no `Cache-Control: no-store` that was not there before (the no-store middleware matches only the `/auth/` and `/admin/` prefixes).
- **UC-AC-15-EC8**: `WS /ws/blocks` is out of scope of the proxy-header hardening; it has the same transport-IP caveat as UC-AC-25 and is only mentioned there.

### Data Requirements

- **Input**: requests with/without `Authorization`.
- **Output**: unchanged public/peer responses.
- **Side Effects**: none from authentication on these paths.

---

## UC-AC-16: No Staff Data on the Chain (chain boundary unchanged)

**Actor**: Visitor / verifier; auditor; the thesis author (separation of authentication from authority)
**Preconditions**: A document issued by account `registrar1` and finalized
**Trigger**: Inspection of block, record, response and snapshot (FR-16, NFR privacy, AC-12)

### Primary Flow (Happy Path)

1. The issuer issues a document (UC-AC-10); the node signs with the institution `IssuerKeyPair`.
2. The finalized block and `GET /documents/{hash}` response (record, block, Merkle proof) are fetched.
3. A search over the serialized block, record, response and chain file for the `account_id`, the `username` and the string `registrar1` finds nothing.
4. The `DocumentRecord` and `Block` field allow-lists are identical to those before Epic 3b (the Epic 6 FR-8 no-PII guard passes); `metadata` contains only what the client sent (the node never writes account data into it). `blockchain_core` is unchanged and does not import `node`; the node uses only the public `blockchain_core.canonicalize` from it.

**Postconditions**: Who issued legally = the institution (on-chain signature); which staff member acted = local audit only.

### Alternative Flows

- **UC-AC-16-A1: Snapshot** — a snapshot (Epic 6 FR-14) contains the block list only: no accounts, sessions, audit or lock files.
- **UC-AC-16-A2: Peer gossip** — captured WebSocket/PBFT frames of an issuance contain no account data.
- **UC-AC-16-A3: Erasure by the institution** — the institution may anonymise `username` in its own audit data (out of scope) without touching the chain; the chain remains valid.

### Error Flows

- **UC-AC-16-E1: Client tries to inject staff data via metadata** — metadata is client-controlled by design; the node does not add or remove fields; the test asserts the node itself adds none (a client that writes its own username into metadata is the client's choice, not a node behaviour).
- **UC-AC-16-E2: Client supplies `account_id`/`username` at the top level of the issue body** — with a valid issuer token, `422 validation_error` (unknown field rejected by the strict parser, as for `signature`/`issuer_id`).

### Edge Cases

- **UC-AC-16-EC1**: Record schema test: JSON schema of `DocumentRecord` and `Block` is byte-identical to the pre-epic schema.
- **UC-AC-16-EC2**: The same document hash issued by two different accounts is impossible (duplicate hash `409`); the audit shows the second attempt but the chain shows one record.
- **UC-AC-16-EC3**: Log lines of the node contain no account data in block-related messages.

### Data Requirements

- **Input**: finalized block, responses.
- **Output**: assertion of absence.
- **Side Effects**: none.

---

## UC-AC-17: Secrets Handling, Log Hygiene and Module Boundaries

**Actor**: Node process; operator (log reader); attacker with log read access
**Preconditions**: A complete session: login, issue, change-password, logout, with log capture on
**Trigger**: Any log/audit/response emission (FR-7, FR-11, FR-17, AC-1, AC-13)

### Primary Flow (Happy Path)

1. A test performs login (success and failure), `GET /auth/me`, issuance, change-password, logout, and an operator admin action with log capture at DEBUG level.
2. It scans application logs, audit entries, `accounts.json`, `sessions.json`, error responses and exception text for: every password used, every token, every token hash, `Authorization` header values, and Argon2 encoded hash strings.
3. Only the following exist: the token in the one login response and in the client; token hashes in `sessions.json`; Argon2id encoded hashes in `accounts.json`.

**Postconditions**: No credential appears anywhere else; `/auth/*` and `/admin/*` request bodies and the `Authorization` header are never logged (redacted in request logging).

### Alternative Flows

- **UC-AC-17-A1: Hash format** — every stored `password_hash` starts with `$argon2id$` and carries `t=3`, `m=65536`, `p=4`, a 16-byte salt and a 32-byte hash, produced by `PasswordHasher.from_parameters(argon2.profiles.RFC_9106_LOW_MEMORY)` with EXPLICIT parameters (not library defaults, so a library upgrade cannot change them silently); no SHA-256/bcrypt/PBKDF2 hash exists for passwords.
- **UC-AC-17-A2: Argon2 hashes never returned** — no endpoint (including `/admin/accounts`, `/auth/me`, `/admin/audit`) returns a hash.
- **UC-AC-17-A3: Dependency** — `argon2-cffi` is the only new runtime dependency, declared as `argon2-cffi>=23.1,<26` in `pyproject.toml` (no lockfile exists in the repository); no JWT/OAuth/session package is imported; file locking uses only the standard library (`fcntl`/`msvcrt`) in node-local code, not the private lock helper of `blockchain_core`.
- **UC-AC-17-A4: Module boundaries (AST import test)** — `node.accounts` does not import `fastapi`, `starlette`, `node.api`, `node.main`, `node.context`, `node.consensus` or `node.network`; `blockchain_core` does not import `node`; the node uses only the public `blockchain_core.canonicalize`. The CLI can therefore run offline without the web stack.

### Error Flows

- **UC-AC-17-E1: Exception during hashing/IO** — error responses and logs contain a generic message; traceback text does not include the request body.
- **UC-AC-17-E2: Validation error text** — `422` messages for passwords never echo the submitted password; the `RequestValidationError` handler does not copy `input`, and custom validator messages are checked for echoes.
- **UC-AC-17-E3: Insecure file permissions on POSIX** — the CLI refuses (UC-AC-1-E8); the node degrades (UC-AC-4-E3).
- **UC-AC-17-E4: CLI argument errors never echo values** — an unknown argument such as `--password hunter2hunter2` yields a usage error that does not contain `hunter2hunter2` (overridden `error()`; `allow_abbrev=False`).
- **UC-AC-17-E5: Non-TTY without `--password-stdin`** — exit `2`, no echoing `getpass` fallback, nothing read from stdin (UC-AC-1-E10).

### Edge Cases

- **UC-AC-17-EC1**: Uvicorn access logs and framework debug output (when debug is enabled) do not print `Authorization` or bodies; the rate-limited 401 WARNING contains no header value.
- **UC-AC-17-EC2**: Metrics labels contain no usernames or tokens.
- **UC-AC-17-EC3**: Files are created with mode `0600` and the dir `0700` (POSIX); on Windows the README instructs `icacls` (documentation check, AC-18).
- **UC-AC-17-EC4**: A token accidentally present in a query string is not logged in the request line (the query is redacted or the token ignored before logging).
- **UC-AC-17-EC5**: Docker image/compose/test fixtures outside tests contain no default credentials (static scan).
- **UC-AC-17-EC6**: The audit `login_failure` for a failed change-password stores `error_code=invalid_current_password` and no password.

### Data Requirements

- **Input**: full session transcript.
- **Output**: scan result.
- **Side Effects**: none.

---

## UC-AC-18: Boot Configuration Validation (FR-18)

**Actor**: Node operator (supplying env/config)
**Preconditions**: Node start
**Trigger**: Boot with one or more of the Epic 3b variables set (FR-18, AC-14)

### Primary Flow (Happy Path)

1. Operator sets valid values (for example `SESSION_TTL_S=3600`, `MAX_SESSIONS_PER_ACCOUNT=5`, ...) or none (defaults apply: 3600, 5, 5, 20, 300, 900, 10000, 2; `ACCOUNTS_DIR` default `<parent of CHAIN_PATH>/accounts`).
2. Node boots and logs the effective values (no secrets).

**Postconditions**: Effective values drive TTL, caps, thresholds and the hash concurrency.

### Alternative Flows

- **UC-AC-18-A1: Boundary values accepted** — `SESSION_TTL_S` 60 and 86400; `MAX_SESSIONS_PER_ACCOUNT` 1 and 100; `LOGIN_MAX_FAILURES_PER_USERNAME` 1 and 1000; `LOGIN_MAX_FAILURES_PER_IP` 1 and 10000; `LOGIN_FAILURE_WINDOW_S` 10 and 86400; `LOGIN_LOCKOUT_S` 10 and 86400; `LOGIN_MAX_TRACKED_KEYS` 100; `LOGIN_MAX_CONCURRENT_HASHES` 1 and 16.
- **UC-AC-18-A2: Custom `ACCOUNTS_DIR`** — files are created/used there; the default location is used when unset.

### Error Flows

- **UC-AC-18-E1: Out-of-range or non-numeric value** — each variable with a value just outside its range (59, 86401, 0, 101, 1001, 10001, 9, 86401, 99, 0, 17) or a non-integer (`abc`, `1.5`, empty) aborts boot with `ConfigError` naming the variable; the node does not start.
- **UC-AC-18-E2: `ACCOUNTS_DIR` syntactically invalid** — `ConfigError` ONLY when the value is empty or an existing path that is not a directory (for example a regular file); a missing, non-creatable or non-writable directory is NOT a `ConfigError`: the node boots in auth-degraded mode (UC-AC-4-A5, UC-AC-4-E8, UC-AC-20).
- **UC-AC-18-E3: No bypass** — there is no environment variable, flag or config value that disables authentication on `POST /documents`: unknown variables such as `AUTH_DISABLED=true` or `INSECURE_DEV_MODE=true` leave `POST /documents` returning `401` without a token (AC-14).

### Edge Cases

- **UC-AC-18-EC1**: Password length limits (12..128 code points) and Argon2id parameters are not configurable; setting a variable named like them has no effect.
- **UC-AC-18-EC2**: `LOGIN_MAX_TRACKED_KEYS=99` fails (min 100).
- **UC-AC-18-EC3**: Whitespace-padded values (` 3600 `) are rejected or normalised consistently with the existing Epic 3 config parser (no `500`).
- **UC-AC-18-EC4**: `MAX_PAGE_SIZE` (Epic 3 variable) governs `/admin/*` pagination; it is not in the FR-18 table (OQ-15).
- **UC-AC-18-EC5**: The deployment invariant `--workers 1` (sessions and the limiter live in process memory) is documented; a second process or worker on the same accounts dir fails with `BootError` because `node.lock` is taken (UC-AC-4-E7, UC-AC-24-E1). `BootError` for a taken lock is a configuration error and is distinct from the degraded-mode store states.
- **UC-AC-18-EC6**: `AuthConfig` is a nested frozen dataclass of the node configuration; an unrelated invalid Epic 3 variable still aborts boot as before.

### Data Requirements

- **Input**: environment variables.
- **Output**: effective configuration or `ConfigError`.
- **Side Effects**: none beyond boot.

---

## UC-AC-19: Transport, Browser and Header Rules (CORS, caching, body limits)

**Actor**: Browser SPA (Epic 4); any HTTP client
**Preconditions**: Node running (loopback-bound demo until Epic 6 TLS)
**Trigger**: Requests to `/auth/*`, `/admin/*`, `POST /documents` (FR-8, FR-19, AC-16)

### Primary Flow (Happy Path)

1. The SPA origin sends a CORS preflight for `POST /auth/login` and for `POST /documents` with `Authorization`.
2. The node allows request headers `Authorization` and `Content-Type` (explicit list, no wildcard), methods `GET` and `POST` only, and does not send `Access-Control-Allow-Credentials`; cookies are not used.
3. Actual responses under the `/auth/` and `/admin/` prefixes carry `Cache-Control: no-store`.

**Postconditions**: No cookie-based CSRF surface exists.

### Alternative Flows

- **UC-AC-19-A1: Request body limits** — bodies under the `/auth/` and `/admin/` PREFIXES above 4 KiB return `413 payload_too_large`; at exactly 4096 bytes the request is processed. The middleware matched exact paths before; the prefix rule is new. The `POST /documents` exact-path limit is unchanged.
- **UC-AC-19-A2: README states the TLS limitation** — production use requires TLS 1.3 (Epic 6 FR-9); until delivered only the `127.0.0.1`-bound demo is supported (AC-18, L4).
- **UC-AC-19-A3: `no-store` on `413`** — the no-store middleware is placed OUTSIDE the body-limit middleware, so an over-limit request also carries `Cache-Control: no-store`.

### Error Flows

- **UC-AC-19-E1: Unknown or duplicate JSON keys** — `422 validation_error` on every new endpoint that reads a body (via `parse_strict`, after authentication where authentication applies; login parses directly).
- **UC-AC-19-E2: `PUT`/`DELETE`/`PATCH` on any new path** — `405`; CORS preflight does not allow them.
- **UC-AC-19-E3: `Authorization` on the login endpoint** — ignored.
- **UC-AC-19-E4: Size before authentication** — an over-limit body without any credential on `/admin/*` or `/auth/change-password` is `413`, not `401`; an in-limit invalid body without a credential is `401`, not `422` (parsing happens after authentication).

### Edge Cases

- **UC-AC-19-EC1**: `Cache-Control: no-store` also on `401/403/404/405/413/422/429/503` responses under the new prefixes.
- **UC-AC-19-EC2**: Chunked bodies without `Content-Length` are still bounded at the limit (the node stops reading above it).
- **UC-AC-19-EC3**: With `INSECURE_DEV_MODE` unset and TLS not delivered the demo is loopback-only; the check is documentary.
- **UC-AC-19-EC4**: Origin not in the allow-list gets no CORS headers (unchanged behaviour); the narrowed header list does not widen the allowed origins.
- **UC-AC-19-EC5**: Preflight asking for `X-Requested-With` or any header other than `Authorization`/`Content-Type` is not granted (the former `allow_headers=["*"]` is gone) and the existing CORS test-suite passes unchanged.
- **UC-AC-19-EC6**: A request with a body above the limit on an unknown path under `/auth/` is `413` (prefix match), not `404`.

### Data Requirements

- **Input**: HTTP headers, bodies.
- **Output**: headers and limit errors.
- **Side Effects**: none.

---

## UC-AC-20: Auth-Degraded Mode (account-store problems at boot and at runtime)

**Actor**: Node process; Visitor; Peer node; Issuer staff member
**Preconditions**: Node running with a damaged, missing, unreadable, read-only or full accounts dir, or with a damaged audit log; reached either at boot (UC-AC-4) or later at runtime
**Trigger**: Account-store or audit I/O failure (NFR availability, AC-15, auth-degraded mode)

### Primary Flow (Happy Path)

1. The accounts dir becomes unwritable, disappears, becomes corrupt, or the audit tail gets damaged; or the node boots into such a state.
2. Public reads (`GET /documents/{hash}`, `GET /chain`, `GET /node/info`, `GET /peers`, metrics), block validation, chain sync, WebSocket links and PBFT continue unaffected.
3. The node answers per the response matrix in the common conventions: `POST /auth/login` -> `503 auth_store_unavailable` (no token is issued, FR-11, `Retry-After: 5`); `POST /documents`, `/auth/me`, `/auth/logout`, `/auth/change-password` and `/admin/*` -> `401` for a missing/malformed `Authorization`, `503 auth_store_unavailable` for a syntactically valid Bearer; with only the audit unavailable, login, issuance after validation, state changes and `GET /admin/audit` -> `503 audit_unavailable` (`Retry-After: 5`).
4. The cause is logged once at ERROR with a hint (`chmod`, `audit-verify`, `audit-repair`).
5. When the cause disappears (dir restored, permissions fixed, `audit-repair` run), login and issuance recover without restarting the node, assuming the node re-evaluates the store on later requests (D-2).

**Postconditions**: Only issuance, login and admin degrade; consensus and verification never depend on the store.

### Alternative Flows

- **UC-AC-20-A1: Missing dir at boot** — the node creates it (`0700`); if that fails the node is degraded from the first request (AC-15, OQ-3).
- **UC-AC-20-A2: Read-only accounts volume** — reads work (existing sessions authenticate), writes (login, change-password, admin changes, audit) fail with the specific `503`.
- **UC-AC-20-A3: Zero active operators** — WARNING at boot only (UC-AC-4); no runtime effect.
- **UC-AC-20-A4: Audit-only degradation** — `GET /auth/me` still `200` and `POST /auth/logout` still `204` (best-effort audit); login, issuance, account state changes and `GET /admin/audit` answer `503 audit_unavailable`.
- **UC-AC-20-A5: Corrupt `sessions.json`** — NOT degraded: the node starts with an empty session set (UC-AC-4-E6).

### Error Flows

- **UC-AC-20-E1: `accounts.json` becomes corrupt at runtime** — fail closed: `503 auth_store_unavailable` for syntactically valid Bearer tokens and for login; there is no "last good" in-memory cache; the corrupt file is never treated as "no accounts" and access is never granted (OQ-3).
- **UC-AC-20-E2: Lock acquisition fails or times out** — the node waits at most 2 s for `auth.lock`, then `503 auth_store_unavailable` with `Retry-After: 2`, no partial write; the CLI waits 10 s and exits `2` (OQ-12).
- **UC-AC-20-E3: `sessions.json` write failure on login** — `503 auth_store_unavailable` (UC-AC-5-E8); on logout the in-memory revocation still applies (UC-AC-8-E5).
- **UC-AC-20-E4: Unreadable audit on `GET /admin/audit`** — `503 audit_unavailable`.
- **UC-AC-20-E5: Request that cannot be classified** — a syntactically valid Bearer plus an invalid body during degraded mode: `503` (store first), never `422`.

### Edge Cases

- **UC-AC-20-EC1**: A 4-node PBFT run with node1's accounts dir removed: issuance at node1 fails with `503 auth_store_unavailable`, issuance at node2 succeeds, all four nodes keep finalizing blocks.
- **UC-AC-20-EC2**: `GET /node/info` shows the node healthy regardless of account-store state.
- **UC-AC-20-EC3**: Insecure permissions detected at boot keep the node degraded; whether a later `chmod` fix is picked up without restart follows D-2; the CLI always refuses on insecure permissions (UC-AC-1-E8).
- **UC-AC-20-EC4**: Disk full: login `503`, issuance `503 audit_unavailable`, reads unaffected.
- **UC-AC-20-EC5**: Degraded mode never produces a `500`; a failing store call is mapped to the specific `503` code.
- **UC-AC-20-EC6**: Rehash write failure after a correct login is NOT a degradation event: login succeeds, WARNING only (UC-AC-5-EC9).

### Data Requirements

- **Input**: injected I/O failures, boot-time damage.
- **Output**: specified `503` codes; unaffected consensus.
- **Side Effects**: none beyond logged errors.

---

## UC-AC-21: Demo and Deployment Bootstrap (`docker compose --profile accounts`)

**Actor**: Node operator / thesis author preparing the 4-node demo
**Preconditions**: docker-compose network defined; each node has its own named data volume holding the chain file and the accounts dir
**Trigger**: First start sequence from the README (FR-20, FR-17)

### Primary Flow (Happy Path)

1. Operator initialises the chain (Epic 3 FR-27 `init` profile).
2. Operator runs, for each node, `docker compose --profile accounts run --rm -T accounts-node1 create --role operator --username op1 --password-stdin` (and `accounts-node2` ... `accounts-node4` for the other nodes) with the password on stdin or in an uncommitted secret file; `-T` disables the pseudo-TTY so stdin is a pipe.
3. The one-shot container writes into THAT node's own data volume only (the one holding the chain file); the four services are defined once through a YAML anchor, each mounts ONLY its own volume, runs with `network_mode: none`, and drops to uid 10001 via `setpriv`, so the files are owned by the node UID with `0700`/`0600`.
4. Operator creates issuer accounts the same way (or later over HTTP, UC-AC-12).
5. Operator starts the nodes (the node command and `docker/entrypoint.sh` use `--no-proxy-headers`, UC-AC-25); each loads only its own accounts; logins work per node.

**Postconditions**: Four independent account stores; the accounts dir is never mounted into another service; the one-shot containers have no network.

### Alternative Flows

- **UC-AC-21-A1: Accounts for a single institution** — creating accounts on node2 only leaves nodes 1, 3, 4 with zero accounts (WARNING at their boot, issuance `401`).
- **UC-AC-21-A2: Adding an institution later** — adds no cross-node coordination beyond its own accounts (a new `accounts-nodeN` service and volume).
- **UC-AC-21-A3: Other subcommands in the same service** — `docker compose --profile accounts run --rm -T accounts-node3 list`, `disable`, `reset-password --password-stdin`, `audit-verify`, `audit-repair` run against node3's volume only.

### Error Flows

- **UC-AC-21-E1: Password supplied as a build argument or committed file** — not supported: no compose/image mechanism accepts a password as an argument; static scan finds no credential in the repository, compose file or image layers (AC-13, FR-20).
- **UC-AC-21-E2: Running the profile for an unknown node** — `accounts-node9` is rejected by compose as an unknown service and creates no volume content.
- **UC-AC-21-E3: Wrong ownership/permissions on the volume** — the CLI refuses (POSIX) with the `chmod/chown` fix.
- **UC-AC-21-E4: Missing `-T` or missing `--password-stdin`** — without `--password-stdin` and without a TTY the CLI exits `2` (UC-AC-1-E10); with a pseudo-TTY allocated and no `--password-stdin` the prompt path is used.

### Edge Cases

- **UC-AC-21-EC1**: Order inversion: starting nodes before creating accounts works (zero-operator WARNING); accounts created afterwards are picked up without restart.
- **UC-AC-21-EC2**: README documents the sequence, the `icacls` note for Windows, the `--no-proxy-headers` run command, the audit-repair runbook and limitations L1-L7 (AC-18).
- **UC-AC-21-EC3**: Test fixtures create accounts with generated random passwords; none are reused outside tests.
- **UC-AC-21-EC4**: Static compose test: the four `accounts-node*` services exist, share one anchor, mount distinct volumes (each volume appears in exactly one accounts service and its node), set `network_mode: none`, and the old single `accounts` service with a node-name argument no longer exists.
- **UC-AC-21-EC5**: The node service for the same node and its accounts one-shot never run `create` concurrently with a node boot in a way that skips `auth.lock`: both go through the lock (UC-AC-24).

### Data Requirements

- **Input**: compose profile, service name, password via stdin/secret file.
- **Output**: per-node accounts in the node's volume.
- **Side Effects**: files per UC-AC-1.

---

## UC-AC-22: CLI `audit-repair` (recovery from a torn audit tail)

**Actor**: Node operator
**Preconditions**: `audit.log` ends with an incomplete fragment (no trailing `\n`), typically after a crash or a short write on a full disk; the node, if running, is in audit-degraded mode and answers `503 audit_unavailable` (UC-AC-4-E4, UC-AC-14-E5)
**Trigger**: `python -m node.accounts audit-repair` (OQ-5, new CLI subcommand)

### Primary Flow (Happy Path)

1. Operator runs `audit-verify`, which reports a damaged tail without newline and names the line (UC-AC-3-E9).
2. Operator runs `audit-repair`. CLI resolves the accounts dir (UC-AC-1-A5) and takes `auth.lock` (waits at most 10 s).
3. CLI verifies that every COMPLETE line (each ending with `\n`) forms a valid canonical chain; only the final fragment without `\n` is outside it.
4. CLI truncates exactly the incomplete fragment and `fsync`s the file and its directory.
5. CLI appends an `audit_tail_repaired` entry as a normal canonical, chained line (`seq` = last complete `seq` + 1, `prev_hash` = last complete `entry_hash`, or `seq=1` and 64 zeros when no complete line remains) with `cli_user` = OS user, `account_id`/`username`/`role`/`target_account_id`/`document_hash` null and the number of bytes removed (field name per the PRD v2.3 schema, D-7).
6. CLI prints the number of bytes removed and the new head, releases the lock and exits `0`.

**Postconditions**: `audit-verify` exits `0`; the node leaves audit-degraded mode and issuance, login and state changes work again (D-2); the removed bytes are recorded only as a count, never as content.

### Alternative Flows

- **UC-AC-22-A1: Nothing to repair** — the file is absent, empty, or ends with a complete valid last line: exit `0`, message "no repair needed", no write and no `audit_tail_repaired` entry.
- **UC-AC-22-A2: Node running** — the CLI waits for the lock like any other writer; the node leaves audit-degraded mode by itself at its next append attempt (no restart needed, D-2).
- **UC-AC-22-A3: Fragment is the whole file** — the first entry was torn: truncation yields an empty file, the repair entry is `seq=1` with 64-zero `prev_hash`.
- **UC-AC-22-A4: Run via compose** — `docker compose --profile accounts run --rm -T accounts-node2 audit-repair` repairs node2's volume only (UC-AC-21-A3).

### Error Flows

- **UC-AC-22-E1: Complete but invalid last line** — the last line ends with `\n` but fails the hash/format check: this is tampering, NOT a torn write. The CLI refuses, changes nothing, exits `1` and tells the operator to archive the file and follow the README runbook. A complete invalid line is never repaired (OQ-5).
- **UC-AC-22-E2: Chain broken before the tail** — any complete line fails verification (edit, gap, reorder): refuse, exit `1`, no change, naming the first broken line.
- **UC-AC-22-E3: Lock not obtained within 10 s** — exit `2`, no change.
- **UC-AC-22-E4: Insecure permissions on POSIX or unreadable/unwritable file** — exit `2`, no change.
- **UC-AC-22-E5: Truncation succeeded but appending the marker fails** — exit `2` with a message that the fragment was removed but the `audit_tail_repaired` entry is missing; the chain is still valid (`audit-verify` exit `0`); a second `audit-repair` finds nothing to repair (A1) and the operator records the event manually (D-8).
- **UC-AC-22-E6: Extra arguments or abbreviations** — exit `2`, no value echoed (UC-AC-1-E12).

### Edge Cases

- **UC-AC-22-EC1**: The fragment cuts a multi-byte UTF-8 character in half: the byte count is reported in bytes, the repair still works, the verifier never decodes the removed bytes.
- **UC-AC-22-EC2**: Running `audit-repair` twice is idempotent: the second run is A1 and writes nothing.
- **UC-AC-22-EC3**: A fragment that happens to parse as a complete JSON object but lacks `\n` is still removed (every valid entry ends with `\n`; D-8 notes the unacknowledged entry it represents).
- **UC-AC-22-EC4**: After repair the `audit_tail_repaired` entry appears in `GET /admin/audit` and passes `audit-verify`; `event=audit_tail_repaired` is an accepted filter value.
- **UC-AC-22-EC5**: The repair never changes any complete line (bytes before the cut are byte-identical, checked by a hash of the prefix).
- **UC-AC-22-EC6**: On Windows the command prints the permission WARNING of UC-AC-1-EC7 and otherwise behaves identically.

### Data Requirements

- **Input**: `audit.log`, optional `--accounts-dir`.
- **Output**: exit code, bytes removed, new head.
- **Side Effects**: fragment removed; one `audit_tail_repaired` entry appended.

---

## UC-AC-23: Atomic State Change with Audit (rollback) and Event Policy

**Actor**: Node operator (HTTP and CLI); issuer staff member (change-password, login); node process
**Preconditions**: Accounts dir available; audit writable (the failure scenarios inject append failures)
**Trigger**: Any account state change: create, disable, enable, reset-password, change-password (HTTP and CLI), and login success (OQ-4)

### Primary Flow (Happy Path)

1. The actor triggers a state change, for example `POST /admin/accounts/{id}/disable` or CLI `disable`.
2. The node/CLI takes `auth.lock` and re-reads `accounts.json` fresh (read-modify-write); it keeps the previous file bytes in memory.
3. It writes the new `accounts.json` atomically (temp file, `fsync`, `os.replace`, directory `fsync`).
4. It appends the matching audit entry (`account_created`, `account_disabled`, `account_enabled`, `password_reset`, `password_changed`) as one canonical line with `fsync`, still under the lock.
5. It releases the lock; only now does the node apply in-memory effects (session revocation, caches) and answer `200`/`201`/`204` (CLI exit `0`).

**Postconditions**: The file state and the audit entry exist together or neither exists; no other process ever sees a state without its entry because reads of `accounts.json` are also under the lock.

### Alternative Flows

- **UC-AC-23-A1: CLI path** — identical sequence; the audit entry has `cli_user` and null acting-account fields.
- **UC-AC-23-A2: Idempotent changes** — disable on a disabled account and enable on an active one still go through steps 2-5 and write an entry (UC-AC-2-EC1, UC-AC-12-A5).
- **UC-AC-23-A3: Login success** — session persisted, then `login_success` appended; see E4 for the failure.

### Error Flows

- **UC-AC-23-E1: Audit append fails after the file was written** — the previous `accounts.json` bytes are restored (atomic replace again), the node answers `503 audit_unavailable` (`Retry-After: 5`) and the CLI exits `2`; the target account, its hash, `sessions_valid_after` and its sessions are exactly as before; no in-memory effect was applied (applies to create, disable, enable, reset, password change).
- **UC-AC-23-E2: Restore also fails** — both the audit append and the restore write fail: ERROR is logged, the response is `503 audit_unavailable` (CLI exit `2`, message states the state is uncertain), and the node treats the store as auth-degraded (fail closed) until a fresh read validates `accounts.json` (D-10).
- **UC-AC-23-E3: `accounts.json` write fails** — nothing is appended; `503 auth_store_unavailable` (CLI exit `2`); previous file intact.
- **UC-AC-23-E4: `login_success` append fails** — fail closed: no token, `503 audit_unavailable`, no usable session remains (UC-AC-5-E11).
- **UC-AC-23-E5: Best-effort events fail** — `login_failure`, `login_lockout`, `authz_denied`, `logout` and `issue_result`: the append failure is logged at ERROR and the response is exactly what it would have been (`401`, `429`, `403`, `204`, the issuance result).
- **UC-AC-23-E6: Process crash between file write and audit append** — cannot be rolled back by the dying process; the account change exists without its audit entry. Documented residual (detectable by comparing `list` with the audit); no automatic repair (D-10).

### Edge Cases

- **UC-AC-23-EC1**: Event policy table test: for each event in the fail-closed list, an injected append failure yields the refusal; for each in the best-effort list, an injected failure leaves the response unchanged.
- **UC-AC-23-EC2**: A concurrent reader (another node request or CLI `list`) waiting on `auth.lock` never sees the transient post-write, pre-rollback `accounts.json`.
- **UC-AC-23-EC3**: After a rollback the file's change key `(st_ino, st_mtime_ns, st_size)` differs from the pre-change value (a new inode), so every process reloads; the reloaded content equals the pre-change state.
- **UC-AC-23-EC4**: `audit_tail_repaired` is written by the CLI after truncation; its own failure is E5-like, see UC-AC-22-E5.
- **UC-AC-23-EC5**: HTTP-originated and CLI-originated rollbacks leave no extra audit entry (a failed attempt is not logged as a separate event).

### Data Requirements

- **Input**: state-change request.
- **Output**: success response, or `503 audit_unavailable` / `503 auth_store_unavailable` / CLI exit `2`.
- **Side Effects**: atomic `accounts.json` + audit pair; rollback on audit failure.

---

## UC-AC-24: Cross-Process Consistency and Single Node Instance

**Actor**: Node process; node CLI process; second node process (negative)
**Preconditions**: Accounts dir shared by the running node and CLI invocations
**Trigger**: Concurrent reads and writes of the account store; start of a second node on the same dir (OQ-10, OQ-12)

### Primary Flow (Happy Path)

1. The node holds an exclusive `ACCOUNTS_DIR/node.lock` for its whole lifetime; `auth.lock` is the short-lived lock for store and audit access.
2. The operator runs CLI `create` while users log in over HTTP. Every writer (node and CLI) does read-modify-write with a FRESH read of `accounts.json` under `auth.lock`; reads of `accounts.json` by the node are also under `auth.lock`.
3. The node decides whether to reload using the change key `(st_ino, st_mtime_ns, st_size)` of `accounts.json`, checked on every authenticated request.
4. Both the CLI-created account and the HTTP-created account exist at the end (no lost update); the next authenticated request in the node sees the CLI change without restart.

**Postconditions**: Node and CLI share one consistent store; there is exactly one node process per accounts dir.

### Alternative Flows

- **UC-AC-24-A1: Interleaved writers** — 8 concurrent writers (node requests and CLI processes) creating distinct usernames all succeed; the audit chain has no gaps.
- **UC-AC-24-A2: Same size, same mtime, new content** — a replacement via `os.replace` that restores the previous `mtime_ns` and has equal size still changes `st_ino`/file id, so it is detected (UC-AC-7-EC5).
- **UC-AC-24-A3: Windows** — `os.replace` fails when another process holds the destination open; because all reads of `accounts.json` are under `auth.lock`, no reader holds it during a replace. The Windows lock is an `msvcrt` non-blocking loop with a timeout.
- **UC-AC-24-A4: CLI while the node runs** — the CLI never takes `node.lock`, only `auth.lock`; it works whether the node is up or down.

### Error Flows

- **UC-AC-24-E1: Second node process on the same accounts dir** — including a second uvicorn worker (`--workers 2`): it fails at boot with `BootError` naming `node.lock`; the first node is unaffected; no store state changes. This is a configuration error, not auth-degraded mode.
- **UC-AC-24-E2: `auth.lock` timeouts** — node: 2 s, then `503 auth_store_unavailable` with `Retry-After: 2`; CLI: 10 s, then exit `2`; in both cases no partial write.
- **UC-AC-24-E3: Crashed holder** — a process that dies while holding `auth.lock` or `node.lock` releases it through the OS; the next start and the next request succeed; the content of the lock files is irrelevant.
- **UC-AC-24-E4: Lost-update attempt** — a writer that read `accounts.json` BEFORE acquiring the lock is a defect; tests prove the fresh read: a CLI write between the node's request start and its lock acquisition is not overwritten.

### Edge Cases

- **UC-AC-24-EC1**: Coarse-mtime filesystems: because of the inode in the key and the fresh read under lock, a `disable` immediately after another change is not missed.
- **UC-AC-24-EC2**: The `--workers 1` invariant is documented because sessions and the limiter live in memory; `node.lock` turns a violation into a boot failure.
- **UC-AC-24-EC3**: `node.lock` is created with mode `0600` and is part of the permission check set (D-11).
- **UC-AC-24-EC4**: The node runs the blocking store and lock operations on its own single-thread "auth-io" executor, not on the default executor used by the chain store; a stuck store lock cannot stall chain persistence.
- **UC-AC-24-EC5**: Node restart: `node.lock` of the previous process is gone (OS released it), the new process takes it, and unexpired sessions are loaded (UC-AC-7-A2).

### Data Requirements

- **Input**: concurrent writers, a second node start.
- **Output**: consistent state or `BootError` / `503` with `Retry-After: 2`.
- **Side Effects**: `node.lock` held while the node runs.

---

## UC-AC-25: Transport Source IP and Proxy Headers (`--no-proxy-headers`)

**Actor**: Anonymous client / attacker; node operator (deployment)
**Preconditions**: Node started by `docker/entrypoint.sh` or by the README run command; client connects from loopback or from the compose bridge
**Trigger**: A request carrying `X-Forwarded-For`, `X-Real-IP` or `Forwarded` (OQ-16, FR-10, Epic 6 FR-5(e))

### Primary Flow (Happy Path)

1. The node runs uvicorn with `--no-proxy-headers` (uvicorn would otherwise default to `proxy_headers=True` with `forwarded_allow_ips=127.0.0.1`, which behind loopback trusts `X-Forwarded-For`).
2. An attacker sends login attempts from 127.0.0.1 with a different `X-Forwarded-For` value each time, trying to evade the per-IP lockout or to spoof the audit `source_ip`.
3. The limiter keys every attempt on the transport peer address; after `LOGIN_MAX_FAILURES_PER_IP` failures the IP is locked regardless of the forged header; every audit entry carries the transport IP as `source_ip`.
4. An attempt to frame a victim by sending `X-Forwarded-For: <victim ip>` does not affect the victim's counter or lockout.

**Postconditions**: `source_ip` in audit entries and limiter keys are transport-level only.

### Alternative Flows

- **UC-AC-25-A1: Docker compose** — with docker's userland proxy all host clients reach the container with the bridge-gateway IP, so the per-IP lockout is effectively global in compose (acceptable for the loopback demo; documented in the README, UC-AC-6-EC10).
- **UC-AC-25-A2: Direct run per README** — `uvicorn ... --workers 1 --no-proxy-headers` is the documented command; the README states the flag and the reason.
- **UC-AC-25-A3: `WS /ws/blocks`** — uses the same transport address logic; hardening it is out of scope here and only mentioned (UC-AC-15-EC8).

### Error Flows

- **UC-AC-25-E1: Flag missing** — a static test fails if `docker/entrypoint.sh` or the README run command lacks `--no-proxy-headers`.
- **UC-AC-25-E2: Spoofed header with proxy headers trusted (regression test)** — a behavioural test sends 25 failed logins with rotating `X-Forwarded-For` values from one transport address and asserts a `429` after the IP threshold; if the headers were trusted the test would never see `429`.
- **UC-AC-25-E3: Spoofed audit source** — a successful login with `X-Forwarded-For: 203.0.113.9` writes `source_ip` equal to the transport address, not `203.0.113.9`.

### Edge Cases

- **UC-AC-25-EC1**: `X-Real-IP`, `Forwarded` (RFC 7239) and multiple `X-Forwarded-For` values are ignored equally.
- **UC-AC-25-EC2**: IPv6 transport addresses are stored in the canonical string form in `source_ip` and used as one key per address.
- **UC-AC-25-EC3**: No `TRUSTED_PROXIES` setting exists in this epic; trusting a TLS reverse proxy is an Epic 6 obligation recorded in the cross-epic impact (OQ-16).
- **UC-AC-25-EC4**: When the transport address is unavailable, `source_ip` is `null` in the audit entry (schema allows null) and the node does not crash (D-12); the login limiter puts every such request into ONE bounded IP key `"<unknown>"` (B-6), and a lockout of that shared key is logged as a WARNING.

### Data Requirements

- **Input**: headers, source address.
- **Output**: transport-keyed limiter state and audit `source_ip`.
- **Side Effects**: none.

---

## Traceability: Use Cases to PRD Epic 3b

FR numbers are those of PRD v2.4 section 3b (FR-1..FR-22; v2.3 added FR-22 and extended FR-3/FR-15 without renumbering). AC numbers count the Epic 3b acceptance checklist in order.

| UC | Title | PRD FR | PRD AC |
| --- | --- | --- | --- |
| UC-AC-1 | CLI bootstrap of the first operator | FR-2, FR-3 (argparse hardening, accounts dir resolution), FR-5, FR-6, FR-7, FR-15.7 (atomic state change plus audit), FR-17 | AC-1, AC-2, AC-13 |
| UC-AC-2 | CLI local administration | FR-2, FR-3 (last-operator rule), FR-4 (idempotent disable/enable), FR-5, FR-11, FR-15 | AC-2, AC-3 |
| UC-AC-3 | CLI `audit-verify` | FR-3, FR-15.3 (canonical-bytes verification, tail-truncation limitation L6) | AC-2, AC-11 |
| UC-AC-4 | Node boot with the account store | FR-3, FR-6 (`node.lock`), FR-9, FR-11, FR-15.3, FR-17, FR-18, FR-22 (auth-degraded mode), NFR availability | AC-11, AC-13, AC-15 |
| UC-AC-5 | Login | FR-5 (code-point length, regex-then-lower), FR-7, FR-8, FR-9 (dummy-hash path, lone surrogates), FR-11 | AC-1, AC-4 |
| UC-AC-6 | Rate limiting and lockout | FR-9, FR-10 (sliding window, `Retry-After`, `"<invalid>"` / `"<unknown>"` keys), FR-12 | AC-5, AC-19 |
| UC-AC-7 | Session lifecycle | FR-6(c) (change key), FR-11 (`sessions_valid_after = now_ms + 1`, logout persistence failure), FR-12 | AC-7 |
| UC-AC-8 | Logout and `/auth/me` | FR-12, FR-13 (Authorization header grammar), FR-15 | AC-7, AC-22 |
| UC-AC-9 | Change password, forced change | FR-5, FR-11, FR-12 (new equals current, check order), FR-13 (auth before parse) | AC-8 |
| UC-AC-10 | Issuance authorization order | FR-1, FR-13 (order, D-1), FR-14, FR-15.2 (audit outside `submission_lock`), FR-16 | AC-6, AC-9 |
| UC-AC-11 | Issuance audit, fail-closed | FR-15 (`authz_denied`), FR-15.1, FR-15.2 (requested/result pairs), FR-15.4, FR-15.7 | AC-10 |
| UC-AC-12 | Operator HTTP account management | FR-1, FR-2, FR-4 (account object, protected operators), FR-5, FR-7 (`login_busy`), FR-11, FR-13, FR-15.7 (rollback) | AC-3, AC-20 |
| UC-AC-13 | `GET /admin/audit` | FR-1, FR-13, FR-15.5 (paging defaults, filters) | AC-11 |
| UC-AC-14 | Audit log integrity | FR-15.3 (canonical single-write lines, head-seq regression, torn tail), FR-15.6, FR-17 | AC-11 |
| UC-AC-15 | Public and node-to-node regression | FR-14, FR-19 (CORS narrowing), NFR compatibility | AC-9, AC-17 |
| UC-AC-16 | No staff data on chain | FR-15.6, FR-16, NFR privacy | AC-12 |
| UC-AC-17 | Secrets, log hygiene, module boundaries | FR-3 (no echo of CLI arguments), FR-7 (explicit Argon2 profile), FR-11, FR-17, FR-21 (dependency range), NFR architecture | AC-1, AC-13 |
| UC-AC-18 | Boot configuration validation | FR-18 (`ACCOUNTS_DIR` `ConfigError` scope), FR-19 (`--workers 1`) | AC-14 |
| UC-AC-19 | Transport, CORS, caching, body limits | FR-8, FR-12, FR-13, FR-19 (4 KiB prefix limits, `no-store` on 413) | AC-16, AC-17 |
| UC-AC-20 | Auth-degraded mode | FR-6, FR-11, FR-22, NFR availability | AC-15 |
| UC-AC-21 | Demo and deployment bootstrap | FR-17, FR-20 (services `accounts-node1..4`) | AC-13, AC-21, AC-23 |
| UC-AC-22 | CLI `audit-repair` | FR-3 (`audit-repair`), FR-15 (`audit_tail_repaired`), FR-15.3 | AC-11 |
| UC-AC-23 | Atomic state change with audit, event policy | FR-3, FR-4, FR-15.7 (fail-closed versus best-effort events) | AC-2, AC-10, AC-11, AC-18 |
| UC-AC-24 | Cross-process consistency, single node instance | FR-6 (`node.lock`, lock timeouts, fresh read under lock), FR-11 | AC-7, AC-15, AC-18 |
| UC-AC-25 | Transport source IP and proxy headers | FR-10 (transport IP, `"<unknown>"` key), FR-15, FR-19 (`--no-proxy-headers`) | AC-5, AC-13, AC-17 |

AC mapping in order of the Epic 3b checklist (PRD v2.4, 23 items): AC-1 argon2/no secrets; AC-2 CLI; AC-3 no account-creating endpoint, operator protection; AC-4 login and uniform failure; AC-5 lockout; AC-6 `POST /documents` 401/403; AC-7 session expiry/logout/revocation; AC-8 forced password change; AC-9 public/peer surfaces; AC-10 issuance audit; AC-11 audit chain and `/admin/audit`; AC-12 no staff data on chain; AC-13 permissions and log hygiene; AC-14 config; AC-15 zero operators and auth-degraded mode; AC-16 body limits and strict JSON; AC-17 transport (proxy headers, CORS, `no-store`); AC-18 cross-process consistency and `node.lock`; AC-19 login hardening; AC-20 admin semantics; AC-21 compose; AC-22 SPA contract (Epic 4, open); AC-23 documentation.

---

## Resolved decisions

All former open points are resolved by the architecture review ([epic3b_accounts_architecture_review.md](../research/epic3b_accounts_architecture_review.md), section 2 "Binding resolutions OQ-1..OQ-19"; verdict PASS WITH CHANGES). The OQ ids are kept for traceability. The PRD is updated in parallel to v2.3 with the same decisions.

| OQ | Resolution (binding) | Applied in |
| --- | --- | --- |
| OQ-1 | FR-15.2 wins: `issue_requested` after authentication, authorization and all body `422` checks, BEFORE readiness/duplicate/mempool/sign. `413`, `422`, `401` produce no `issue_requested`; `403` produces `authz_denied`. Readiness, `chain_invalid`, `no_primary`, `409`, `mempool_full` and forward outcomes get a requested/result pair. Ordering tests against the Epic 6 limiter are deferred to Epic 6. | UC-AC-10, UC-AC-11 |
| OQ-2 | Limitation documented (L6), no anchoring (future work). Runtime head-seq regression check added. Tests cover edit, middle delete, reorder, insert; a tail-truncation test pins the limitation. AC-11 reads: any line except removal of a tail suffix or of the whole file. | UC-AC-3, UC-AC-14 |
| OQ-3 | Node creates a missing `ACCOUNTS_DIR` (0700) at boot; failure means auth-degraded mode. Any store problem means degraded mode, never abort. Corrupt `sessions.json`: ERROR and empty session set (fail safe). Corrupt `accounts.json` at runtime: fail closed `503 auth_store_unavailable`, no last-good cache. Unreadable audit on `GET /admin/audit`: `503 audit_unavailable`. `POST /documents`: missing or malformed `Authorization` is `401`; a syntactically valid Bearer with an unavailable store is `503 auth_store_unavailable` + `Retry-After: 5`. | UC-AC-4, UC-AC-13, UC-AC-20 |
| OQ-4 | State changes (create, disable, enable, reset, password_changed; HTTP and CLI) are atomic with their audit entry: write `accounts.json`, append audit under the lock; on append failure restore the previous bytes and return `503 audit_unavailable` (CLI exit 2). `login_success` fails closed (no token, 503). `login_failure`, `login_lockout`, `authz_denied`, `logout` are best effort. | UC-AC-1, UC-AC-2, UC-AC-5, UC-AC-9, UC-AC-12, UC-AC-23 |
| OQ-5 | Each entry is one `os.write(canonical_line + b"\n")` on an `O_APPEND` fd plus `fsync`; the line is `canonicalize(entry)` including `entry_hash`; the verifier requires exact canonical bytes. A tail without `\n` or an invalid last line: `audit_unavailable` (degraded) and ERROR with the line number; no auto-repair. New CLI `audit-repair` cuts only an incomplete fragment and appends `audit_tail_repaired`; a complete invalid line is never repaired (tamper; archive file, README runbook). | UC-AC-3, UC-AC-4, UC-AC-11, UC-AC-14, UC-AC-22 |
| OQ-6 | Password length is 12..128 Unicode code points after JSON decoding; body limit 4 KiB for `/auth/*` and `/admin/*`. Lone surrogates: login is `401 invalid_credentials` via the dummy-hash path; create/reset/change is `422`. | UC-AC-1, UC-AC-5, UC-AC-9, UC-AC-12, UC-AC-19 |
| OQ-7 | `re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{2,63}", raw, re.ASCII)` on the raw input, THEN `.lower()` (not `$`). Kelvin sign rejected. No Unicode normalisation of passwords; UTF-8 bytes compared as-is (documented). | UC-AC-1, UC-AC-5, UC-AC-12 |
| OQ-8 | Sliding window: per key `deque(maxlen=threshold)` of failure timestamps; lock when full and `now - dq[0] < W`; deque cleared at lockout start; refused attempts not counted and do not extend the lock. `413`, `422`, `login_busy` not counted. Lockout checked BEFORE a hash slot and AGAIN after (overshoot at most `LOGIN_MAX_CONCURRENT_HASHES`). Invalid usernames share one `"<invalid>"` bucket and take the dummy-hash path. Failed change-password counts for session username + IP, audited as `login_failure` with `error_code=invalid_current_password`; a locked key gives `429` on change-password too. CLI `reset-password` does not clear the in-memory lockout. Both keys locked: `Retry-After` = max. | UC-AC-5, UC-AC-6, UC-AC-9 |
| OQ-9 | Disable and enable are idempotent (200 / exit 0) and share one code path; disable always bumps `sessions_valid_after`; the audit entry is written every time. Disabling the last operator is allowed (CLI can always recover) with a CLI warning; boot WARNING when zero ACTIVE operators. New password equal to the current in change-password is `422`. | UC-AC-2, UC-AC-4, UC-AC-9, UC-AC-12 |
| OQ-10 | Change key `(st_ino, st_mtime_ns, st_size)`; every read-modify-write and every read under `auth.lock` with a fresh read; no lost updates. | UC-AC-7, UC-AC-14, UC-AC-24 |
| OQ-11 | On revocation `sessions_valid_after = now_ms + 1`; clock moving backwards is a documented limitation; the wall clock is injected. | UC-AC-7 |
| OQ-12 | Logout: in-memory revocation always; persistence failure gives `503 auth_store_unavailable` (the session may resurrect after a restart until TTL; documented). Rehash write failure: login succeeds, WARNING. Lock timeout: node 2 s gives `503 auth_store_unavailable` + `Retry-After: 2`; CLI 10 s gives exit 2. | UC-AC-5, UC-AC-7, UC-AC-8, UC-AC-20, UC-AC-24 |
| OQ-13 | `Retry-After`: `login_busy` 1, `audit_unavailable` 5, `auth_store_unavailable` 5. `login_busy` is returned by every hashing endpoint: login, change-password, `POST /admin/accounts`, reset-password. | Common conventions, UC-AC-5, UC-AC-9, UC-AC-12 |
| OQ-14 | `authz_denied` has `document_hash = null`. `403 operator_account_protected` is audited as `authz_denied` with `target_account_id` and `error_code`. HTTP admin actions are audited as `account_*` / `password_reset` with acting-operator fields and `cli_user = null`. | UC-AC-10, UC-AC-11, UC-AC-12 |
| OQ-15 | Account object `{account_id, username, role, status, must_change_password, created_at, updated_at, created_by}`. `GET /admin/accounts` lists operators too (read-only). `/admin/audit`: default limit 50, max `MAX_PAGE_SIZE`, above gives `422`. `total` counts filtered entries. `account_id` filter matches acting OR target. Streaming read with `deque(maxlen=offset+limit)` in a thread. | UC-AC-12, UC-AC-13, UC-AC-18 |
| OQ-16 | No trusted proxy. Transport IP only plus uvicorn `--no-proxy-headers` (mandatory in `docker/entrypoint.sh` and the README, with a test). TLS proxy and `TRUSTED_PROXIES` are an Epic 6 obligation (added to cross-epic impact). In compose all host clients share the bridge-gateway IP, so the per-IP lockout is effectively global (acceptable for the loopback demo). | UC-AC-6, UC-AC-25 |
| OQ-17 | On Windows permissions are not checked and ACLs not set; one WARNING at node start and in the CLI. POSIX permission tests use `skipif(sys.platform == "win32")` and run in Linux CI / container. README: `icacls` instructions. | UC-AC-1, UC-AC-4, UC-AC-17 |
| OQ-18 | Accepted as limitation L7: `login_failure` growth is bounded by per-IP and per-username lockout; IP rotation bypasses it. Refused attempts (429) are not logged. Log rotation is a non-goal. | UC-AC-6, UC-AC-14 |
| OQ-19 | Prompt mismatch: exit 1. Empty stdin: exit 1 (weak password). Non-TTY without `--password-stdin`: exit 2. CLI `create` default `must_change_password = false`; `--require-password-change` sets true; `reset-password` always true. Directory: `--accounts-dir`, else env `ACCOUNTS_DIR`, else `dirname(CHAIN_PATH)/accounts`, else exit 2. The CLI does not need a full NodeConfig. | UC-AC-1, UC-AC-2 |

Other binding decisions from the review (section 1 and "Other decisions"), with the scenarios that cover them:

| Decision | Applied in |
| --- | --- |
| Authentication before body parsing on every new endpoint; no body-declared parameter on `/auth/*` (except login) or `/admin/*`; shared `parse_strict` rejects duplicate keys | Common conventions, UC-AC-5, UC-AC-9, UC-AC-10, UC-AC-12, UC-AC-19 |
| 4 KiB prefix body limits for `/auth/` and `/admin/`; no-store middleware outside the body limit (header also on 413) | UC-AC-5, UC-AC-9, UC-AC-12, UC-AC-19 |
| `--no-proxy-headers` in `docker/entrypoint.sh` and README; `X-Forwarded-For` spoof test | UC-AC-6, UC-AC-21, UC-AC-25 |
| CLI: `allow_abbrev=False`, `error()` never echoes values, non-TTY without `--password-stdin` is exit 2 | UC-AC-1, UC-AC-17, UC-AC-21 |
| `argon2-cffi>=23.1,<26`, explicit `RFC_9106_LOW_MEMORY` parameters, no lockfile | UC-AC-17 |
| Audit placement in `POST /documents` (auth, authz, parse, requested, readiness, `submission_lock`, forward, result in `try/finally`, appends outside the lock) | UC-AC-10, UC-AC-11 |
| Hash-chain limitation and head-seq regression detection | UC-AC-3, UC-AC-14 |
| `node.lock` held for the node lifetime; taken means `BootError` | UC-AC-4, UC-AC-18, UC-AC-24 |
| `Authorization` header grammar: scheme case-insensitive, one space, token `^[A-Za-z0-9_-]{43}$`, multiple headers give `401` (UC-AC-8-E3 fixed) | Common conventions, UC-AC-8, UC-AC-10 |
| Compose: services `accounts-node1..4` via a YAML anchor, own volume only, `network_mode: none`, uid 10001 via `setpriv`, `run --rm -T` | UC-AC-21 |
| CORS narrowed to `["Authorization", "Content-Type"]`; unauthenticated 401s counted and logged as a rate-limited WARNING (one line per 60 s with a counter); `--workers 1` invariant | UC-AC-8, UC-AC-15, UC-AC-19, UC-AC-24 |
| Module layout and dependency direction (`node.accounts` free of FastAPI/Starlette; `blockchain_core` untouched) enforced by an AST import test | UC-AC-17-A4 |

### Derived details (accepted 2026-12-08 with the binding decisions B-1…B-9; implemented and tested in Slices 3b-1…3b-9)

- **D-1** — Because `issue_requested` follows body validation and precedes readiness, an invalid body sent to a node that is not ready now yields `422` (previously Epic 3 listed readiness `503` before validation). Confirm the compatibility wording of PRD v2.3 AC-6 ("behaves exactly as before") against this ordering change. (UC-AC-10-E11)
- **D-2** — Recovery from auth-degraded mode without a node restart (store re-evaluated on subsequent requests, including after `chmod` fixes and after `audit-repair`) is assumed; the review states it for runtime failures and for `audit-repair` only implicitly. If recovery after a boot-time degradation requires a restart, UC-AC-20-Primary step 5, UC-AC-22 postconditions and UC-AC-20-EC3 change accordingly. (UC-AC-20, UC-AC-22)
- **D-3** — `outcome` mapping for `issue_result`: 2xx `accepted`, 4xx `rejected`, 5xx `error`. (UC-AC-11-A1)
- **D-4** — An unhandled exception after `issue_requested` still writes `issue_result` with `status=500`, `outcome=error`. (UC-AC-11-A5)
- **D-5** — After a head-seq regression the node stays audit-degraded for the process lifetime; a restart re-baselines from disk (residual of L6). (UC-AC-14-E8)
- **D-6** — On a failed `login_success` append the just-created session is removed (in memory and persisted) so no usable session remains. (UC-AC-5-E11)
- **D-7** — The byte count of `audit_tail_repaired` is stored in an integer field whose name is fixed by the PRD v2.3 audit schema (the v2.2 schema has no free-form field). (UC-AC-22)
- **D-8** — Residuals of `audit-repair`: failure to append the marker after truncation, and removal of an unacknowledged fragment that happens to be a complete entry. (UC-AC-22-E5, UC-AC-22-EC3)
- **D-9** — CLI handling of invalid UTF-8 on stdin (exit 1) and of a `--username` that fails the pattern in disable/enable/reset (exit 1, "unknown account"). (UC-AC-1-EC8, UC-AC-2-E7)
- **D-10** — Double failure (audit append plus restore) puts the node into auth-degraded mode until a fresh read validates the file; a crash between file write and audit append leaves an unaudited change (documented residual). (UC-AC-23-E2, UC-AC-23-E6)
- **D-11** — `node.lock` has mode `0600` and is included in the POSIX permission check set together with the four files of FR-6/FR-17. (UC-AC-24-EC3)
- **D-12** — `source_ip` is `null` when the transport peer address is unavailable. (UC-AC-25-EC4)
