# Test Cases: Issuer and Operator Accounts (Epic 3b)

> Based on [PRD](../PRD.md) and [Use Cases](../use-cases/issuer_operator_accounts_use_cases.md)
>
> Updated 2026-12-09 (D3b doc sync, Epic 3b as built, PRD v2.4, use cases revision 3): section 28 resolved (B-2…B-9); rows amended: TC-AC-1.12, 4.11, 4.18, 6.14, 12.8, 13.1, 14.11, 14.15, 24.4, 24.9, 25.8; rows added: TC-AC-12.31, TC-AC-13.18 (both automated). No ID renumbered.
>
> Created 2026-12-08 from PRD section 3b (v2.3), use cases revision 2 (UC-AC-1 to UC-AC-25, "Resolved decisions" OQ-1..OQ-19 and "Derived details" D-1..D-12, accepted as binding) and the architecture review ([epic3b_accounts_architecture_review.md](../research/epic3b_accounts_architecture_review.md), verdict PASS WITH CHANGES). Totals and the coverage matrix are in section 27. Written BEFORE any implementation: the `test-writer` agent derives the tests from this file.

This document covers staff accounts (roles `issuer` and `operator`), the CLI `python -m node.accounts`, login, Bearer sessions, authorization of `POST /documents` and `/admin/*`, the local hash-chained audit log and its repair, the auth-degraded mode, cross-process consistency, transport rules, and the guarantee that public verification, node-to-node channels and the chain are unchanged. Every UC-AC scenario (primary, A, E, EC) of the use-case document is mapped to at least one test case in section 27.

## How to read this file

**ID rule.** `TC-AC-<uc>.<n>`, where `<uc>` is the UC-AC number (sections 1 to 25 follow the UC numbering) and `<n>` is a running number inside the section, in the order primary flow, alternative flows, error flows, edge cases, then extra data-integrity or regression cases. IDs are stable: never renumber, append new numbers at the end of a section. Section 26 (`TC-AC-26.n`) holds cross-cutting cases that belong to no single UC. A test case may cover several scenarios (the "Use Case" column lists all of them) and a scenario may be covered by several test cases. When one test case is the single owner of a scenario that is also listed in another UC, the other UC points to it in the coverage matrix.

**Columns.** `Use Case` = covered scenario ids (`UC-AC-5-E1` = error flow E1 of UC-AC-5; "primary step n" and "postconditions" refer to parts of the primary flow). `Level` = `unit` | `integration` (FastAPI `TestClient` or `httpx` with `ASGITransport`, in-process) | `CLI subprocess` (`python -m node.accounts` in a child process; exit codes, stdout, stderr) | `compose E2E` (real docker compose network) | `manual` (documentation or demo check). `Pri` = `P0` (security, data integrity or fail-closed behaviour: must pass before merge), `P1` (core functional contract), `P2` (edge, robustness, performance, documentation). `Preconditions`, `Steps`, `Expected Result` are specifications, not code.

**Markers (suggested pytest markers).** `[POSIX]` = `skipif(sys.platform == "win32")`, runs in Linux CI or the container (PRD FR-17, OQ-17). `[WIN]` = runs only on Windows. `[SLOW]` = more than about 5 s (marker `slow`, runs in the nightly or `merge-ready` job). `[COMPOSE]` = needs docker (marker `compose`). `[BLOCKED-E6]` = depends on an Epic 6 deliverable (per-IP limiter, snapshots, `GET /metrics`); the test is specified now and stays skipped until that epic ships. `[REAL-HASH]` = must use the production Argon2id profile (assertions about parameters, timing or memory); every other test may inject a cheaper hasher with the same interface to keep the suite fast.

**Shared fixtures and shorthand used in the cells.**

- `NODE`: the real node application (app factory) with a temporary `ACCOUNTS_DIR`, an injectable wall clock `WALL` (epoch ms) and monotonic clock `MONO` (no real sleeping), settable transport peer address per request (`TestClient(client=(ip, port))`), default config of Epic 3b (TTL 3600 s, 5 sessions, 5/20 failures, window 300 s, lock 900 s, 2 concurrent hashes). Consensus is stubbed or single-node unless the case says `PBFT4`/`POW4`.
- `UVI`: a real `uvicorn` process on loopback driven by `httpx` (needed wherever uvicorn's own behaviour matters: `--no-proxy-headers`, access log, chunked bodies, `--workers`). `TestClient` bypasses uvicorn and cannot prove those rules.
- Accounts (random passwords generated per test run, FR-20): `OP` = active operator `op1`, `must_change_password=false`; `OP2` = a second operator; `ISS` = active issuer `reg1`; `ISS-NEW` = issuer with `must_change_password=true`; `ISS-DIS` = disabled issuer. `tok(X)` = a token obtained by a real `POST /auth/login` of account X. `D` = the accounts dir; `HASH(f)` = SHA-256 of file f (to prove "unchanged").
- `FAULT(point)`: fault-injection hook at a named I/O point (suggested names: `audit.append`, `audit.write.short`, `audit.fsync`, `accounts.write`, `accounts.replace`, `accounts.restore`, `sessions.write`, `auth.lock.timeout`, `rehash.write`, `signer`, `disk.full`).
- `SPY(x)`: spy or counter on a collaborator (hasher verify calls, signer, mempool, `forward_record`, store reads, `os.write`, `fsync`, lock acquisition).
- `PBFT4` / `POW4`: the four-node network (n = 4, f = 1) in-process or via compose, with `issuer1..issuer4` paired with `node1..node4`.
- `CLI`: `python -m node.accounts <subcommand>` in a child process. `CLI(unit)`: in-process `cli.main(argv)` with patched `getpass`, `sys.stdin.isatty` and clocks.
- "Audit" = `audit.log` in `D`; "no audit entry" = entry count and file hash unchanged.

**Decisions treated as binding (accepted by the author, 2026-12-08).** D-1 an invalid body on a not-ready node is `422` (validation precedes readiness; PRD AC-6 "exactly as before" applies after validation); D-2 auth-degraded mode exits without restart once the cause is fixed (store re-checked on the next request / change key); D-3 `issue_result.outcome`: 2xx `accepted`, 4xx `rejected`, 5xx `error`; D-4 an unhandled exception after `issue_requested` gives `issue_result` with `status=500`; D-5 after a head-seq regression the node stays audit-degraded until restart; D-6 a session created before a failed `login_success` audit is discarded; D-7 the field is `removed_bytes`; D-8 as written; D-9 invalid UTF-8 on stdin or an invalid `--username` is exit `1`; D-10 audit failure plus restore failure leaves the node degraded; D-11 `node.lock` is mode `0600` and part of the permission check; D-12 `source_ip` is `null` when the transport address is unavailable.

---

## 1. CLI Bootstrap of the First Operator (UC-AC-1)

| # | Use Case | Level | Pri | Preconditions | Steps | Expected Result |
| --- | --- | --- | --- | --- | --- | --- |
| TC-AC-1.1 | UC-AC-1 primary | CLI(unit) | P0 | Empty `D` (absent), chain irrelevant, `getpass` patched to return the same password twice | `create --role operator --username op1 --accounts-dir D` | Exit `0`; stdout has `account_id` and `username`, no secret; `accounts.json` holds one account: `role=operator`, `status=active`, `must_change_password=false`, `created_by="cli"`, `sessions_valid_after==created_at`, UUID4 `account_id`, `password_hash` starts `$argon2id$`; `audit.log` has one entry `seq=1`, `prev_hash`=64 zeros, `event=account_created`, `cli_user`=OS user, `target_account_id`=new id, `account_id`/`username`/`role` null; `auth.lock` exists |
| TC-AC-1.2 | UC-AC-1 primary (prompt path) | CLI subprocess [POSIX] | P1 | Empty `D`; child process attached to a pty | Run `create` without `--password-stdin`; type the password twice at the prompts | Prompts do not echo the typed characters; exit `0`; same file contents as TC-AC-1.1 |
| TC-AC-1.3 | UC-AC-1 postconditions, UC-AC-17-A1 | CLI subprocess | P0 | Password `PW` (random, 20 chars); run `create` with `--password-stdin` | After exit scan: argv of the child, stdout, stderr, all files in `D` | `PW` appears nowhere (argv, output, `accounts.json`, `audit.log`, `auth.lock`); only the Argon2id encoded hash exists |
| TC-AC-1.4 | UC-AC-1-A1 | CLI subprocess | P1 | Empty `D`; stdin = `"  pw-with-edge-spaces  \n"` (12+ cp including leading/trailing spaces) | `create --password-stdin` then verify the stored hash against the exact bytes | Exit `0`; only the trailing newline is stripped; spaces are significant (hash verifies `"  pw-with-edge-spaces  "`, does not verify the trimmed string); no prompt printed |
| TC-AC-1.5 | UC-AC-1-A2 | CLI(unit) + integration | P1 | Empty `D`; one create with `--require-password-change`, one without | Create both; `NODE` login of each | Flagged account has `must_change_password=true` and login returns `account.must_change_password=true`; the unflagged one is `false` (CLI default, OQ-19) |
| TC-AC-1.6 | UC-AC-1-A3, UC-AC-24-A4 | integration + CLI subprocess | P0 | `NODE` running with `OP` (holds `node.lock`); no restart allowed | (a) CLI `create --role issuer --username newiss --password-stdin` while `NODE` runs; (b) then `POST /auth/login` as `newiss`; (c) hold `auth.lock` in a helper for 3 s and run the CLI again | (a) exit `0`, CLI does not touch `node.lock` (SPY on lock acquisition); (b) login `200` without restart; (c) CLI waits for the lock and succeeds after release |
| TC-AC-1.7 | UC-AC-1-A4 | CLI(unit) | P2 | Empty `D` | `create --role issuer --username registrar1` | Same flow as TC-AC-1.1 with `role=issuer`; audit entry `account_created` |
| TC-AC-1.8 | UC-AC-1-A5 | CLI(unit) | P1 | Three dirs `D_flag`, `D_env`, `D_chain/accounts`; env `ACCOUNTS_DIR=D_env`, `CHAIN_PATH=D_chain/chain.json` | Create with (1) flag + env + chain set; (2) env + chain set; (3) chain only | (1) account appears in `D_flag` only (flag wins over env); (2) in `D_env`; (3) in `dirname(CHAIN_PATH)/accounts`; the CLI needs no full NodeConfig (no other env set) |
| TC-AC-1.9 | UC-AC-1-E1 | CLI subprocess | P0 | Empty `D`; sentinel password value `Sentinel9PasswordXyz` | Run `create ... --password Sentinel9PasswordXyz`, `-p Sentinel9PasswordXyz`, and a positional `Sentinel9PasswordXyz` | Each exits `2`; nothing written (no `accounts.json`, no audit entry); stdout and stderr do NOT contain the sentinel or any unrecognised argument value (overridden `error()`) |
| TC-AC-1.10 | UC-AC-1-E2 | CLI(unit) | P1 | `D` with account `op1` | `create --username op1`, then `--username OP1` | Both exit `1` with a reason message and no hash in it; `HASH(accounts.json)` and audit entry count unchanged |
| TC-AC-1.11 | UC-AC-1-E3 | CLI(unit) | P1 | Empty `D`; passwords of 11 cp, 129 cp, and equal to the username (`op1op1op1op1` with username `op1op1op1op1`) | `create --password-stdin` per case | Each exit `1`; message states the rule (12-128, differs from username) and does not echo the password; no file change |
| TC-AC-1.12 | UC-AC-1-E4 | CLI(unit) | P1 | Empty `D` | `--username` with: `ab` (2), 65 chars, `--username=-abc` (a value starting with `-` must be given in the `=` form; `--username -abc` is parsed by argparse as an option and exits `2`), `a b c`, `op1\n`, non-ASCII `оператор`, empty string | Each exit `1` (the space form of `-abc`: exit `2`), nothing written |
| TC-AC-1.13 | UC-AC-1-E5 | CLI(unit) | P1 | `getpass` returns two different strings | `create` (prompt path) | Exit `1`; nothing written; no password echoed |
| TC-AC-1.14 | UC-AC-1-E6 | CLI subprocess | P1 | Any `D` | `create --username op1` (no `--role`), `create --role admin --username op1` | Both exit `2` (usage error); nothing written |
| TC-AC-1.15 | UC-AC-1-E7 | CLI(unit) | P1 | Variants: `accounts.json` unparseable; `format_version: 2`; `D` not writable [POSIX] | `create --password-stdin` per variant | Each exit `2` with a message naming the problem; existing file bytes untouched; no partial or temp file left in `D` |
| TC-AC-1.16 | UC-AC-1-E7, UC-AC-23-E3 | CLI(unit) | P0 | `FAULT(accounts.replace)` and, separately, `FAULT(fsync)` raise after the temp file was written | `create --password-stdin` | Exit `2`; original `accounts.json` byte-identical; no leftover temp file; no audit entry (nothing appended before the file write succeeded) |
| TC-AC-1.17 | UC-AC-1-E8, UC-AC-17-E3 | CLI subprocess [POSIX] | P0 | Variants: `D` mode `0755`; `accounts.json` `0644`; `audit.log` `0666`; `auth.lock` `0644`; `node.lock` `0644` (D-11); `accounts.json` replaced by a symlink; `D` itself a symlink | `create --password-stdin` per variant | Each exit `2`, output contains the `chmod` fix, no change to any file (`HASH` before/after) |
| TC-AC-1.18 | UC-AC-1-E9 | CLI subprocess | P1 | Empty `D`; stdin empty (`</dev/null` equivalent) | `create --password-stdin` | Exit `1` (weak password), nothing written |
| TC-AC-1.19 | UC-AC-1-E10, UC-AC-17-E5, UC-AC-21-E4 | CLI subprocess | P0 | stdin is a pipe (not a TTY) carrying a marker line; no `--password-stdin` | `create --role operator --username op1` | Exit `2`; message names `--password-stdin`; no prompt, no echoing `getpass` fallback; stdin not consumed (SPY `getpass` calls = 0, `stdin.read*` calls = 0); nothing written |
| TC-AC-1.20 | UC-AC-1-E11 | CLI subprocess | P1 | Env without `ACCOUNTS_DIR` and `CHAIN_PATH`; no `--accounts-dir` | `create --password-stdin` | Exit `2` with a usage message; no directory or file created anywhere |
| TC-AC-1.21 | UC-AC-1-E12, UC-AC-17-E4 | CLI subprocess | P0 | Empty `D` | Run with abbreviations: `--req`, `--user op1`, `--password-s`, `--pass Sentinel9PasswordXyz`, `--ro operator`, and an abbreviated subcommand option | Each exits `2` (`allow_abbrev=False`); nothing written; no value echoed; in particular `--pass` is NOT accepted as `--password-stdin` |
| TC-AC-1.22 | UC-AC-1-E13, UC-AC-24-E2 | CLI(unit) + CLI subprocess [SLOW] | P1 | A helper process holds `auth.lock` for longer than 10 s | `create --password-stdin` (unit: injected clock; one real subprocess run for about 10 s) | Waits up to 10 s then exits `2`; nothing written |
| TC-AC-1.23 | UC-AC-1-EC1 | CLI(unit) | P2 | Empty `D` | `create --username Op1`, then `list` | Stored and listed as `op1`; a second `create --username OP1` is refused (exit `1`) |
| TC-AC-1.24 | UC-AC-1-EC2 | CLI(unit) | P1 | Empty `D` | Create with password of exactly 12 cp, exactly 128 cp, 11 cp, 129 cp; 12 emoji (48 bytes); 129 ASCII; password with leading/trailing spaces | 12 and 128 cp accepted; 11 and 129 refused (exit `1`); 12 emoji accepted (code points, not bytes); 129 ASCII refused; spaces kept byte-exact |
| TC-AC-1.25 | UC-AC-1-EC3 | integration | P1 | Account created via CLI with a 12-character Cyrillic password in NFC | `NODE` login with the NFC form, then with the NFD form of the same visible text | NFC logs in (`200`); NFD gets `401 invalid_credentials` (no normalisation, documented limitation) |
| TC-AC-1.26 | UC-AC-1-EC4 | CLI(unit) | P0 | Empty `D` | `create --username` containing U+212A (for example `Kelvin`, which lower-cases to ASCII `k`) | Exit `1`; no ASCII-folded account created (`list` empty) |
| TC-AC-1.27 | UC-AC-1-EC5 | CLI subprocess | P0 | Empty `D`; 8 rounds | Two CLI processes start together: (a) the same username; (b) different usernames | (a) exactly one exit `0`, the other exit `1`, one record in `accounts.json`; (b) both exit `0` and both records exist (no lost update); `audit-verify` exit `0` |
| TC-AC-1.28 | UC-AC-1-EC6, UC-AC-23-E1 | CLI(unit) | P0 | `FAULT(audit.append)` fails after the account was written; a reader process runs `list` while the CLI is paused between write and rollback | `create --password-stdin`; then re-run without the fault | Exit `2` and a message "nothing created"; `accounts.json` byte-identical to before (or absent if there was none); concurrent `list` blocks on `auth.lock` and never shows the account; re-run after recovery exits `0` |
| TC-AC-1.29 | UC-AC-1-EC7, UC-AC-4-EC6 | CLI subprocess [WIN] | P2 | Windows host | `create --password-stdin` | Exactly one WARNING about unchecked permissions pointing to the README `icacls` instructions; no permission check, no ACL set; exit `0` |
| TC-AC-1.30 | UC-AC-1-EC7 | CLI(unit) | P2 | POSIX host | `create --password-stdin` | The Windows WARNING is NOT printed on POSIX |
| TC-AC-1.31 | UC-AC-1-EC8 | CLI subprocess | P1 | stdin = `b"\xff\xfe\xfa-not-utf8-bytes\n"` | `create --password-stdin` | Exit `1`; nothing written; the raw bytes are not echoed (D-9) |
| TC-AC-1.32 | UC-AC-1-EC9 | CLI(unit) | P1 | Empty `D` | `--username "op1\n"` | Exit `1` (`re.fullmatch`, not `$`); nothing written |
| TC-AC-1.33 | UC-AC-1 postconditions, UC-AC-17-EC3 | CLI subprocess [POSIX] | P0 | Absent `D` | `create --password-stdin` then stat everything | `D` mode `0700`; `accounts.json`, `audit.log`, `auth.lock` mode `0600` |
| TC-AC-1.34 | UC-AC-1 step 5, UC-AC-23 | unit | P0 | SPY on filesystem calls | Write `accounts.json` through the store | Order: temp file in the same directory, `fsync(file)`, `os.replace`, `fsync(dir)`; file mode `0600` |

---

## 2. CLI Local Administration (UC-AC-2)

| # | Use Case | Level | Pri | Preconditions | Steps | Expected Result |
| --- | --- | --- | --- | --- | --- | --- |
| TC-AC-2.1 | UC-AC-2 primary step 1, UC-AC-1-A4 | CLI subprocess | P1 | `D` with operator `op1` | `create --role issuer --username registrar1 --password-stdin` | Exit `0`; issuer stored, `account_created` audited |
| TC-AC-2.2 | UC-AC-2 primary step 2 | CLI subprocess | P1 | `D` with 2 accounts | `list` | Exit `0`; one row per account with `account_id`, `username`, `role`, `status`, `created_at`; no `password_hash`, no `sessions_valid_after`, no `$argon2` anywhere in output |
| TC-AC-2.3 | UC-AC-2 primary step 3 | CLI(unit) | P0 | `WALL` fixed at T; active issuer | `disable --username registrar1` | `status=disabled`; `sessions_valid_after==T+1`; `updated_at=T`; exactly one `account_disabled` entry with `cli_user` and `target_account_id`; exit `0` |
| TC-AC-2.4 | UC-AC-2 primary step 4, UC-AC-7-A7 | integration | P0 | `NODE`; `tok(ISS)` issued before disable | CLI `disable`, then `enable`; call `GET /auth/me` with the old token after each; then login again | Old token `401` after disable and still `401` after enable; `account_enabled` audited; new login `200` |
| TC-AC-2.5 | UC-AC-2 primary step 5 | CLI(unit) + integration | P0 | Active issuer with live token | `reset-password --password-stdin` with a new password | New Argon2id hash; `must_change_password=true` (always); `sessions_valid_after` bumped; one `password_reset` entry; old password gets `401`, new logs in; old token `401` |
| TC-AC-2.6 | UC-AC-2 postconditions, UC-AC-7-A3 | integration + CLI subprocess | P0 | `NODE` running with `tok(ISS)` | Run CLI `disable --username reg1`; immediately call `GET /auth/me` and `POST /documents` with the old token (no restart) | Both `401 unauthenticated`; each CLI state change produced exactly one audit entry |
| TC-AC-2.7 | UC-AC-2-A1 | CLI(unit) | P1 | `D` with operator `op2` | `disable`, `enable`, `reset-password` on `op2` | All exit `0` (the CLI is the only way to manage operators); entries audited |
| TC-AC-2.8 | UC-AC-2-A2 | CLI subprocess | P2 | (a) `D` exists, empty store; (b) `D` absent | `list` | Exit `0`, header or "no accounts"; no file or directory created by the read-only command |
| TC-AC-2.9 | UC-AC-2-A3 | integration | P1 | Active issuer | CLI `disable` then `reset-password` | Two audit entries in that order; account stays disabled; login with the new password is `401 invalid_credentials` |
| TC-AC-2.10 | UC-AC-2-A4 | CLI(unit) | P2 | Empty `D` | `create --role issuer --require-password-change`, and without the flag | Flag sets `must_change_password=true`; default `false` |
| TC-AC-2.11 | UC-AC-2-A5 | CLI(unit) | P2 | Three possible dirs (flag, env, chain) | Run `create`, `list`, `disable`, `enable`, `reset-password` each with `--accounts-dir` plus conflicting env | Every subcommand honours the flag first (order of TC-AC-1.8) |
| TC-AC-2.12 | UC-AC-2-E1 | CLI(unit) | P1 | `D` with `op1` | `disable/enable/reset-password --username ghost1` | Exit `1`, "unknown account"; `HASH(accounts.json)` and audit count unchanged |
| TC-AC-2.13 | UC-AC-2-E2 | CLI(unit) | P1 | Active issuer with a live token | `reset-password` with an 11-cp password | Exit `1`; hash, `must_change_password` and sessions unchanged |
| TC-AC-2.14 | UC-AC-2-E3 | CLI subprocess | P0 | Existing issuer | `reset-password --username reg1 --password Sentinel9PasswordXyz`; same for `create` | Exit `2`; value not echoed; nothing changed |
| TC-AC-2.15 | UC-AC-2-E4 | CLI(unit) | P1 | Variants: corrupt `accounts.json`; insecure perms [POSIX]; `auth.lock` held 10 s | Each of `list`, `disable`, `enable`, `reset-password` | Exit `2` as in TC-AC-1.15, 1.17, 1.22 |
| TC-AC-2.16 | UC-AC-2-E5, UC-AC-2-EC5 | CLI subprocess | P2 | Any `D` | Unknown subcommand `delete`; missing required `--username`; abbreviated option; `delete --username x` | All exit `2`; no `delete` subcommand exists (accounts are never deleted) |
| TC-AC-2.17 | UC-AC-2-E6, UC-AC-23-E1 | CLI(unit) | P0 | `FAULT(audit.append)` after the state change | `disable`, `enable`, `reset-password` on an issuer with live sessions | Each exits `2` with a message that the change was NOT applied; `accounts.json` byte-identical; sessions still valid |
| TC-AC-2.18 | UC-AC-2-E7 | CLI(unit) | P2 | Empty or populated `D` | `disable --username "bad name!"` | Exit `1`, "unknown account" only; the submitted string is not echoed beyond the generic message (D-9) |
| TC-AC-2.19 | UC-AC-2-EC1, UC-AC-23-A2 | CLI(unit) | P0 | Active issuer; `WALL` advanced between calls | `disable` twice, `enable` twice | All exit `0`; an audit entry is written every time (4 entries); every `disable` bumps `sessions_valid_after` strictly forward; `enable` never changes it |
| TC-AC-2.20 | UC-AC-2-EC2 | CLI(unit) + integration | P1 | Exactly one active operator | `disable` that operator; then boot `NODE` | Exit `0` with a warning on stderr that no active operator remains; the next boot logs the zero-active-operator WARNING (UC-AC-4-EC1) |
| TC-AC-2.21 | UC-AC-2-EC3 | CLI(unit) | P2 | 300 accounts, mixed-case input at creation | `list` | All 300 rows printed; usernames lower-case; output parseable (stable column format) |
| TC-AC-2.22 | UC-AC-2-EC4, UC-AC-9-EC4 | integration | P0 | `NODE` with 3 live sessions of `ISS` | CLI `reset-password`; call `GET /auth/me` with each token | All `401`; the user must log in with the new password and then change it (`must_change_password=true`) |
| TC-AC-2.23 | UC-AC-2-EC6 | CLI(unit) | P2 | Any CLI state change | Read the audit entry | `account_id`, `username`, `role` null; `cli_user` equals the OS user name |
| TC-AC-2.24 | UC-AC-2-EC7, UC-AC-6-A6 | integration + CLI subprocess | P1 | `NODE` with username `reg1` locked out (5 failures) | CLI `reset-password --username reg1`; then login `reg1` with the new password; advance `MONO` by `LOGIN_LOCKOUT_S`; login again | After the CLI reset the login is still `429` (in-memory lockout not cleared, L10); after expiry login works |
| TC-AC-2.25 | UC-AC-2-EC8 | CLI subprocess | P1 | Active issuer; 10 rounds | Two CLI processes started together: `disable` and `reset-password` on the same account | Serialised by `auth.lock`; final state equals one of the two serial orders (disabled+reset, or reset+disabled); each action has exactly one audit entry; `audit-verify` exit `0` |

---

## 3. CLI `audit-verify` (UC-AC-3)

Tamper tests operate on a copy of a valid log built through the real writer (at least 10 entries of mixed events) and re-verify with `CLI audit-verify`; they never edit the live log of a running node.

| # | Use Case | Level | Pri | Preconditions | Steps | Expected Result |
| --- | --- | --- | --- | --- | --- | --- |
| TC-AC-3.1 | UC-AC-3 primary | CLI subprocess | P0 | Valid log of N=12 entries | `audit-verify` | Exit `0`; prints entry count `12` and the head `entry_hash` equal to the last line's `entry_hash` |
| TC-AC-3.2 | UC-AC-3 step 2, UC-AC-14-EC1 | unit | P0 | Valid log | Independent re-implementation of the canonical form (sorted keys, no whitespace, per Epic 2 FR-4 / `blockchain_core.canonicalize`) recomputes every `entry_hash`; also compare each line to `canonicalize(entry)+"\n"` | Independent hashes equal the stored ones; line bytes equal the canonical bytes exactly; verifier checks `seq`, `prev_hash`, `entry_hash`, canonical bytes |
| TC-AC-3.3 | UC-AC-3 postconditions | CLI subprocess | P1 | Valid log | `audit-verify`; compare `HASH(audit.log)` and mtime before/after | File not modified; `auth.lock` was taken (SPY) |
| TC-AC-3.4 | UC-AC-3-A1 | CLI subprocess | P1 | (a) `audit.log` absent; (b) empty file | `audit-verify` | Exit `0`, prints `0` entries (whole-file deletion not detectable, OQ-2) |
| TC-AC-3.5 | UC-AC-3-A2 | integration + CLI subprocess [SLOW] | P1 | `NODE` appending entries in a loop (login success/failure) | Run `audit-verify` 20 times during the loop | Every run exit `0` and sees a consistent prefix; never reports a torn tail |
| TC-AC-3.6 | UC-AC-3-A3 | CLI subprocess | P1 | Log with a legitimate `audit_tail_repaired` entry (made via TC-AC-22.1) | `audit-verify` | Exit `0` |
| TC-AC-3.7 | UC-AC-3-E1, UC-AC-14-E1 | CLI subprocess | P0 | Valid log; parametrize the edited field: `username`, `outcome`, `ts`, `status`, `document_hash`, `source_ip` of a MIDDLE line (line 5) | Edit the value in the JSON text (keep it valid JSON and canonical) and run `audit-verify` | Exit `1`; the message names line `5` and `entry_hash mismatch` (assert line number and a stable substring) |
| TC-AC-3.8 | UC-AC-3-E2, UC-AC-14-E2 | CLI subprocess | P0 | Valid log of 12 entries | Delete line 6 | Exit `1`; names line 6 (first line after the gap: `seq`/`prev_hash` mismatch) |
| TC-AC-3.9 | UC-AC-3-E3, UC-AC-14-E3 | CLI subprocess | P0 | Valid log | Swap lines 4 and 5 | Exit `1`; names line 4 (the first line with a wrong `seq`/`prev_hash`) |
| TC-AC-3.10 | UC-AC-3-E4 | CLI subprocess | P0 | Valid log | (a) insert a forged canonical line with an arbitrary `entry_hash` after line 6; (b) insert a line with a correct own hash but wrong `prev_hash`; (c) append a forged line at the end | Each: exit `1`; names the insertion line or the first line after it |
| TC-AC-3.11 | UC-AC-3-E5 | CLI subprocess | P1 | Valid log; parametrize the replaced line 5: not JSON, JSON array, JSON string, object missing `entry_hash`, object with `seq` as string | `audit-verify` | Each: exit `1`; names line 5 |
| TC-AC-3.12 | UC-AC-3-E6, UC-AC-14-E6 | CLI subprocess | P1 | Valid log | Attacker script rewrites ALL entries (changes `username`, recomputes `prev_hash` and `entry_hash` with the canonical algorithm) | `audit-verify` exit `0`: the test PINS documented limitation L6/L1; test name and docstring state it is a limitation, not a defect |
| TC-AC-3.13 | UC-AC-3-E7 | CLI subprocess [POSIX] | P1 | `audit.log` mode `0000`, and separately insecure dir mode | `audit-verify` | Exit `2` |
| TC-AC-3.14 | UC-AC-3-E8, UC-AC-3-EC4 | CLI subprocess | P0 | Valid log; parametrize on line 5: extra space after a colon; keys reordered; `\r\n` ending; `é`-style escape where canonical form uses raw UTF-8; UTF-8 BOM at file start | `audit-verify` | Each: exit `1` at that line (exact canonical bytes required, even though the JSON is semantically unchanged and the hash recomputed over the logical entry would be correct) |
| TC-AC-3.15 | UC-AC-3-E9, UC-AC-3-EC3 | CLI subprocess | P0 | Valid log with the last line's final `\n` removed (torn tail), and a variant with a truncated half line appended | `audit-verify` | Exit `1`; reported as a damaged tail naming the line number and the fragment byte count; message points to `audit-repair` |
| TC-AC-3.16 | UC-AC-3-E9, UC-AC-14-E9 | CLI subprocess | P0 | Valid log where the last COMPLETE line (ends with `\n`) has a wrong `entry_hash` | `audit-verify` | Exit `1`; reported as tampering (hash/format error); the message does NOT suggest `audit-repair` |
| TC-AC-3.17 | UC-AC-3-E10 | CLI(unit) | P1 | Helper holds `auth.lock` beyond 10 s (injected clock) | `audit-verify` | Exit `2` |
| TC-AC-3.18 | UC-AC-3-EC1 | CLI subprocess | P1 | Log with three broken lines (3, 7, 9) | `audit-verify` | Only the first broken entry (line 3) is reported; exit `1` (tamper/damage) is distinct from exit `2` (usage/store error) |
| TC-AC-3.19 | UC-AC-3-EC2 | CLI subprocess | P0 | Valid log of 12 entries | Remove the last 3 complete lines (tail suffix); then remove the whole file | `audit-verify` exit `0` on the shorter chain (and on absence): a dedicated test PINS limitation L6 (AC-11 excludes tail removal); middle deletion/edit/reorder/insert are covered by TC-AC-3.7 to 3.10; runtime regression detection is TC-AC-14.11 |
| TC-AC-3.20 | UC-AC-3-EC5 | unit [SLOW] | P2 | Generated log of 100,000 entries | Verify through the streaming verifier under `tracemalloc` | Passes; peak traced memory stays below a fixed bound (for example 50 MB), proving no whole-file load |
| TC-AC-3.21 | UC-AC-3-EC6 | CLI subprocess | P1 | Valid log with an empty line inserted between lines 5 and 6 | `audit-verify` | Exit `1`; names the blank line as malformed |

---

## 4. Node Boot with the Account Store, Auth-Degraded Mode (UC-AC-4)

Degraded-mode request matrices are specified in section 20; this section covers what boot itself does and logs.

| # | Use Case | Level | Pri | Preconditions | Steps | Expected Result |
| --- | --- | --- | --- | --- | --- | --- |
| TC-AC-4.1 | UC-AC-4 primary | integration | P0 | `D` with 1 operator, 1 issuer, sessions file with one unexpired and one expired session, valid audit log | Boot `NODE`; inspect service state, logs, files | `node.lock` held; permissions checked (POSIX); `format_version==1` accepted; expired session purged and file rewritten; dummy hash created with production parameters [REAL-HASH]; audit last entry verified and head `seq` remembered; no WARNING (operator exists); service not degraded |
| TC-AC-4.2 | UC-AC-4 primary step 6, UC-AC-7-A2 | integration | P0 | Session persisted by a previous node run | Restart `NODE` on the same `D`; use the old token | Unexpired token valid (`200` on `GET /auth/me`); expired token `401` |
| TC-AC-4.3 | UC-AC-4 postconditions, UC-AC-4-EC5 | integration | P0 | Parametrize all store problems of E1 to E4, E8 | Boot `NODE` with each | `open()` never raises; the app starts (only a taken `node.lock` raises); `GET /chain` and `GET /node/info` answer `200`; login or valid-Bearer issuance answers the specific `503` (partial start by design) |
| TC-AC-4.4 | UC-AC-4-A1 | integration | P0 | `D` exists, `accounts.json` absent | Boot; `POST /auth/login`; `POST /documents` with a syntactically valid random token | NOT degraded; zero-operator WARNING logged; login `401 invalid_credentials`; issuance `401 unauthenticated` (store available, token unknown) |
| TC-AC-4.5 | UC-AC-4-A2 | integration | P1 | Only an operator exists | Boot; `POST /documents` with `tok(OP)`; random token | Boot normal without WARNING; random token `401`; operator token `403 forbidden` (no issuer exists, none usable) |
| TC-AC-4.6 | UC-AC-4-A3 | integration | P1 | `audit.log` absent | Boot; perform one login | Treated as empty; first entry `seq=1`, `prev_hash` 64 zeros |
| TC-AC-4.7 | UC-AC-4-A4 | integration | P2 | `sessions.json` absent | Boot; `GET /auth/me` with a random token | Boot succeeds; empty session set; `401` |
| TC-AC-4.8 | UC-AC-4-A5 | integration [POSIX] | P1 | `ACCOUNTS_DIR` points to a missing dir under a writable parent | Boot | Directory created with mode `0700`; node ready; `node.lock` created `0600` |
| TC-AC-4.9 | UC-AC-4-A6, UC-AC-7-A3 | integration | P1 | `NODE` running | Change `accounts.json` externally by temp file plus `os.replace`; make an authenticated request | The node detects the new `(st_ino, st_mtime_ns, st_size)` and reloads without restart |
| TC-AC-4.10 | UC-AC-4-E1, UC-AC-4-EC7 | integration | P0 | `accounts.json` = `{not json`; 20 requests after boot | Boot; log capture at ERROR; call login, `POST /documents` with a valid-looking token, `GET /admin/accounts` with a valid-looking token, `GET /chain` | Node boots degraded; ONE ERROR line naming the file, the parse problem and a hint, no hash or file content; login and the valid-looking Bearer endpoints `503 auth_store_unavailable` with `Retry-After: 5`; `GET /chain` `200`; the corrupt file is never treated as "no accounts" and no `200`/`201` is ever returned on protected routes |
| TC-AC-4.11 | UC-AC-4-E2 | integration | P0 | (a) `accounts.json` with `format_version: 2`; (b) `sessions.json` with `format_version: 2` (parseable) | Boot | (a) degraded; ERROR names the file and the version; responses as TC-AC-4.10. (b) NOT degraded (B-2, UC-AC-4-E2 rev. 3): ERROR names `sessions.json`, the node starts with an empty session set, login works |
| TC-AC-4.12 | UC-AC-4-E3, UC-AC-17-E3 | integration [POSIX] | P0 | Parametrize: `D` `0755`; `accounts.json` `0644`; `sessions.json` `0640`; `audit.log` `0666`; `auth.lock` `0644`; `node.lock` `0644`; each of them as a symlink | Boot with SPY on file reads | Node boots degraded; files are NOT read (SPY: no `open` of the offending store files for content); ERROR names the path and the `chmod` fix; login and valid Bearer `503 auth_store_unavailable` |
| TC-AC-4.13 | UC-AC-4-E4 | integration | P0 | Parametrize the last audit line: wrong `seq`; wrong `entry_hash`; non-canonical bytes; torn fragment without `\n`; unparseable text | Boot; call login, issuance (valid body), `POST /admin/accounts`, `GET /admin/audit`, `GET /auth/me`, `GET /chain` | Audit-degraded: login, issuance after validation, account state changes and `GET /admin/audit` answer `503 audit_unavailable` `Retry-After: 5`; ERROR names the line number and the hint (`audit-verify`; `audit-repair` only for the unterminated fragment); `GET /auth/me` works; rest of node normal |
| TC-AC-4.14 | UC-AC-4-E5 | unit | P1 | Env with invalid Epic 3b values | Build config | `ConfigError` naming the variable; for `ACCOUNTS_DIR` only empty or an existing non-directory (details in TC-AC-18.4, 18.5) |
| TC-AC-4.15 | UC-AC-4-E6, UC-AC-7-EC10, UC-AC-20-A5 | integration | P0 | `sessions.json` unparseable; separately parseable JSON with no version | Boot; use a token issued before; log in | ERROR logged; EMPTY session set; node NOT degraded: old token `401`, new login `200` and the next persist overwrites the file with valid content |
| TC-AC-4.16 | UC-AC-4-E7, UC-AC-18-EC5, UC-AC-24-E1 | integration | P0 | First node running on `D` (own process) | Start a second node process with the same `ACCOUNTS_DIR` | Second process exits at boot with `BootError` naming the `node.lock` path; first node unaffected (still serving); no file in `D` changed (`HASH`); it is a configuration error, not degraded mode |
| TC-AC-4.17 | UC-AC-4-E8, UC-AC-20-A1 | integration [POSIX] | P1 | `ACCOUNTS_DIR` under a non-existent parent, and a read-only parent | Boot | Node boots degraded with ERROR; login `503 auth_store_unavailable`; `GET /chain` `200` |
| TC-AC-4.18 | UC-AC-4-EC1 | integration | P1 | Cases: no operator; only disabled operators; clean shutdown followed by boot with the same state | Boot three times; capture logs | WARNING "no ... operator account ... create one with python -m node.accounts create --role operator" on EVERY boot; the text is "no active operator account exists" (PRD FR-3 and UC-AC-4 step 5 aligned, B-3); assert on the stable substrings `active operator` and `create --role operator` |
| TC-AC-4.19 | UC-AC-4-EC2 | integration [BLOCKED-E6] | P2 | Epic 6 snapshot feature available | Take a snapshot on a node with accounts; restore into a fresh node | Snapshot holds the block list only; the fresh node has no accounts. Until Epic 6 ships: assert the snapshot include-list/code path never references the accounts dir |
| TC-AC-4.20 | UC-AC-4-EC3 | integration [POSIX] | P1 | Accounts dir on a read-only mount or with the write permission removed after boot | Boot; use an existing valid token; then `POST /auth/login` | Reads work (existing token `200`); the first write path (login) answers `503 auth_store_unavailable` |
| TC-AC-4.21 | UC-AC-4-EC4 | integration | P2 | `sessions.json` with sessions older than TTL; `FAULT(sessions.write)` on purge | Boot | Expired sessions invalid; file rewritten when possible; a failing purge write does not abort boot and does not degrade the node |
| TC-AC-4.22 | UC-AC-4-EC6 | integration [WIN] | P2 | Windows host | Boot | Exactly one permission WARNING at start; boot succeeds regardless of ACLs; POSIX-only tests are skipped (see TC-AC-26.8) |
| TC-AC-4.23 | UC-AC-4-EC8, UC-AC-20-EC2 | integration | P1 | Each degraded fixture of TC-AC-4.10 to 4.13 | `GET /node/info`, `GET /metrics/consensus` | Healthy fields unchanged (no account-store field turns the node "unhealthy"); `200` |

---

## 5. Login (UC-AC-5)

| # | Use Case | Level | Pri | Preconditions | Steps | Expected Result |
| --- | --- | --- | --- | --- | --- | --- |
| TC-AC-5.1 | UC-AC-5 primary | integration | P0 | `NODE`, `ISS`; `WALL`=T0; header `Authorization: Bearer garbage` also sent | `POST /auth/login {"username":"reg1","password":<correct>}` | `200`; `token` 43 chars matching `^[A-Za-z0-9_-]{43}$`; `token_type=Bearer`; `expires_at==T0+3600*1000`; `expires_in_s==3600`; `account` has exactly `account_id`, `username`, `role`, `must_change_password`; `Cache-Control: no-store` |
| TC-AC-5.2 | UC-AC-5 postconditions, UC-AC-7-EC1 | integration | P0 | After TC-AC-5.1 | Scan `accounts.json`, `sessions.json`, `audit.log`, logs | No plaintext password or token anywhere; `sessions.json` contains `SHA-256(token)` hex only (no raw token); password hash unchanged unless rehashed |
| TC-AC-5.3 | UC-AC-5 step 8, UC-AC-23-A3 | integration | P1 | `NODE`, `ISS` | Login; read audit | One `login_success` entry with `account_id`, `username`, `role`, `source_ip` (transport), `outcome=success`, `status=200`; session was persisted BEFORE the entry; the username failure counter is reset |
| TC-AC-5.4 | UC-AC-5-A1 | integration | P2 | `ISS` | Login with `Reg1` | `200`; `account.username=="reg1"` (lower-case) |
| TC-AC-5.5 | UC-AC-5-A2 | integration | P1 | `ISS-NEW` | Login | `200`; `account.must_change_password==true`; session is restricted (see TC-AC-9.1) |
| TC-AC-5.6 | UC-AC-5-A3 | integration | P2 | `OP` | Login | `200`; `account.role=="operator"` |
| TC-AC-5.7 | UC-AC-5-A4 | integration [REAL-HASH] | P1 | Account whose stored hash used weaker parameters (t=1, m=8192), correct password known | Login twice | After the first login `accounts.json` holds a hash with the current parameters; the second login verifies against the new hash; responses identical in shape |
| TC-AC-5.8 | UC-AC-5-A5, UC-AC-7-A4 | integration | P1 | `ISS` with 5 live sessions | Sixth login | Login `200`; the oldest session is revoked (`401`), the other four and the new one valid |
| TC-AC-5.9 | UC-AC-5-A6 | integration | P2 | `WALL` frozen | Two logins of `ISS` in the same millisecond | Distinct tokens and distinct `session_id`s in `sessions.json` |
| TC-AC-5.10 | UC-AC-5-E1, UC-AC-5-EC3, UC-AC-5-EC11 | integration | P0 | `ISS`, `ISS-DIS` (correct password known), unknown user | Parametrize: unknown username; wrong password; disabled account + correct password; usernames `ab`, 65 chars, `re g1`, `reg1\n`, `Keg1`; passwords of 11 and 129 cp | Every case returns the byte-identical `401` body (`invalid_credentials`, "Invalid username or password") and the same header set (compare after removing `Date`); no `WWW-Authenticate` difference; out-of-range passwords are `401`, never `422` |
| TC-AC-5.11 | UC-AC-5-E2, UC-AC-5-EC3 | integration [REAL-HASH] | P0 | SPY on the hasher `verify` | Failed login for: unknown user; disabled account; pattern-violating username; 11-cp and 129-cp password; lone-surrogate password; wrong password for a real user | Exactly ONE Argon2id verification per request in every case (dummy hash used where there is no real hash); the verify call count never differs between existing and non-existing users |
| TC-AC-5.12 | UC-AC-5-E2 | integration [REAL-HASH, SLOW] | P1 | `ISS`; use distinct usernames per sample so no lockout is reached (limits raised) | 20+ samples each: unknown-user login vs wrong-password-existing-user login; compare mean latency | No systematic difference beyond Argon2id jitter (for example relative difference of means below 25 % or a non-significant Welch test); marked tolerant to CI noise |
| TC-AC-5.13 | UC-AC-5-E3 | integration | P0 | `NODE` | Parametrize bodies: not JSON; JSON array; JSON string; missing `password`; non-string `username`; unknown extra field; duplicate key `{"username":"a","username":"b","password":"..."}` | Each `422 validation_error`; response and captured logs do not contain the submitted password; the error text has no `input` echo |
| TC-AC-5.14 | UC-AC-5-E4, UC-AC-19-A1 | integration | P0 | SPY on parser and hasher | POST bodies of 4096 and 4097 bytes to `/auth/login` | 4097: `413 payload_too_large` with `Cache-Control: no-store`, parser and hasher never called; 4096: processed (a `401` or `200` as the content dictates) |
| TC-AC-5.15 | UC-AC-5-E5 | integration | P1 | `ISS-DIS` | Login with the correct password | `401 invalid_credentials`; counted as a failure (deque length 1); no session created; best-effort `login_failure` entry (username matches the pattern, so it is stored) |
| TC-AC-5.16 | UC-AC-5-E6 | integration | P0 | Username locked (TC-AC-6.1 setup) | Login | `429 login_rate_limited` with `Retry-After`; hasher verify count 0 for the request |
| TC-AC-5.17 | UC-AC-5-E7 | integration | P0 | `LOGIN_MAX_CONCURRENT_HASHES=1` with the slot held by a blocked hash; `MONO` injected | Login for a valid account until the 2 s wait expires | `503 login_busy` with `Retry-After: 1`; no failure counted for the username or IP; no session; no `login_failure` audit entry |
| TC-AC-5.18 | UC-AC-5-E8, UC-AC-7-E4, UC-AC-20-E3 | integration | P0 | `FAULT(sessions.write)` on login; also `auth.lock.timeout` variant | Login with correct credentials | `503 auth_store_unavailable` with `Retry-After: 5` (`2` for the lock-timeout variant); NO token in the response; no in-memory-only session (a later `GET /auth/me` with any token `401`); retry after the fault clears succeeds |
| TC-AC-5.19 | UC-AC-5-E9 | integration | P2 | `NODE` | `GET /auth/login`; `POST` with `Content-Type: text/plain` and with form encoding | `405`; the others `422 validation_error` from the strict parser |
| TC-AC-5.20 | UC-AC-5-E10, UC-AC-20-primary | integration | P0 | Degraded accounts store (corrupt `accounts.json`); counters inspected | 30 well-formed login attempts | Each `503 auth_store_unavailable` with `Retry-After: 5`; no token; limiter state unchanged (nothing counted) |
| TC-AC-5.21 | UC-AC-5-E11, UC-AC-23-E4 | integration | P0 | `FAULT(audit.append)` on `login_success` | Login with correct credentials | `503 audit_unavailable` `Retry-After: 5`; no token; the just-created session is removed in memory and in `sessions.json` (D-6); account state unchanged |
| TC-AC-5.22 | UC-AC-5-E11 | integration | P1 | `FAULT(audit.append)` plus `FAULT(sessions.write)` on the removal | Login | `503 audit_unavailable`; ERROR logged about the orphan session; the orphan (whose token nobody holds) expires by TTL (no token was disclosed) |
| TC-AC-5.23 | UC-AC-5-E12, UC-AC-6-E5 | integration | P0 | `ISS`; raw request body `{"username":"reg1","password":"\ud800aaaaaaaaaaaa"}` | Login | `401 invalid_credentials` (not `422`, not `500`); dummy-hash path (verify count 1); counted as a failure |
| TC-AC-5.24 | UC-AC-5-E13, UC-AC-6-A8 | integration | P0 | Hook between the first lockout check and slot acquisition that records the 5th failure of the username (lockout starts) | Run the waiting request | `429`; the password is NOT verified (verify count for that request 0) |
| TC-AC-5.25 | UC-AC-5-EC1 | integration | P1 | `NODE` | Failed logins with username `reg1` and with username equal to a mistyped password `Hunter2Hunter2!x y` | Entry 1 stores `username=reg1`; entry 2 stores `username: null`; the password text never appears in the audit |
| TC-AC-5.26 | UC-AC-5-EC2 | integration | P1 | Account with a 12-space password; account with a 128 non-BMP-character password | Login with the exact value, with a trailing space added, with 129 non-BMP characters | Exact value `200`; trailing-space variant `401`; 129 code points `401` (counted in code points after JSON decoding, 128 non-BMP chars valid at about 512 UTF-8 bytes) |
| TC-AC-5.27 | UC-AC-5-EC4 | integration [REAL-HASH, SLOW] | P0 | `LOGIN_MAX_CONCURRENT_HASHES=2`; instrumented hasher counting concurrent calls; `httpx.AsyncClient` | 10 simultaneous logins; meanwhile `GET /node/info` | Max concurrent hash operations is 2; `GET /node/info` answers promptly (latency below a fixed bound); hashing runs on the dedicated executor (thread name), not the default executor; waiters beyond 2 s get `503 login_busy` |
| TC-AC-5.28 | UC-AC-5-EC5 | integration [REAL-HASH, SLOW, POSIX] | P2 | Child process running `NODE` | Fire 10 concurrent logins; sample peak RSS (`ru_maxrss`) before/after | Extra peak memory stays near `2 x 64 MiB` (plus a documented tolerance), not `10 x 64 MiB` |
| TC-AC-5.29 | UC-AC-5-EC6, UC-AC-17-EC4 | integration | P0 | Log capture at DEBUG; `NODE` | Login; then `GET /auth/me?token=<token>` and `POST /documents` with the token in the JSON body only | Token appears in no log line, audit entry, or later response; query-string and body tokens are not accepted (`401`) |
| TC-AC-5.30 | UC-AC-5-EC7 | integration | P1 | `TestClient(client=(ip, port))` with two different addresses | Login of `ISS` from IP A and IP B (the second sends `X-Forwarded-For: 198.51.100.7`) | Two sessions; each `login_success` has the respective transport `source_ip`, never the XFF value |
| TC-AC-5.31 | UC-AC-5-EC8 | integration | P0 | `NODE` running; account added by an external `os.replace` of `accounts.json` (as the CLI would) | Login for the new account, no restart | `200` (reload by change key) |
| TC-AC-5.32 | UC-AC-5-EC9, UC-AC-20-EC6 | integration | P1 | Outdated hash plus `FAULT(rehash.write)` | Login | `200`; old hash retained in the file; WARNING logged; node NOT degraded (next login still works) |
| TC-AC-5.33 | UC-AC-5-EC10, UC-AC-19-E3 | integration | P1 | Valid credentials | Login with `Authorization` headers: expired token; malformed value; two headers | Result depends only on the credentials (`200`); never `401 unauthenticated` |
| TC-AC-5.34 | UC-AC-5-EC11 | integration | P1 | `ISS` | Login as `Reg1`; five logins with `Keg1` | First `200` as `reg1`; the Kelvin variants go to the `"<invalid>"` bucket, each `401`; the bucket locks after 5 and `reg1` is not affected |
| TC-AC-5.35 | UC-AC-5-EC12 | integration | P2 | Account whose 128-cp non-BMP password is sent as `\uXXXX\uXXXX` escapes (about 1.5 KiB body) | Login | Within the 4 KiB cap; processed; `200` for the correct password |
| TC-AC-5.36 | UC-AC-5-EC13, UC-AC-6-E6 | integration | P1 | Locked username; `HASH(audit.log)` noted; slot exhaustion for the `login_busy` variant | 50 refused `429` attempts; one `503 login_busy` | Audit entry count unchanged; limiter state (deque lengths, lock expiry) unchanged |

---

## 6. Login Rate Limiting and Lockout (UC-AC-6)

Defaults unless stated: 5 failures per username, 20 per IP, window 300 s, lock 900 s, injected `MONO`, `TestClient(client=(ip, port))` for the transport address. Limiter unit tests drive `LoginLimiter` directly with the injected clock.

| # | Use Case | Level | Pri | Preconditions | Steps | Expected Result |
| --- | --- | --- | --- | --- | --- | --- |
| TC-AC-6.1 | UC-AC-6 primary, UC-AC-6-E2 | integration | P0 | `ISS` (`reg1`); IP A | 5 wrong-password logins; then the 6th with the CORRECT password; advance `MONO` 900 s; login with the correct password | First 5 `401`; 6th `429 login_rate_limited` with integer `Retry-After` in 1..900 and the error envelope, hasher verify count 0 for the 6th; after 900 s `200`; username counter reset by the success |
| TC-AC-6.2 | UC-AC-6 postconditions, UC-AC-6-A3 | integration | P0 | After TC-AC-6.1 and, separately, 4 failures then success | Inspect limiter state; failure for another username from IP A; failure for `reg1` from IP B | Success resets only the username deque (next failure counts 1) while the IP deque keeps its entries; other usernames and IPs never affected |
| TC-AC-6.3 | UC-AC-6 step 2, UC-AC-13-EC6 | integration | P1 | Trigger a username lockout then 20 refused attempts | Read audit | Exactly one `login_lockout` entry for the lockout start; none per refused attempt |
| TC-AC-6.4 | UC-AC-6-A1 | integration | P0 | IP A; 20 distinct usernames (each at most 4 failures so no username lock interferes) | 20 failed logins from A; then login of a valid user from A; then from IP B | A is locked for 900 s: any username including a valid one gets `429`; B unaffected |
| TC-AC-6.5 | UC-AC-6-A2 | integration | P0 | Username `ghost-user` does not exist | 5 failures then a 6th | Same lockout and a `429` body byte-identical in shape to the real-account case (limiter does not reveal existence) |
| TC-AC-6.6 | UC-AC-6-A4, UC-AC-9-E1, UC-AC-17-EC6 | integration | P0 | `tok(ISS)`; threshold 5 | 5 change-password calls with wrong `current_password`; 6th with the correct one | First 5 `403 invalid_current_password`, each incrementing the username and IP trackers and audited as `login_failure` with `error_code=invalid_current_password` and no password; 6th `429 login_rate_limited` BEFORE the current password is verified (hasher verify 0) |
| TC-AC-6.7 | UC-AC-6-A5 | unit | P0 | Lockout started at `t=L` | Probe at `L+899 s` and `L+900 s`; then 5 failures | `L+899`: still `429`; `L+900`: unlocked, correct password logs in; counting starts from an empty deque |
| TC-AC-6.8 | UC-AC-6-A7 | integration | P1 | Pattern-violating usernames: 200 chars, with spaces, `Keg1`, `reg1\n`, `a` | 5 failed logins using these | All share the single `"<invalid>"` bucket (state key count does not grow with distinct raw strings); the bucket locks after 5 for ALL pattern-violating usernames; valid usernames unaffected; each took the dummy-hash path |
| TC-AC-6.9 | UC-AC-6-A8 | integration [SLOW] | P0 | Threshold 5, `LOGIN_MAX_CONCURRENT_HASHES=2`; instrumented hasher | 12 simultaneous wrong-password logins for one username | Number of password verifications performed is at most `5 + 2`; the rest are `429`; lockout checked before AND after the slot |
| TC-AC-6.10 | UC-AC-6-E1, UC-AC-6-EC9 | integration | P0 | Locked username | Request at lock+10 s, +100 s, +899 s; also IP and username both locked with different remaining times | `Retry-After` decreases and is never `0` or negative while locked; present on every `429`; both locked: the LARGER remaining value |
| TC-AC-6.11 | UC-AC-6-E3 | unit | P0 | `LoginLimiter`, `MONO` | Parametrize timelines: failures at 0,100,200,250,299; at 0,100,200,250,300 (+ one at 301); four failures, advance 301 s, one failure | Locks at 299; does NOT lock at 300, but locks after the extra failure at 301 (`301-100<300`); four failures then 301 s then one failure: no lock |
| TC-AC-6.12 | UC-AC-6-E4 | integration | P1 | Locked username | 100 refused attempts during the lock; observe lock end | Lock end unchanged (not postponed); deque length stays 0 |
| TC-AC-6.13 | UC-AC-6-E5 | integration | P0 | Threshold 5 | Per case 6 requests: `413` oversize body; `422` malformed incl. duplicate-key body; `503 login_busy`; `503 auth_store_unavailable`; `429`; then lone-surrogate and pattern-violating-username `401`s | The first five kinds never enter any deque (no lockout); lone-surrogate and pattern-violating `401`s DO count |
| TC-AC-6.14 | UC-AC-6-EC1 | unit | P1 | `LOGIN_MAX_TRACKED_KEYS=100`; then default 10000 | Fail 101 distinct usernames; then 10,001 at default; lock one key then evict it | Tracker size never exceeds the bound; the oldest UNLOCKED key is evicted, so a locked key survives a flood of new keys (amended after the wave-1 security review, M-4); only when every tracked key is locked is the one whose lock ends first evicted |
| TC-AC-6.15 | UC-AC-6-EC2 | integration | P2 | Locked username | Restart `NODE` (new process state, same `D`) | Limiter state is gone: the username can attempt again (L3) |
| TC-AC-6.16 | UC-AC-6-EC4, UC-AC-15-EC5 | integration | P1 | `reg1` locked from IP A; one finalized document | From IP B login `reg1`; CLI `list`; `GET /documents/{hash}`, `GET /chain` from A | B gets `429` for that username; CLI works; public verification endpoints stay `200` (they never consult the limiter) |
| TC-AC-6.17 | UC-AC-6-EC5 | integration [SLOW] | P1 | `ISS`; 5 simultaneous wrong logins in threads | Run once, repeat 20 times | At most one `login_lockout` entry per lockout; failure count exactly 5 (no double count, no lost count) |
| TC-AC-6.18 | UC-AC-6-EC6 | integration | P2 | `LOGIN_MAX_FAILURES_PER_USERNAME=1` | One failure then the correct password | First failure locks; second attempt `429` |
| TC-AC-6.19 | UC-AC-6-EC7 | integration | P1 | `ISS` | Failures alternating `reg1`, `Reg1`, `REG1` (5 total) | One shared key: lock after the 5th |
| TC-AC-6.20 | UC-AC-6-EC8, UC-AC-10-E2 | integration [BLOCKED-E6] | P2 | Epic 6 per-IP limiter delivered | Exceed the Epic 6 limit and the login limit in turn | Either limiter may answer `429` first; the login limiter is independent; ordering tests are Epic 6's (documented; skipped until delivery) |
| TC-AC-6.21 | UC-AC-6-EC10, UC-AC-25-A1 | compose E2E [COMPOSE] | P2 | 4-node compose, ports published on `127.0.0.1` | 20 failed logins from two different host clients | Per-IP lockout behaves as global (bridge-gateway IP seen); README documents it (check in TC-AC-21.11) |
| TC-AC-6.22 | UC-AC-6-EC11 | unit | P2 | `LoginLimiter` | Lock a key; at lock+899 s send one (refused, not counted) attempt; at lock+900 s send 5 failures | Locks again after exactly 5 new failures (the refused one never counted) |

---

## 7. Session Lifecycle (UC-AC-7)

| # | Use Case | Level | Pri | Preconditions | Steps | Expected Result |
| --- | --- | --- | --- | --- | --- | --- |
| TC-AC-7.1 | UC-AC-7 primary | integration | P0 | `WALL`=t0, TTL 3600 s, `ISS` | Login; `GET /auth/me` at t0+10 s, +1800 s, +3599 s; then at t0+3600 s call `GET /auth/me`, `POST /documents`, `POST /auth/logout` | Earlier calls `200` with the SAME `expires_at` (use never extends); at t0+TTL each is `401 unauthenticated` with `WWW-Authenticate: Bearer` |
| TC-AC-7.2 | UC-AC-7 postconditions, UC-AC-7-EC8 | integration | P1 | Expired session in `sessions.json`; 50 accounts x 5 sessions | Login (purge) and boot (purge) | Expired entries removed at the next login and at boot; file size bounded by accounts x cap |
| TC-AC-7.3 | UC-AC-7-A1 | integration | P0 | Session with `expires_at=E` | Request at `E-1 ms` and at `E` | `200` then `401` |
| TC-AC-7.4 | UC-AC-7-A2 | integration | P0 | Login, then restart `NODE` | Use the token; use an expired token | Unexpired `200`; expired `401` |
| TC-AC-7.5 | UC-AC-7-A3 | integration + CLI subprocess | P0 | `NODE` running with `tok(ISS)`; parametrize CLI `disable` and `reset-password` | Run CLI; next authenticated request | `401` with no restart; re-read happened under `auth.lock` because the change key changed |
| TC-AC-7.6 | UC-AC-7-A4 | integration | P1 | `MAX_SESSIONS_PER_ACCOUNT=5`, also 1; second account `ISS2` with a session | Six logins of `ISS` | Token 1 `401`; tokens 2 to 6 `200`; `ISS2`'s session unaffected |
| TC-AC-7.7 | UC-AC-7-A5, UC-AC-9-A3 | integration | P0 | `ISS` with 3 sessions | `POST /auth/change-password` with one of them | `204`; all three (including the presenting one) are `401` afterwards |
| TC-AC-7.8 | UC-AC-7-A6, UC-AC-12-A4 | integration | P0 | `OP`; `ISS` with sessions | `POST /admin/accounts/{ISS}/disable` and (separately) `.../reset-password` | Target's tokens `401` at their next request |
| TC-AC-7.9 | UC-AC-7-A7 | integration | P0 | See TC-AC-2.4 | Disable, enable | Old token still `401`; new login `200` |
| TC-AC-7.10 | UC-AC-7-A8 | integration | P1 | `sessions_valid_after=S` after a revocation | Login after S | New session valid (`created_at >= S`) |
| TC-AC-7.11 | UC-AC-7-A9, UC-AC-8-E4, UC-AC-10-E9 | integration | P0 | Parametrize store state: available / unavailable (corrupt `accounts.json`) | Request with: unknown valid-syntax token; no header; malformed header, on `GET /auth/me` | Store available: `401`; store unavailable: valid-syntax token `503 auth_store_unavailable` `Retry-After: 5` (never `401`, never `200`); missing or malformed header stays `401` |
| TC-AC-7.12 | UC-AC-7-E1 | integration | P0 | Random 43-char token; an expired token; a revoked token | Same protected call with each | All three responses identical (status, body, `WWW-Authenticate`) |
| TC-AC-7.13 | UC-AC-7-E2 | integration | P0 | Session of `ISS`, then account disabled | Call | `401 unauthenticated` (not `403`) |
| TC-AC-7.14 | UC-AC-7-E3 | integration | P1 | Account removed from `accounts.json` by hand while session exists | Call | `401 unauthenticated` |
| TC-AC-7.15 | UC-AC-7-E5 | integration | P0 | Valid token | `GET /auth/me?token=T`; `POST /documents` with `{"token":"T",...}`; header absent | Treated as no credential: `401` |
| TC-AC-7.16 | UC-AC-7-E6, UC-AC-8-E3, UC-AC-10-EC3, UC-AC-10-EC4 | integration | P0 | Valid token T; SPY on store reads | Parametrize headers: `Basic xxx`; `Bearer` (no token); `Bearer` followed by one trailing space and nothing else; `Bearer`, two spaces, then `T`; `Bearer T` followed by one trailing space; token of 42 and 44 chars; token with `+` or `.`; token with a newline; two `Authorization` headers both valid; and accepted ones: `bearer T`, `BEARER T` | Rejected variants: `401` + `WWW-Authenticate: Bearer`, no store access (SPY 0), no `500`; `bearer`/`BEARER` accepted (`200`) |
| TC-AC-7.17 | UC-AC-7-EC1 | integration | P0 | `sessions.json` content known | Grep for raw token; present `token_hash` from the file as the Bearer value | Raw token absent; the stored hash value does NOT authenticate (`401`) |
| TC-AC-7.18 | UC-AC-7-EC3 | unit/integration | P1 | `WALL` controlled | Revocation at `now_ms=N`; a session created at `N`, one at `N+1` | `sessions_valid_after==N+1`; session at `N` invalid, session at `N+1` valid |
| TC-AC-7.19 | UC-AC-7-EC4 | integration | P2 | `WALL` stepped back after a revocation | Create session after the step; use an old session whose `expires_at` is in the future | New session invalid until the clock passes `sessions_valid_after`; old session stays valid longer than TTL; test pins documented limitation L8 |
| TC-AC-7.20 | UC-AC-7-EC5, UC-AC-24-A2 | integration | P0 | Valid `accounts.json`; external writer replaces it via temp file + `os.replace` with IDENTICAL size and restores the old `mtime_ns` (`os.utime`) but different content (for example an account added with a same-length username) | Authenticated request in `NODE` | Reload is detected through a changed `st_ino`/file id; new content visible |
| TC-AC-7.21 | UC-AC-7-EC6 | integration [SLOW] | P1 | 50 concurrent requests with one token around `expires_at` | Advance clock across the expiry while requests run | Monotonic decisions: after any request saw `401` no later request sees `200` for that token |
| TC-AC-7.22 | UC-AC-7-EC7 | integration | P1 | Account at `MAX-1` sessions | Two simultaneous logins | Exactly `MAX_SESSIONS_PER_ACCOUNT` active sessions afterwards |
| TC-AC-7.23 | UC-AC-7-EC9, UC-AC-8-E5, UC-AC-8-EC5 | integration | P1 | `FAULT(sessions.write)` during logout; token T | `POST /auth/logout`; `GET /auth/me`; restart node | Logout answers `503 auth_store_unavailable`; token already dead in memory (`401`); after restart the session MAY reappear until TTL (test pins limitation L9) |

---

## 8. Logout and Who-Am-I (UC-AC-8)

| # | Use Case | Level | Pri | Preconditions | Steps | Expected Result |
| --- | --- | --- | --- | --- | --- | --- |
| TC-AC-8.1 | UC-AC-8 primary step 1, UC-AC-8-EC3 | integration | P0 | `tok(ISS)` | `GET /auth/me` | `200` with exactly `account_id`, `username`, `role`, `must_change_password`, `expires_at`; no `password_hash`, `sessions_valid_after`, token or token hash (key allow-list assertion) |
| TC-AC-8.2 | UC-AC-8 primary steps 2-3, postconditions | integration | P0 | Two sessions of `ISS` (tokens T1, T2) | `POST /auth/logout` with T1 (with and without a small body); then T1 on every protected endpoint; T2 | `204` with no body; `sessions.json` updated; one `logout` audit entry; T1 `401` everywhere; T2 still `200` |
| TC-AC-8.3 | UC-AC-8-A1, UC-AC-9-A4 | integration | P1 | `tok(ISS-NEW)` | `GET /auth/me`, `POST /auth/logout` | Both allowed (`200`, `204`) while `must_change_password=true` |
| TC-AC-8.4 | UC-AC-8-A2 | integration | P2 | `tok(OP)` | `GET /auth/me`, logout | `role=="operator"`; `204` |
| TC-AC-8.5 | UC-AC-8-A3 | integration | P1 | SPA-style new client with the stored token | `GET /auth/me`; after expiry again | `200` restores state; `401` with `WWW-Authenticate: Bearer` after expiry (contract the SPA relies on) |
| TC-AC-8.6 | UC-AC-8-A4 | integration | P1 | 5 sessions | Logout one | Only that token dies; the other four stay `200` |
| TC-AC-8.7 | UC-AC-8-A5, UC-AC-8-EC6, UC-AC-20-A4 | integration | P0 | `FAULT(audit.append)` (audit-only degradation) | `POST /auth/logout`; `GET /auth/me` on another session | `204` (best-effort `logout` entry), ERROR logged; `GET /auth/me` `200` |
| TC-AC-8.8 | UC-AC-8-E1 | integration | P0 | Token already logged out | `POST /auth/logout` again | `401 unauthenticated` (not `204`) |
| TC-AC-8.9 | UC-AC-8-E2 | integration | P0 | Invalid, expired, revoked and missing tokens | Both endpoints | `401` + `WWW-Authenticate: Bearer`; no audit entry written; the unauthenticated counter increments (for the rate-limited WARNING) |
| TC-AC-8.10 | UC-AC-8-E6 | integration | P1 | No token | `POST /auth/logout` with a 4097-byte body | `413 payload_too_large` with `Cache-Control: no-store` (size before authentication) |
| TC-AC-8.11 | UC-AC-8-EC1 | integration | P1 | `tok(ISS)`; CLI `reset-password` | `GET /auth/me` with the old token | `401` (session revoked), never a stale `must_change_password` value |
| TC-AC-8.12 | UC-AC-8-EC2 | integration | P2 | `tok(ISS)` | Logout with bodies: malformed JSON; duplicate keys; 4 KiB; 4097 bytes | Up to 4096 bytes ignored, `204`; 4097 bytes `413` |
| TC-AC-8.13 | UC-AC-8-EC4, UC-AC-10-EC6 | integration [SLOW] | P0 | Log capture; `MONO` controlled; audit entry count noted | 10,000 requests with random tokens across `/auth/me` and the protected endpoints, spread over 130 s of `MONO` | Zero audit entries added; memory growth bounded (tracemalloc delta below a fixed bound); exactly one WARNING line per 60 s window with the counter; the line contains no token or header value |

---

## 9. Change Password and Forced Password Change (UC-AC-9)

| # | Use Case | Level | Pri | Preconditions | Steps | Expected Result |
| --- | --- | --- | --- | --- | --- | --- |
| TC-AC-9.1 | UC-AC-9 primary steps 1-2, 5; UC-AC-9-E7; UC-AC-9-E8 | integration | P0 | `ISS-NEW` (must change); also an operator with the flag | Login; call `GET /auth/me`, `POST /auth/logout` (allowed); then `POST /documents` (valid body) and each `/admin/*` route incl. `GET /admin/audit` | Allowed ones succeed; every other call `403 password_change_required` (not `forbidden`, not `401`); no `WWW-Authenticate`; operator-role session with the flag gets the same code BEFORE the role check; best-effort `authz_denied` entry written |
| TC-AC-9.2 | UC-AC-9 primary steps 3-5, postconditions | integration | P0 | `tok(ISS-NEW)`; initial password P0 | `POST /auth/change-password {"current_password":P0,"new_password":P1}`; old token; login with P1; `POST /documents` | `204`; hash replaced, `must_change_password=false`, `sessions_valid_after=now_ms+1`, `updated_at` set, `password_changed` entry in the same critical section; old token `401`; login with P1 shows flag `false`; issuance now allowed (not `401`/`403`); P0 login `401` |
| TC-AC-9.3 | UC-AC-9-A1, UC-AC-9-A3 | integration | P1 | `ISS` with flag false and 3 sessions | Change password from one session | `204`; all 3 sessions revoked including the presenting one |
| TC-AC-9.4 | UC-AC-9-A2 | integration | P1 | `OP` | Change own password | `204`; same behaviour as issuers |
| TC-AC-9.5 | UC-AC-9-E1 | integration | P0 | `tok(ISS)` | Wrong `current_password` | `403 invalid_current_password` (not `401`); session stays valid; no state change; counted for the session username and IP; `login_failure` audited with `error_code=invalid_current_password` |
| TC-AC-9.6 | UC-AC-9-E2, UC-AC-9-E11, UC-AC-17-E2 | integration | P0 | `tok(ISS)`; sentinel passwords | New password: 11 cp; 129 cp; equal to the username; lone surrogate `\ud800...` in `new_password`; lone surrogate in `current_password` | Each `422 validation_error`; response and logs echo neither password; hash and sessions unchanged; not counted as a lockout failure |
| TC-AC-9.7 | UC-AC-9-E3 | integration | P0 | Username locked via 5 wrong change attempts | `POST /auth/change-password` with the CORRECT current password | `429 login_rate_limited` with `Retry-After`; hasher verify count 0 |
| TC-AC-9.8 | UC-AC-9-E4, UC-AC-19-E4 | integration | P0 | No token / invalid token | `POST /auth/change-password` with an INVALID body (malformed JSON, duplicate keys) | `401 unauthenticated`, not `422` (authentication before parsing) |
| TC-AC-9.9 | UC-AC-9-E5 | integration | P1 | `tok(ISS)` | Bodies: 4097 bytes; unknown field; duplicate key; missing field; `Content-Type: text/plain` | `413` for oversize; others `422 validation_error` |
| TC-AC-9.10 | UC-AC-9-E6 | integration | P1 | `FAULT(accounts.write)` | Valid change | `503 auth_store_unavailable`; password unchanged; sessions valid |
| TC-AC-9.11 | UC-AC-9-E9, UC-AC-9-EC7, UC-AC-23-E1 | integration | P0 | `FAULT(audit.append)` on `password_changed`; `tok(ISS)` | Valid change | `503 audit_unavailable` `Retry-After: 5`; `accounts.json` byte-identical to before; `must_change_password` unchanged; NO session revoked (the token still works); no in-memory purge |
| TC-AC-9.12 | UC-AC-9-E10, UC-AC-9-EC1 | integration | P1 | `tok(ISS)`; password P | (a) `new_password == P`; (b) `P` with changed case; (c) `P` plus one trailing character | (a) `422 validation_error` after the current password was verified, nothing changes, not counted as a failure; (b) and (c) `204` |
| TC-AC-9.13 | UC-AC-9-E12 | integration | P1 | Slot held, `MONO` advanced 2 s | Change password | `503 login_busy` `Retry-After: 1`; nothing counted |
| TC-AC-9.14 | UC-AC-9-EC2 | integration [SLOW] | P0 | `ISS` token T; 20 rounds | Two concurrent change-password calls with T to different new passwords | One `204`; the other `401` (session revoked) or `403 invalid_current_password`; the final password is exactly one of the two, never a mixture; one `password_changed` entry |
| TC-AC-9.15 | UC-AC-9-EC3, UC-AC-10-EC2 | integration | P1 | Pause hook inside `POST /documents` after authentication | Start issuance with token T; change password (revokes T) while paused; resume | Issuance completes entirely and is audited (`issue_requested` + `issue_result`) or is refused at authentication; never half state |
| TC-AC-9.16 | UC-AC-9-EC5, UC-AC-5-EC12 | integration | P1 | `tok(ISS)` | Two 128-cp non-BMP passwords written as `\uXXXX\uXXXX` (about 3.1 KiB body); a body of exactly 4096 and of 4097 bytes | The 3.1 KiB body is accepted (`204`); 4096 processed; 4097 `413` |
| TC-AC-9.17 | UC-AC-9-EC6 | integration | P1 | After a change | Login with old and new password; read audit | Old `401`, new `200`; `password_changed` entry carries `account_id`, `username`, `role`, `source_ip` |

---

## 10. Issue a Document as an Authenticated Issuer, `POST /documents` (UC-AC-10)

Epic 3 expectations (bodies, statuses, acknowledgments) come from the existing Epic 3 fixtures (`consensus_network_test_cases.md` section 4); only the new authentication and audit behaviour is specified here.

| # | Use Case | Level | Pri | Preconditions | Steps | Expected Result |
| --- | --- | --- | --- | --- | --- | --- |
| TC-AC-10.1 | UC-AC-10 primary | integration | P0 | `NODE` ready, `tok(ISS)`, valid `{hash, metadata}` | `POST /documents` | Epic 3 accepted/queued acknowledgment, byte-identical in shape to the pre-epic fixture; record queued and signed with the institution's `IssuerKeyPair`; `issuer_id` is the institution's; record has no account data |
| TC-AC-10.2 | UC-AC-10 steps 1-8, UC-AC-10-EC11, UC-AC-11-EC1 | integration | P0 | Ordered SPY events on size check, authentication, role check, `parse_strict`, `issue_requested` append, readiness, `submission_lock` section, signer, queue, `issue_result` append | One successful issuance | Event order is exactly: size, authn, must-change check, role, parse+validate, `issue_requested`, readiness, lock section (duplicate, mempool, sign, queue), `issue_result`; appends occur while `submission_lock` is NOT held; the lock section contains no `await` (static check reusing the Epic 3 invariant test) |
| TC-AC-10.3 | UC-AC-10-A1, UC-AC-15-A1 | compose E2E / `PBFT4` | P0 | PBFT mode, node2 not primary; `tok(ISS)` on node2 | Issue at node2 | Node2 authenticates, signs, `forward_record`s the signed record; the primary sees no account; block finalizes on all 4; `issue_requested`/`issue_result` exist ONLY on node2 |
| TC-AC-10.4 | UC-AC-10-A2, UC-AC-15-A2 | compose E2E / `POW4` | P1 | PoW mode | Issue at node2 | Queued in node2's mempool, mined, adopted by all four; same authorization |
| TC-AC-10.5 | UC-AC-10-A3, UC-AC-10-E6 | integration | P0 | `tok(OP)` | `POST /documents` | `403 forbidden` (operator may use `/admin/*` but not this endpoint) |
| TC-AC-10.6 | UC-AC-10-A4, UC-AC-15-A3 | PBFT4 / integration | P1 | Account `reg1` and its token exist on node1 only | Same token on `POST /documents` at node2; login of `reg1` at node2 | `401 unauthenticated`; `401 invalid_credentials` (no replication) |
| TC-AC-10.7 | UC-AC-10-E1 | integration | P0 | No token, 1 MiB+1 body | `POST /documents` | `413 payload_too_large` (size first, even without credentials); no audit entry |
| TC-AC-10.8 | UC-AC-10-E3 | integration | P0 | Valid body | Parametrize credentials: no header; `Basic`; empty token; wrong length; bad characters; extra whitespace; two headers; unknown token hash; expired; revoked by logout / by password change / by CLI disable / by reset; token of a disabled account; token of a removed account | Every case `401 unauthenticated` with `WWW-Authenticate: Bearer`, the SAME message, no audit entry; counter only in the rate-limited WARNING |
| TC-AC-10.9 | UC-AC-10-E4, UC-AC-10-EC5 | integration | P0 | Not-ready node; duplicate hash exists | No token + each: missing `hash`; bad hash pattern; oversized metadata; extra `signature`; duplicate JSON key; duplicate hash body; valid body on the not-ready node; also an EXPIRED token with an invalid body | Always `401` (never `422`, `409`, `503 not_ready`); nothing about validation rules, duplicates or readiness leaks |
| TC-AC-10.10 | UC-AC-10-E5 | integration | P0 | `ISS-NEW` token and an operator with the flag | `POST /documents` with a valid body | `403 password_change_required`; best-effort `authz_denied` entry with `document_hash` null; no `issue_requested` |
| TC-AC-10.11 | UC-AC-10-E6, UC-AC-11-A2 | integration | P0 | `tok(OP)` | `POST /documents` with a valid body and with an invalid body | `403 forbidden` in both; `authz_denied` with `account_id`, `username`, `role`, `source_ip`, `document_hash` null; no `issue_requested` |
| TC-AC-10.12 | UC-AC-10-E7 | integration | P0 | `tok(ISS)`; Epic 3 fixtures | Bodies: bad hash pattern; oversized metadata; `signature`, `issuer_id`, `account_id` fields; duplicate JSON key; then valid bodies against: not ready; duplicate hash; full mempool; unregistered issuer from primary; non-primary without primary; view change in progress | The 422 cases give `422 validation_error` with NO audit entry; the others give statuses/bodies/`Retry-After` identical to Epic 3 FR-22 fixtures, each with an `issue_requested`/`issue_result` pair |
| TC-AC-10.13 | UC-AC-10-E8 | integration | P1 | Operator and must-change tokens | Compare `401` and `403` responses | `403` responses carry no `WWW-Authenticate`; differ from `401` in status and code |
| TC-AC-10.14 | UC-AC-10-E9, UC-AC-20-E5 | integration | P0 | Accounts store unavailable; SPY on signer and mempool | Valid-syntax Bearer + INVALID body; valid-syntax Bearer + valid body; malformed header | First two: `503 auth_store_unavailable` `Retry-After: 5` (never `422`); malformed header `401`; nothing signed or queued |
| TC-AC-10.15 | UC-AC-10-E10 | integration | P0 | `FAULT(audit.append)` (or audit-degraded); SPY on signer, mempool, `forward_record` | `POST /documents` valid body; then invalid body | Valid: `503 audit_unavailable` `Retry-After: 5`, signer, mempool and forward never called, chain and mempool unchanged; invalid body: still `422` (validation precedes the append) |
| TC-AC-10.16 | UC-AC-10-E11 | integration | P0 | Node not ready (`accepting=false`) | Authenticated issuer posts an invalid body, then a valid body | Invalid: `422` (D-1); valid: `503 not_ready` with an `issue_requested`/`issue_result` pair |
| TC-AC-10.17 | UC-AC-10-EC1 | integration | P0 | Valid token T | `POST /documents?token=T` and `{"token":T,...}` without header | `401`; the token is not in any log line (request-line redaction) |
| TC-AC-10.18 | UC-AC-10-EC2, UC-AC-12-EC6 | integration | P1 | Pause hook after authentication; CLI `disable` while paused | Resume | In-flight request completes and is audited; the NEXT request with the same token is `401` |
| TC-AC-10.19 | UC-AC-10-EC7 | integration | P1 | SPY on the hasher | 100 issuances | Argon2id is never invoked on the issuance path; authentication cost is one dictionary lookup plus one `os.stat` per request |
| TC-AC-10.20 | UC-AC-10-EC7 | integration [SLOW] | P2 | NFR-P2 benchmark harness | Measure latency with and without authentication enabled (token obtained before the timed region) | p95 overhead below 5 ms; fsync latency of the two audit appends reported separately with NFR-P2 |
| TC-AC-10.21 | UC-AC-10-EC8 | integration | P1 | Zero issuer accounts (operators exist, then none) | `POST /documents` with random and operator tokens | Random token `401` (not `403`, not `503`); operator token `403` |
| TC-AC-10.22 | UC-AC-10-EC10 | integration | P1 | `tok(ISS)`; CLI `reset-password`; then login + forced change | `POST /documents` at each stage | Old token `401`; after login `403 password_change_required`; after the change issuance works |
| TC-AC-10.23 | UC-AC-10-EC12 | integration | P1 | `tok(OP)`; SPY on `parse_strict` and body receive | `POST /documents` with an invalid or oversized-within-limit body | `403 forbidden`; the body is never read or parsed |

---

## 11. Audit of Issuance, `issue_requested` / `issue_result`, Fail-Closed (UC-AC-11)

| # | Use Case | Level | Pri | Preconditions | Steps | Expected Result |
| --- | --- | --- | --- | --- | --- | --- |
| TC-AC-11.1 | UC-AC-11 primary | integration | P0 | `tok(ISS)`, fresh log | One successful `POST /documents` | Two entries with the SAME `request_id` (UUID4): `issue_requested` (`outcome=requested`, fields `account_id`, `username`, `role`, `document_hash`, `ts`, `source_ip`) then `issue_result` (`outcome=accepted`, `status`=2xx code, `error_code` null); `seq` consecutive; `audit-verify` exit `0` |
| TC-AC-11.2 | UC-AC-11-EC10, UC-AC-14-EC1 | unit | P0 | SPY on `os.write`, `os.fsync`, open flags | Append one entry | One `os.write` of `canonicalize(entry)+b"\n"` on an `O_APPEND` descriptor; `fsync` after; performed under `auth.lock` |
| TC-AC-11.3 | UC-AC-11-A1, UC-AC-10-A5 | integration | P0 | Parametrize outcome: success; `503 not_ready`; `chain_invalid`; `no_primary`; `409 duplicate_hash`; `503 mempool_full`; `403 unregistered_issuer` (from primary); `503 not_primary`; view-change `503` | One request per case, then read the audit | Each yields `issue_requested` followed by `issue_result` with the same `request_id`, the exact HTTP `status` and `error_code`; `outcome` per D-3: 2xx `accepted`, 4xx `rejected`, 5xx `error` |
| TC-AC-11.4 | UC-AC-11-A2 | integration | P0 | Operator token and must-change token on `POST /documents`; issuer token on `/admin/accounts`; operator disable of an operator account | Each denied call | One `authz_denied` entry per `403` (best effort) and NO `issue_requested`; `403 operator_account_protected` has `target_account_id` and `error_code`; `document_hash` null |
| TC-AC-11.5 | UC-AC-11-A3, UC-AC-15-A1 | PBFT4 | P1 | Issue at non-primary node2 | Forward outcomes: accepted, `not_primary`, `unregistered_issuer`, ack timeout | `issue_result` on node2 records the mapped HTTP result; no account fields appear in any entry or message on the primary |
| TC-AC-11.6 | UC-AC-11-A4, UC-AC-13-A4 | integration | P1 | Several issuances by two issuers | `GET /admin/audit?account_id=<ISS>` | Both entries of each request found, linked by `request_id` |
| TC-AC-11.7 | UC-AC-11-A5 | integration | P0 | `FAULT(signer)` raises an unexpected exception after `issue_requested` | `POST /documents` | Response `500` (original exception not swallowed by `finally`); audit has `issue_result` with `status=500`, `outcome=error` (D-4) |
| TC-AC-11.8 | UC-AC-11-E1, UC-AC-14-EC5 | integration | P0 | Parametrize: `FAULT(audit.append)` I/O error; `FAULT(disk.full)`; `auth.lock` timeout; torn tail; head regression | `POST /documents` valid body; SPY on signer, mempool, forward; chain height noted | `503 audit_unavailable` `Retry-After: 5` in every case; signer, mempool, forward never called; chain and mempool unchanged; after the fault clears a retry succeeds |
| TC-AC-11.9 | UC-AC-11-E2 | integration | P1 | `FAULT(audit.append)` only for the SECOND append; cases: success path, `409` path | Issue | Response unchanged (`2xx` / `409`); ERROR logged; `issue_requested` remains; the next append works; if the cause is a damaged tail the next `issue_requested` fails closed (`503`) |
| TC-AC-11.10 | UC-AC-11-E3 | integration | P0 | Audit count noted | 500 requests with no or invalid credentials | Zero entries added regardless of count |
| TC-AC-11.11 | UC-AC-11-E4 | integration | P0 | `tok(ISS)`, operator token | `413`, `422` (several kinds), `401`, `403` requests | No `issue_requested` or `issue_result`; only the `403` writes `authz_denied` |
| TC-AC-11.12 | UC-AC-11-E5, UC-AC-14-E4 | integration | P0 | Running node; replace `audit.log` by garbage (and, separately, append a partial line) AFTER boot | Next issuance | `503 audit_unavailable`; no silent re-chain, no auto-repair (file bytes unchanged by the node); ERROR names the cause and hints `audit-verify` / `audit-repair` |
| TC-AC-11.13 | UC-AC-11-E7 | integration | P1 | `FAULT(audit.append)` for `authz_denied` | Operator token on `POST /documents` | `403` response unchanged; failure logged at ERROR |
| TC-AC-11.14 | UC-AC-11-EC1 | integration | P0 | (a) hook that raises in the signer; (b) hook that fails the append | Issue in each | (a) `issue_requested` is already durable on disk; (b) signer SPY never called, mempool SPY never called |
| TC-AC-11.15 | UC-AC-11-EC2, UC-AC-14-A1 | integration [SLOW] | P0 | Two issuers; `httpx.AsyncClient`; 40 concurrent issuances of distinct hashes | Run; then `audit-verify` | `seq` has no gaps or duplicates; each request's two entries share its own `request_id`; per request `issue_requested` precedes `issue_result`; verify exit `0` |
| TC-AC-11.16 | UC-AC-11-EC3 | integration | P0 | Two issuers submit the SAME hash simultaneously | Run | One `accepted`, one `409 duplicate_hash`; BOTH have `issue_requested`; both pairs complete; chain holds one record |
| TC-AC-11.17 | UC-AC-11-EC4 | integration [SLOW] | P2 | SPY on `fsync` | 100 issuances | Exactly two audit `fsync`s per issuance; latency distribution recorded and reported with NFR-P2 (no numeric pass/fail here) |
| TC-AC-11.18 | UC-AC-11-EC5, UC-AC-13-EC7 | integration | P0 | `metadata` containing the sentinel `SECRET-META-123`; full session of login, issue, change-password | Issue; scan all audit entries | No password, password hash, token, token hash, `Authorization` value or metadata content in any entry (only `document_hash`) |
| TC-AC-11.19 | UC-AC-11-EC6 | integration | P1 | ASGI-level client that disconnects after the request starts, with a pause hook after `issue_requested` | Disconnect before the response | `issue_result` is still appended with the actual outcome |
| TC-AC-11.20 | UC-AC-11-EC7, UC-AC-25-E3 | integration | P1 | `TestClient(client=(ip, port))`; header `X-Forwarded-For: 203.0.113.9` | Two issuances; a retry of the same hash after a failure | `source_ip` is the transport address; `request_id` is a v4 UUID, unique per attempt (the retry gets a NEW id) |
| TC-AC-11.21 | UC-AC-11-EC8 | CLI subprocess / integration [SLOW] | P2 | Real node subprocess with a hook pausing between the two appends; separately between `os.write` partial and finish | `kill -9` (terminate) at each point; restart | Between the appends: a request without a result, log still verifies; mid-append: torn tail, node boots audit-degraded, operator runs `audit-repair` (TC-AC-22.1) |
| TC-AC-11.22 | UC-AC-11-EC11 | integration | P1 | Not-ready node | Issue (503) then retry after readiness | First pair `outcome=error`, `status=503`; the retry has a NEW `request_id` and a new pair |

---

## 12. Operator Manages Issuer Accounts over HTTP (UC-AC-12)

Account object (exact keys): `account_id, username, role, status, must_change_password, created_at, updated_at, created_by`; every response below is also asserted to carry `Cache-Control: no-store`.

| # | Use Case | Level | Pri | Preconditions | Steps | Expected Result |
| --- | --- | --- | --- | --- | --- | --- |
| TC-AC-12.1 | UC-AC-12 primary steps 1-3 | integration | P0 | `tok(OP)` | `POST /admin/accounts {"username":"registrar2","password":P}` | `201`; account object has exactly the 8 keys, `role=issuer`, `status=active`, `must_change_password=true`, `created_by==OP.account_id`; no hash; `account_created` entry has acting operator fields, `cli_user` null, `target_account_id`=new id |
| TC-AC-12.2 | UC-AC-12 primary step 4 | integration | P0 | After TC-AC-12.1 | Staff member logs in, is blocked (`403 password_change_required`), changes password, issues a document | Whole onboarding works end to end |
| TC-AC-12.3 | UC-AC-12 primary step 5, UC-AC-12-EC4, UC-AC-17-A2 | integration | P1 | Operators and issuers exist | `GET /admin/accounts` | `200` `{accounts: [...], total}`; operators included with `role="operator"`; no `password_hash`, no `sessions_valid_after` anywhere |
| TC-AC-12.4 | UC-AC-12 primary step 6, UC-AC-7-A6 | integration | P0 | `ISS` with tokens | `POST /admin/accounts/{id}/disable` | `200` account with `status=disabled`; target tokens `401`; `account_disabled` audit with acting operator |
| TC-AC-12.5 | UC-AC-12 primary step 6 | integration | P1 | Disabled issuer | `POST /admin/accounts/{id}/enable` | `200`, `status=active`; `account_enabled` audit; old tokens remain `401` |
| TC-AC-12.6 | UC-AC-12 primary step 6, UC-AC-12-A4 | integration | P0 | Issuer with live sessions | `POST /admin/accounts/{id}/reset-password {"new_password":P2}` | `200`; `must_change_password=true`; sessions die at next request; `password_reset` audited; old password `401`, `P2` works |
| TC-AC-12.7 | UC-AC-12 postconditions, UC-AC-12-A3 | integration + CLI subprocess | P1 | HTTP-created account | CLI `list` | Account visible to the CLI; same state; one audit entry per change |
| TC-AC-12.8 | UC-AC-12-A1 | integration | P1 | 15 accounts | `limit=1`, `limit=MAX_PAGE_SIZE`, `offset` in the middle, `offset` past the end | `total` always the full count; accounts in creation order; past-the-end returns `accounts: []` with the same `total` |
| TC-AC-12.9 | UC-AC-12-A2 | integration | P1 | `registrar2` exists | Create `REGISTRAR2`; create `Registrar3` | `409 username_taken`; `Registrar3` stored lower-case |
| TC-AC-12.10 | UC-AC-12-A5, UC-AC-12-EC2, UC-AC-23-A2 | integration | P0 | Active and disabled issuer | `disable` twice, `enable` twice; read `sessions_valid_after` (via a fixture hook) | Each `200` with the unchanged account object; an audit entry every time; `disable` refreshes `sessions_valid_after` every time; `enable` never does |
| TC-AC-12.11 | UC-AC-12-E1 | integration | P0 | No/invalid token; parametrize ALL `/admin/*` routes (7 routes) | Request with an invalid or in-limit malformed body | `401 unauthenticated` everywhere; never `422` |
| TC-AC-12.12 | UC-AC-12-E2, UC-AC-13-E1 | integration | P0 | `tok(ISS)`; SPY on `parse_strict` | Every `/admin/*` route | `403 forbidden` + `authz_denied` (best effort); body never parsed |
| TC-AC-12.13 | UC-AC-12-E3, UC-AC-13-E6 | integration | P0 | Operator with `must_change_password=true` | Every `/admin/*` route | `403 password_change_required` + `authz_denied` |
| TC-AC-12.14 | UC-AC-12-E4, UC-AC-12-EC10 | integration | P0 | `tok(OP)`; target operator `OP2`; and `OP` itself | `disable`, `enable`, `reset-password` on `OP2` and on `OP` | Every call `403 operator_account_protected`; no state change (`HASH(accounts.json)` unchanged); `authz_denied` with `target_account_id` and `error_code=operator_account_protected`; a stolen operator token cannot lock out operators |
| TC-AC-12.15 | UC-AC-12-E5, UC-AC-12-EC5 | integration | P1 | Existing username, and a username equal to an operator's | Create | `409 username_taken` (only place an authenticated user learns a username exists) |
| TC-AC-12.16 | UC-AC-12-E6 | integration | P0 | `tok(OP)` | Parametrize bodies: bad pattern; 2 and 65 chars; password 11 and 129 cp; password equals username; lone surrogate; missing field; unknown field; duplicate key; wrong types; `Content-Type: text/plain`; `"role":"operator"`; `"role":"issuer"`; `"role":null`; `"role":"admin"` | Each `422 validation_error`; any `role` field is rejected so no operator can be created over HTTP; no password echoed |
| TC-AC-12.17 | UC-AC-12-E7 | integration | P1 | `tok(OP)` | Path ids: `not-a-uuid`; a random well-formed UUID | `422` for malformed; `404 not_found` for unknown |
| TC-AC-12.18 | UC-AC-12-E8 | integration | P1 | No token | `POST /admin/accounts` with 4097 bytes | `413` with `no-store`, before authentication |
| TC-AC-12.19 | UC-AC-12-E9 | integration | P1 | `tok(OP)` | `limit=0`, `-1`, `MAX_PAGE_SIZE+1`, `abc`; `offset=-1`, `abc` | Each `422` |
| TC-AC-12.20 | UC-AC-12-E10 | integration | P1 | `FAULT(accounts.write)` | Create, disable, reset | `503 auth_store_unavailable`; no partial change |
| TC-AC-12.21 | UC-AC-12-E11 | integration | P0 | `NODE`; OpenAPI schema | `POST /auth/register`, `POST /accounts`, `POST /admin/accounts` without credentials, `DELETE /admin/accounts/{id}`; inspect `/openapi.json` and the route table | None creates or deletes anything (`404`/`405`/`401`); the schema lists no registration or deletion endpoint |
| TC-AC-12.22 | UC-AC-12-E12, UC-AC-12-EC7 | integration | P1 | `LOGIN_MAX_CONCURRENT_HASHES=1`, slot held | `POST /admin/accounts` and `.../reset-password` after 2 s | `503 login_busy` `Retry-After: 1`; no state change |
| TC-AC-12.23 | UC-AC-12-E13, UC-AC-23-E1 | integration | P0 | `FAULT(audit.append)` | Create, disable, enable, reset | `503 audit_unavailable` `Retry-After: 5`; `accounts.json` byte-identical; target unchanged; target's sessions still valid |
| TC-AC-12.24 | UC-AC-12-E14, UC-AC-13-E8 | integration | P0 | Accounts store unavailable; valid-syntax operator token | Any `/admin/*` call incl. `GET /admin/audit` | `503 auth_store_unavailable` `Retry-After: 5` |
| TC-AC-12.25 | UC-AC-12-EC1 | integration | P2 | `tok(OP)` | Create with a weak, then a strong initial password | Policy applied to the operator's input; HTTP-created accounts always require a password change at first login |
| TC-AC-12.26 | UC-AC-12-EC3 | integration | P0 | Two operators, `httpx.AsyncClient` | Both create `racer1` at the same time (20 rounds) | One `201`, one `409`; one record each round |
| TC-AC-12.27 | UC-AC-12-EC7, UC-AC-5-EC4 | integration [REAL-HASH, SLOW] | P1 | `LOGIN_MAX_CONCURRENT_HASHES=2`; instrumented hasher | Concurrent login, change-password, create, reset-password (10 calls mixed) | Max concurrent hash operations 2 across all four endpoints (shared cap); overflow answers `503 login_busy` |
| TC-AC-12.28 | UC-AC-12-EC8 | integration | P2 | `tok(OP)`; target issuer | Disable with the UUID in upper case | Consistent, deterministic outcome (`200` or `422` documented), identical for all three actions, never `500` |
| TC-AC-12.29 | UC-AC-12-EC9 | integration | P2 | `NODE` | Success and error responses on `/admin/*`; `OPTIONS` preflight | `Cache-Control: no-store` present; CORS allows only `GET`/`POST` |
| TC-AC-12.30 | UC-AC-12-EC11, UC-AC-2-EC6 | integration + CLI subprocess | P1 | Same action (disable) once by HTTP, once by CLI | Compare entries | Same event name; HTTP entry has acting operator fields and `cli_user=null`; CLI entry has `cli_user` set and acting fields null |
| TC-AC-12.31 | UC-AC-12-E9 (B-4) | integration | P1 | `MAX_PAGE_SIZE=2`; 3 accounts | `GET /admin/accounts` with no `limit`; then `limit=3` | Omitted `limit` returns `min(100, MAX_PAGE_SIZE)` = 2 accounts in creation order with `total` 3; `limit=3` is `422` (not clamped) |

---

## 13. Operator Reads the Audit Log, `GET /admin/audit` (UC-AC-13)

| # | Use Case | Level | Pri | Preconditions | Steps | Expected Result |
| --- | --- | --- | --- | --- | --- | --- |
| TC-AC-13.1 | UC-AC-13 primary, UC-AC-13-EC4 | integration | P0 | `tok(OP)`; 120 entries | `GET /admin/audit?limit=50`; and with no `limit` | `200` `{entries, total}`; entries newest first (descending `seq`), each with the full schema (`seq, ts, event, request_id, account_id, username, role, cli_user, target_account_id, document_hash, removed_bytes, outcome, status, error_code, source_ip, prev_hash, entry_hash`); omitted `limit` equals `min(50, MAX_PAGE_SIZE)` (B-4) |
| TC-AC-13.2 | UC-AC-13 postconditions | integration | P1 | Count entries | Call the endpoint | Read-only: no audit entry for the read itself |
| TC-AC-13.3 | UC-AC-13-A1 | integration | P1 | Mixed events | `event=issue_requested` | Only that event; `total` counts matching entries |
| TC-AC-13.4 | UC-AC-13-A2 | integration | P1 | Entries where account X is acting and others where X is target | `account_id=X` | Matches acting OR target; `total` matches |
| TC-AC-13.5 | UC-AC-13-A3 | integration | P1 | 120 entries | `offset=50`, `offset=100`, `offset=500` | Older entries; last page shorter; beyond `total` returns `entries: []` |
| TC-AC-13.6 | UC-AC-13-A5 | CLI subprocess | P2 | Copy of `audit.log` | `audit-verify` on the copy | Exit `0` |
| TC-AC-13.7 | UC-AC-13-A6 | integration | P1 | Mixed log | `event=X&account_id=Y` | Filters ANDed; `total` reflects the combination |
| TC-AC-13.8 | UC-AC-13-E2 | integration | P0 | No/invalid token | `GET /admin/audit` | `401 unauthenticated` |
| TC-AC-13.9 | UC-AC-13-E3, UC-AC-22-EC4 | integration | P1 | `tok(OP)` | `event=bogus`; `event=audit_tail_repaired` | `422 validation_error` without sensitive details; the known name (including `audit_tail_repaired`) accepted |
| TC-AC-13.10 | UC-AC-13-E4 | integration | P2 | `tok(OP)` | `account_id=not-a-uuid` | `422` |
| TC-AC-13.11 | UC-AC-13-E5, UC-AC-13-EC9 | integration | P1 | `MAX_PAGE_SIZE=100` | `limit` = 0, -1, 101, `abc`; `offset=-1`, `abc`; `limit=100` | Rejected ones `422` (101 is rejected, not clamped); `limit=100` accepted |
| TC-AC-13.12 | UC-AC-13-E7, UC-AC-20-E4 | integration | P0 | (a) unreadable audit file [POSIX]; (b) torn tail; (c) regression | `GET /admin/audit` | `503 audit_unavailable` `Retry-After: 5` in each case |
| TC-AC-13.13 | UC-AC-13-EC1 | integration | P2 | Empty log | `GET /admin/audit` | `200` `{"entries": [], "total": 0}` |
| TC-AC-13.14 | UC-AC-13-EC2 | integration [SLOW] | P1 | 100k-entry log | `limit=1` while `GET /node/info` is polled | Answered by streaming in a worker thread: bounded memory (tracemalloc), `/node/info` latency stays below a fixed bound |
| TC-AC-13.15 | UC-AC-13-EC3 | integration | P2 | Page 1 fetched | Append entries; fetch page 2 | Offsets shift (documented, not snapshot-stable); no error |
| TC-AC-13.16 | UC-AC-13-EC5 | integration | P2 | Failed login with a non-pattern username | Read entry | `username: null` |
| TC-AC-13.17 | UC-AC-13-EC8 | integration | P2 | Small log | `offset=1000000000` | `entries: []` quickly; memory bounded (window never exceeds entries read) |
| TC-AC-13.18 | UC-AC-13-E5 (B-4) | integration | P1 | (a) default `MAX_PAGE_SIZE`, more than 50 entries; (b) `MAX_PAGE_SIZE=3` | `GET /admin/audit` with no `limit`; (b) also `limit=4` | (a) 50 entries; (b) 3 entries; `limit=4` is `422` (not clamped) |

---

## 14. Audit Log Integrity (UC-AC-14)

Tamper detection by `audit-verify` (edit, middle delete, reorder, insert, tail truncation limitation) is specified in section 3 (TC-AC-3.7 to 3.12, 3.14 to 3.16, 3.19); this section covers the writer, concurrency, boot and runtime behaviour.

| # | Use Case | Level | Pri | Preconditions | Steps | Expected Result |
| --- | --- | --- | --- | --- | --- | --- |
| TC-AC-14.1 | UC-AC-14 primary step 1 | unit | P0 | SPY on lock, file read, `os.write`, `fsync` | Append one entry to a log with 3 entries | Sequence: take `auth.lock`; check the file ends with `\n` (or is empty); re-read head; `seq=head.seq+1`; `prev_hash=head.entry_hash`; `entry_hash=SHA-256(canonical(entry without entry_hash))`; single `os.write` on `O_APPEND`; `fsync`; release lock |
| TC-AC-14.2 | UC-AC-14 primary step 2 | unit | P1 | Absent log | First append | `seq=1`, `prev_hash` = 64 zeros |
| TC-AC-14.3 | UC-AC-14 primary steps 3-4, UC-AC-14-EC9 | integration + CLI subprocess | P0 | `NODE` that remembered head `seq=N`; CLI appends entries (head now `N+k`) | Node appends again | No regression error (on-disk `seq` is higher, not lower); chain continuous; `audit-verify` exit `0` |
| TC-AC-14.4 | UC-AC-14-A1, UC-AC-24-A1 | integration + CLI subprocess [SLOW] | P0 | Node loop appending (logins) and 4 CLI processes appending (disable/enable) simultaneously | Run 200 appends total; verify | `seq` has no gaps or duplicates; every writer re-read the head inside the lock; `audit-verify` exit `0` |
| TC-AC-14.5 | UC-AC-14-A2 | integration | P1 | Node stopped; CLI appended entries meanwhile | Restart node, issue | New entry continues from the ON-DISK head, not a cached value |
| TC-AC-14.6 | UC-AC-14-A3, UC-AC-16-A1 | integration | P1 | Copy of `audit.log` kept as a backup | Verify the copy; search broadcast surfaces (WS frames, GET responses, snapshot list, blocks) for audit content | Copy verifies; audit data is never broadcast, gossiped, snapshotted or written to a block |
| TC-AC-14.7 | UC-AC-14-E1 | integration | P1 | Running node; edit a MIDDLE line while running | Issue again; then `audit-verify` | Node keeps issuing (runtime does not rescan; pins behaviour); `audit-verify` exit `1` at that line |
| TC-AC-14.8 | UC-AC-14-E1, UC-AC-14-E4 | integration | P0 | (a) edit the LAST line before boot; (b) edit the last line while running | (a) boot; (b) next append | (a) boot audit-degraded naming the line (`503 audit_unavailable`); (b) next append fails closed (`503`); neither auto-repairs |
| TC-AC-14.9 | UC-AC-14-E5 | integration | P0 | `FAULT(audit.write.short)`: `os.write` writes half the line then raises (disk full) | Perform an append, then three more fail-closed actions | Writer reports failure (`503 audit_unavailable`); the node does NOT truncate or repair; file now ends without `\n`; every later append refused with ERROR naming the line; chain never silently continues after the fragment; `audit-repair` (TC-AC-22.1) restores service |
| TC-AC-14.10 | UC-AC-14-E7 | integration | P0 | Valid log of 12; node stopped | Truncate to 8 lines (tail suffix); boot; verify; issue; separately delete the file | `audit-verify` exit `0`; boot succeeds; the next entry continues from `seq=9` (or `seq=1` after deletion); test pins limitation L6 |
| TC-AC-14.11 | UC-AC-14-E8, UC-AC-11-E6, UC-AC-3-EC2 | integration | P0 | Node running with remembered head `seq=N=12`; truncate the file on disk to 8 entries | Next append (issuance, then login, then admin change), then restore the original file bytes, then append again, then restart node and append | First append refused `503 audit_unavailable`, ERROR announces suspected tampering; issuance and every fail-closed event answer `503`; after restoring the file the node STAYS audit-degraded (D-5) for the process lifetime, and `audit-repair` does not clear it either (B-5); after restart it re-baselines from disk and works |
| TC-AC-14.12 | UC-AC-14-E9 | integration | P0 | Last COMPLETE line has a wrong `entry_hash` | Boot; `audit-repair` | Boot audit-degraded; `audit-repair` refuses (TC-AC-22.6); treated as tampering |
| TC-AC-14.13 | UC-AC-14-EC2 | integration + CLI subprocess [SLOW] | P2 | 8 concurrent writers (processes and threads); default 2,000 appends, nightly 100,000 | Run; verify | `seq` integer, no gaps; `audit-verify` exit `0` |
| TC-AC-14.14 | UC-AC-14-EC3 | unit | P2 | `cli_user` = `Дарина` (non-ASCII OS user) | Append and verify | UTF-8 canonical bytes stable; verifier exit `0` |
| TC-AC-14.15 | UC-AC-14-EC4, UC-AC-24-E3 | CLI subprocess | P0 | Child process takes `auth.lock` then is killed (`SIGKILL`/terminate) | New acquisition by node and CLI | Released by the OS; no stale lock blocks; the lock file content is irrelevant. On Windows the OS releases a killed process's lock with a short delay, so the new acquisition is retried within the lock wait instead of asserted immediately |
| TC-AC-14.16 | UC-AC-14-EC6 | unit | P2 | Static scan of node-side accounts code | Search for truncate/rotate calls outside CLI `audit-repair` | The node never rotates or truncates the log |
| TC-AC-14.17 | UC-AC-14-EC7 | integration | P1 | Audit count noted | 1,000 `401` requests; failed logins from 3 IPs over 300 s until locked; 100 `429` refusals; rotate IPs and usernames | `401` and `429` add nothing; `login_failure` growth stops at the per-IP and per-username lockout; IP rotation continues to grow it (pins accepted limitation L7) |
| TC-AC-14.18 | UC-AC-14-EC8 | unit | P0 | File ends without `\n` | Any writer attempts an append | Refused; file bytes unchanged (nothing glued to the fragment) |

---

## 15. Public and Node-to-Node Surfaces Remain Account-Free (UC-AC-15)

| # | Use Case | Level | Pri | Preconditions | Steps | Expected Result |
| --- | --- | --- | --- | --- | --- | --- |
| TC-AC-15.1 | UC-AC-15 primary steps 1-2 | integration | P0 | 4-node network or single node with a finalized document | Without credentials: `GET /documents/{hash}`, unknown hash, `GET /chain` (paginated), `GET /node/info`, `GET /peers`, `GET /metrics/consensus` (`GET /metrics` when delivered) | Same statuses and shapes as before Epic 3b (`404 not_found` for unknown hash); never `401`/`403` |
| TC-AC-15.2 | UC-AC-15 primary step 3 | integration | P0 | SPY on the account store | Repeat TC-AC-15.1 with a valid issuer token, an operator token, an expired token, a garbage header, and two `Authorization` headers | Identical status and body to the no-header case; the account store is not consulted (SPY 0) |
| TC-AC-15.3 | UC-AC-15 primary step 4 | integration | P0 | Run the existing Epic 3 tests for `POST /peers/register`, `WS /ws/blocks`, `WS /ws/pbft` unchanged | Execute; also add an `Authorization` header to peer calls | They pass with no session; behaviour unchanged |
| TC-AC-15.4 | UC-AC-15-A1, UC-AC-10-A1 | compose E2E | P0 | PBFT, 4 nodes; `tok(ISS)` at node2 (non-primary) | Issue; `GET /documents/{hash}` on node3 | Block finalizes identically on all 4; node3 returns `issuer_id=issuer2`, Merkle proof, no staff data; `forward_record` carried no account information |
| TC-AC-15.5 | UC-AC-15-A2 | compose E2E | P1 | PoW, 4 nodes | Issue at node2 | Mined and adopted by all four |
| TC-AC-15.6 | UC-AC-15-A3 | compose E2E | P1 | Account on node1 only; stop node1 or corrupt its accounts dir | Login at node2; use node2 | Cannot log in on node2 with node1's account; node2 unaffected by node1's store state |
| TC-AC-15.7 | UC-AC-15-A4, UC-AC-20-primary | compose E2E / PBFT4 | P0 | Node3 degraded by three causes in turn: unreadable dir, corrupt `accounts.json`, insecure permissions [POSIX] | Run PBFT rounds with an issuance at node2; poll node3 public GETs | Node3 validates, syncs, takes part in PBFT; public GETs normal; only node3's login/issuance/admin answer `503` |
| TC-AC-15.8 | UC-AC-15-E1 | integration | P0 | Valid issuer Bearer; no node signature | `POST /peers/register` | `403 registration_unauthenticated`, identical to the same request without the header |
| TC-AC-15.9 | UC-AC-15-E2 | integration | P0 | Valid session token only | Open `WS /ws/blocks` / `WS /ws/pbft` with the token as credential; send a `forward_record` | Connection refused as before (node signature handshake required); a session cannot authenticate `forward_record` |
| TC-AC-15.10 | UC-AC-15-E3 | integration | P0 | Node signature (node key) available | Use a node-signed request or key material on `POST /documents` and `/admin/*` | `401` (node signature does not grant human access) |
| TC-AC-15.11 | UC-AC-15-EC1, UC-AC-15-EC7 | integration | P1 | Golden response fixtures captured from the pre-epic commit | Compare bytes and headers of all public endpoints now | Identical; no `Cache-Control: no-store` added to public endpoints (middleware matches only `/auth/` and `/admin/`) |
| TC-AC-15.12 | UC-AC-15-EC3, UC-AC-19-EC5 | integration | P0 | Existing CORS test-suite | Run it unchanged; then preflight with headers `Authorization`, `Content-Type`, `X-Custom`, `X-Requested-With` | Existing suite passes; only `Authorization` and `Content-Type` granted; see TC-AC-19.1 |
| TC-AC-15.13 | UC-AC-15-EC4 | unit | P1 | Static AST scan of `tests/` | Find every `POST` to `/documents` | Each logs in or supplies an `Authorization` header; none relies on unauthenticated issuance |
| TC-AC-15.14 | UC-AC-15-EC6 | compose E2E / static | P2 | Epic 5 attacker image and scripts | Inspect image contents; run unauthenticated `POST /documents` from the attacker container | No node keys or accounts in the image; attempt gets `401` |
| TC-AC-15.15 | UC-AC-15-EC8, UC-AC-25-A3 | manual | P2 | README and `ws_blocks.py` | Check that the WS proxy-header caveat is documented as out of scope | Documented, no code change expected |
| TC-AC-15.16 | UC-AC-15-EC2 | integration | P0 | Document issued by `reg1` | Inspect `GET /documents/{hash}` JSON | No `account_id`, `username`, `reg1` or any staff identifier (see TC-AC-16.1) |

---

## 16. No Staff Data on the Chain (UC-AC-16)

| # | Use Case | Level | Pri | Preconditions | Steps | Expected Result |
| --- | --- | --- | --- | --- | --- | --- |
| TC-AC-16.1 | UC-AC-16 primary, UC-AC-11-EC9 | integration | P0 | Issuance by `registrar1` finalized | Search the serialized block, record, `GET /documents/{hash}` response (with Merkle proof) and the chain file for the `account_id`, `username` and the string `registrar1` | Nothing found; `metadata` contains only what the client sent |
| TC-AC-16.2 | UC-AC-16 primary step 4, UC-AC-16-EC1 | unit | P0 | Golden JSON schema / field allow-lists of `DocumentRecord` and `Block` from the pre-epic commit | Compare now; run the Epic 6 FR-8 no-PII guard | Byte-identical schema; guard passes |
| TC-AC-16.3 | UC-AC-16-A1 | integration [BLOCKED-E6] | P2 | Epic 6 snapshot feature | Take a snapshot | Block list only: no accounts, sessions, audit or lock files (until delivered, see TC-AC-4.19) |
| TC-AC-16.4 | UC-AC-16-A2 | PBFT4 / integration | P1 | Capture WebSocket and PBFT frames during an issuance | Scan frames | No account data in any frame |
| TC-AC-16.5 | UC-AC-16-A3 | integration | P2 | Anonymise `username` values in a COPY of `audit.log` | Validate the chain of the node | Chain still valid (the institution's erasure never touches the ledger) |
| TC-AC-16.6 | UC-AC-16-E1 | integration | P2 | `tok(ISS)`; client puts its own username into `metadata` | Issue | Node stores metadata exactly as sent; adds and removes no fields |
| TC-AC-16.7 | UC-AC-16-E2 | integration | P0 | `tok(ISS)` | Body with top-level `account_id` or `username` (valid hash) | `422 validation_error` (unknown field), no audit entry, nothing queued |
| TC-AC-16.8 | UC-AC-16-EC2 | integration | P1 | Two issuers, same hash (sequential) | Both submit | Second `409`; chain has one record; audit shows both attempts |
| TC-AC-16.9 | UC-AC-16-EC3 | integration | P1 | Log capture at DEBUG | Issue and finalize | No account data in block-related log lines |

---

## 17. Secrets Handling, Log Hygiene and Module Boundaries (UC-AC-17)

| # | Use Case | Level | Pri | Preconditions | Steps | Expected Result |
| --- | --- | --- | --- | --- | --- | --- |
| TC-AC-17.1 | UC-AC-17 primary | integration | P0 | Log capture at DEBUG; known passwords, tokens, token hashes | Session: login ok and failed, `GET /auth/me`, issue, change-password, logout, operator admin action | Scan logs, audit, `accounts.json`, `sessions.json`, all responses and exception text for passwords, tokens, token hashes, `Authorization` values, Argon2 strings: only the token in the single login response, token hashes in `sessions.json`, Argon2 hashes in `accounts.json` exist |
| TC-AC-17.2 | UC-AC-17 postconditions | integration | P0 | DEBUG logging, request logging on | Send bodies and `Authorization` headers to `/auth/*` and `/admin/*` | Bodies and header values never logged (redacted) |
| TC-AC-17.3 | UC-AC-17-A1 | unit [REAL-HASH] | P0 | Hash a password with the production hasher | Parse the encoded string | Starts `$argon2id$`; `t=3`, `m=65536`, `p=4`, salt 16 bytes, hash 32 bytes; constructed via `PasswordHasher.from_parameters(RFC_9106_LOW_MEMORY)` with explicit values (assert the constructor call); static scan: no SHA-256/bcrypt/PBKDF2 used for passwords |
| TC-AC-17.4 | UC-AC-17-A2 | integration | P0 | Walk every route in `/openapi.json` with operator and issuer tokens | Call all GET and safe POST endpoints | No response contains `$argon2` or `password_hash` |
| TC-AC-17.5 | UC-AC-17-A3 | unit | P1 | Parse `pyproject.toml` and imports | Static checks | `argon2-cffi>=23.1,<26` declared; no JWT/OAuth/session packages imported; locking uses only `fcntl`/`msvcrt`; no import of the private lock helper of `blockchain_core` |
| TC-AC-17.6 | UC-AC-17-A4, UC-AC-16-primary step 4 | unit | P0 | AST of `src/node/accounts/**` and `src/blockchain_core/**` | Collect imports | `node.accounts` imports none of `fastapi`, `starlette`, `node.api`, `node.main`, `node.context`, `node.consensus`, `node.network`; `blockchain_core` imports nothing from `node`; `node` uses only the public `blockchain_core.canonicalize`; dependency direction `node.api -> node.accounts`; subprocess import of `node.accounts` with `fastapi`/`starlette` blocked (import hook) still works (CLI runs offline) |
| TC-AC-17.7 | UC-AC-17-E1 | integration | P1 | `FAULT` raising inside the hasher and in IO, with a request body containing a sentinel password | Login, change-password | Generic error; neither response nor logged traceback contains the request body or sentinel |
| TC-AC-17.8 | UC-AC-17-E2 | integration | P0 | Sentinel passwords | Trigger every `422` that touches passwords: login, change-password, `POST /admin/accounts`, reset-password | No response echoes the password; the `RequestValidationError` handler does not copy `input`; custom validator messages contain no echo |
| TC-AC-17.9 | UC-AC-17-EC1 | integration (UVI) | P0 | Real `uvicorn` with access log and debug on | Login, issue, hit the 401 flood | Access log, stdout and stderr contain no `Authorization` value, no body, no token; the rate-limited 401 WARNING has no header value |
| TC-AC-17.10 | UC-AC-17-EC2 | integration | P2 | After activity | Scrape `GET /metrics/consensus` (and `GET /metrics`) | No usernames or tokens in metric names or labels |
| TC-AC-17.11 | UC-AC-17-EC5 | unit | P1 | Static scan | Search `docker/`, `docker-compose.yml`, `Dockerfile`, README and non-test sources for password/token literals and `PASSWORD=` env defaults | None found; fixtures (outside committed test constants) generate random passwords |

---

## 18. Boot Configuration Validation (UC-AC-18)

| # | Use Case | Level | Pri | Preconditions | Steps | Expected Result |
| --- | --- | --- | --- | --- | --- | --- |
| TC-AC-18.1 | UC-AC-18 primary | unit | P0 | No Epic 3b env | Build config; boot; read log | Defaults: `SESSION_TTL_S=3600`, `MAX_SESSIONS_PER_ACCOUNT=5`, `LOGIN_MAX_FAILURES_PER_USERNAME=5`, `LOGIN_MAX_FAILURES_PER_IP=20`, `LOGIN_FAILURE_WINDOW_S=300`, `LOGIN_LOCKOUT_S=900`, `LOGIN_MAX_TRACKED_KEYS=10000`, `LOGIN_MAX_CONCURRENT_HASHES=2`, `ACCOUNTS_DIR=<parent of CHAIN_PATH>/accounts`; effective values logged without secrets |
| TC-AC-18.2 | UC-AC-18-A1, UC-AC-7-EC2 | unit | P0 | Boundary values | `SESSION_TTL_S` 60, 86400; `MAX_SESSIONS_PER_ACCOUNT` 1, 100; `LOGIN_MAX_FAILURES_PER_USERNAME` 1, 1000; `..._PER_IP` 1, 10000; `LOGIN_FAILURE_WINDOW_S` 10, 86400; `LOGIN_LOCKOUT_S` 10, 86400; `LOGIN_MAX_TRACKED_KEYS` 100; `LOGIN_MAX_CONCURRENT_HASHES` 1, 16 | All accepted; effective values drive behaviour (spot check: TTL, cap) |
| TC-AC-18.3 | UC-AC-18-A2 | integration | P1 | `ACCOUNTS_DIR=X`, then unset | Boot; create account | Files live in `X`; default location used when unset |
| TC-AC-18.4 | UC-AC-18-E1, UC-AC-18-EC2 | unit | P0 | Each variable with out-of-range and non-integer values | `SESSION_TTL_S` 59, 86401; `MAX_SESSIONS_PER_ACCOUNT` 0, 101; `..._PER_USERNAME` 0, 1001; `..._PER_IP` 0, 10001; `WINDOW_S` 9, 86401; `LOCKOUT_S` 9, 86401; `TRACKED_KEYS` 99; `CONCURRENT_HASHES` 0, 17; each also `abc`, `1.5`, empty | `ConfigError` naming the exact variable; node does not start |
| TC-AC-18.5 | UC-AC-18-E2 | integration | P0 | (a) `ACCOUNTS_DIR=""`; (b) existing regular file; (c) missing under a writable parent; (d) non-creatable [POSIX]; (e) non-writable [POSIX] | Boot | (a), (b): `ConfigError` naming `ACCOUNTS_DIR`; (c) created; (d), (e): boot NOT aborted, auth-degraded mode |
| TC-AC-18.6 | UC-AC-18-E3, UC-AC-10-EC9 | integration | P0 | Env `AUTH_DISABLED=true`, `INSECURE_DEV_MODE=true`, `DISABLE_AUTH=1`, `NO_AUTH=true` | Boot; `POST /documents` with no token | `401`; no bypass exists |
| TC-AC-18.7 | UC-AC-18-EC1 | unit | P2 | Env `PASSWORD_MIN_LENGTH=1`, `ARGON2_TIME_COST=1` | Boot; create a 5-char password; hash parameters | Variables have no effect (limits 12..128 and Argon2id parameters fixed) |
| TC-AC-18.8 | UC-AC-18-EC3 | unit | P2 | `SESSION_TTL_S=" 3600 "` and the same for an existing Epic 3 integer variable | Build config | Behaviour identical to the Epic 3 parser (both accepted or both rejected); never a traceback/`500` |
| TC-AC-18.9 | UC-AC-18-EC4 | integration | P1 | `MAX_PAGE_SIZE=20` | `GET /admin/audit?limit=21`; `limit=20`; `GET /admin/accounts?limit=21` | `422` for 21; 20 accepted (Epic 3 variable governs `/admin/*`; it is not in the FR-18 table) |
| TC-AC-18.10 | UC-AC-18-EC5, UC-AC-24-EC2 | unit | P1 | `docker/entrypoint.sh`, README run command | Static check | Contain `--workers 1`; a second process on the same dir fails with `BootError` (TC-AC-4.16, TC-AC-24.4) |
| TC-AC-18.11 | UC-AC-18-EC6 | unit | P2 | Build config | Inspect `AuthConfig`; set an unrelated invalid Epic 3 variable | `AuthConfig` is a nested frozen dataclass (assignment raises); the unrelated invalid variable still aborts boot with its own `ConfigError` |

---

## 19. Transport, Browser and Header Rules (UC-AC-19)

| # | Use Case | Level | Pri | Preconditions | Steps | Expected Result |
| --- | --- | --- | --- | --- | --- | --- |
| TC-AC-19.1 | UC-AC-19 primary steps 1-2, UC-AC-15-EC3, UC-AC-19-EC4, UC-AC-19-EC5 | integration | P0 | SPA origin in the allow-list; an origin not in it | `OPTIONS` for `POST /auth/login` and `POST /documents` with `Access-Control-Request-Headers`: `Authorization, Content-Type` (granted), `X-Custom` and `X-Requested-With` (not granted); methods PUT/DELETE/PATCH | Allowed headers exactly `Authorization` and `Content-Type`; methods `GET` and `POST` only; no `Access-Control-Allow-Credentials`; no `Set-Cookie` on any response; the disallowed origin gets no CORS headers; allow-list of origins unchanged |
| TC-AC-19.2 | UC-AC-19 primary step 3 | integration | P0 | `NODE` | Successful and failed calls under `/auth/` and `/admin/` | `Cache-Control: no-store` on every response |
| TC-AC-19.3 | UC-AC-19-A1, UC-AC-19-EC6 | integration | P0 | Parametrize paths: `/auth/login`, `/auth/change-password`, `/auth/logout`, `/admin/accounts`, `/admin/accounts/{id}/reset-password`, an unknown path under `/auth/`, an unknown path under `/admin/` | Bodies of 4096 and 4097 bytes | 4097: `413 payload_too_large` (also on unknown paths: `413`, not `404`); 4096 is processed (outcome per route, unknown path `404`); `POST /documents` limit unchanged (existing Epic 3 test passes) |
| TC-AC-19.4 | UC-AC-19-A2, UC-AC-19-EC3 | manual | P2 | README | Read the TLS section and the compose `ports` | README states TLS 1.3 is required for production and only the `127.0.0.1`-bound demo is supported; compose publishes node ports on `127.0.0.1` only |
| TC-AC-19.5 | UC-AC-19-A3 | unit | P0 | Built ASGI app | Inspect the middleware stack | `no-store` middleware wraps (is outside) the body-limit middleware, so `413` carries the header |
| TC-AC-19.6 | UC-AC-19-E1 | integration | P0 | Valid token where required | Parametrize: login, change-password, `POST /admin/accounts`, reset-password, `POST /documents`; each with an unknown field and a duplicate key | `422 validation_error` for each; for authenticated routes only after authentication succeeded |
| TC-AC-19.7 | UC-AC-19-E2 | integration | P1 | Every new path | `PUT`, `DELETE`, `PATCH` | `405`; CORS preflight does not allow them |
| TC-AC-19.8 | UC-AC-19-E4 | integration | P0 | No credential | Over-limit body to `/admin/accounts` and `/auth/change-password`; in-limit invalid body to the same | `413`; `401` (size first, authentication before parsing) |
| TC-AC-19.9 | UC-AC-19-EC1 | integration | P1 | Provoke each status under the prefixes: `401`, `403`, `404`, `405`, `413`, `422`, `429`, `503` | Inspect headers | `Cache-Control: no-store` on all |
| TC-AC-19.10 | UC-AC-19-EC2 | integration (UVI) | P1 | Real `uvicorn`; `Transfer-Encoding: chunked` body, no `Content-Length` | Stream 1 MiB to `/auth/login` | `413`; the node stops reading above the limit (bytes consumed bounded near 4 KiB plus one chunk) |

---

## 20. Auth-Degraded Mode (UC-AC-20)

Causes used below: `C1` accounts dir missing and not creatable; `C2` unparseable `accounts.json`; `C3` unknown `format_version`; `C4` insecure permissions [POSIX]; `C5` damaged audit tail; `C6` read-only volume; `C7` disk full.

| # | Use Case | Level | Pri | Preconditions | Steps | Expected Result |
| --- | --- | --- | --- | --- | --- | --- |
| TC-AC-20.1 | UC-AC-20 primary steps 2-3 (account store), UC-AC-4-E1, UC-AC-8-E4 | integration | P0 | Parametrize causes C1 to C4; syntactically valid token `T`, malformed token | Matrix: `GET /documents/{h}`, `GET /chain`, `GET /node/info`, `GET /peers`, `GET /metrics/consensus`, `POST /peers/register`; `POST /auth/login` (valid body); `POST /documents`, `GET /auth/me`, `POST /auth/logout`, `POST /auth/change-password`, `GET /admin/accounts` with `T`; the same with missing and malformed `Authorization` | Public and peer endpoints unchanged; login `503 auth_store_unavailable` `Retry-After: 5` (nothing counted); valid-syntax `T`: `503 auth_store_unavailable` `Retry-After: 5` (never `401`, never access); missing or malformed header: `401` |
| TC-AC-20.2 | UC-AC-20 primary step 3 (audit only), UC-AC-20-A4 | integration | P0 | Cause C5 or `FAULT(audit.append)` with accounts and sessions fine | Matrix: `GET /auth/me`, `POST /auth/logout` (valid token); login; issuance (valid body); `POST /admin/accounts`; change-password; `GET /admin/audit` | `/auth/me` `200`; logout `204`; login, issuance after validation, admin and password state changes and `GET /admin/audit` `503 audit_unavailable` `Retry-After: 5`; invalid bodies still `422` |
| TC-AC-20.3 | UC-AC-20 primary step 4, UC-AC-4-EC7 | integration | P1 | Causes C1 to C5 | 20 requests each; count ERROR lines | One ERROR per cause with the hint (`chmod`, `audit-verify`, `audit-repair`), not per request; no hashes, tokens or file contents in it |
| TC-AC-20.4 | UC-AC-20 primary step 5, UC-AC-20-EC3, UC-AC-22-primary postconditions | integration | P0 | Per cause fixed in place without restart (D-2): C1 restore the dir; C2 restore a valid `accounts.json`; C3 restore version 1; C4 `chmod` fix [POSIX]; C5 run `audit-repair` (torn tail) | Request after the fix | Login and issuance recover on the next request/change key; node never restarted |
| TC-AC-20.5 | UC-AC-20-A1 | integration | P1 | Dir missing at boot (creatable / not creatable) | Boot, first request | Creatable: created `0700`; not creatable: degraded from the first request |
| TC-AC-20.6 | UC-AC-20-A2, UC-AC-4-EC3 | integration [POSIX] | P1 | Read-only accounts volume (cause C6) with an existing session | Existing token on `GET /auth/me` and `POST /documents` (valid body); login; change-password; admin create | Reads and existing-session authentication work; each write path answers its specific `503` (`auth_store_unavailable` or `audit_unavailable`) |
| TC-AC-20.7 | UC-AC-20-A3 | integration | P2 | Zero active operators | Boot and run | WARNING at boot only; no runtime effect |
| TC-AC-20.8 | UC-AC-20-E1 | integration | P0 | Running node with a live session `T`; then overwrite `accounts.json` with garbage | `GET /auth/me`, `POST /documents`, login | `503 auth_store_unavailable` for `T` and for login (NO "last good" cache, never `200`, never treated as "no accounts") |
| TC-AC-20.9 | UC-AC-20-E2, UC-AC-24-E2 | integration + CLI subprocess [SLOW] | P0 | Helper holds `auth.lock` | Node request (controlled clock past 2 s); CLI (real or unit 10 s) | Node: `503 auth_store_unavailable` with `Retry-After: 2`, no partial write; CLI: exit `2`; both leave files byte-identical |
| TC-AC-20.10 | UC-AC-20-EC1 | compose E2E / PBFT4 | P1 | Node1's accounts dir removed | Issue at node1, issue at node2 | Node1 `503 auth_store_unavailable`; node2 succeeds; all four nodes keep finalizing |
| TC-AC-20.11 | UC-AC-20-EC4 | integration | P1 | `FAULT(disk.full)` | Login, issuance, reads | Login `503`; issuance `503 audit_unavailable`; reads unaffected |
| TC-AC-20.12 | UC-AC-20-EC5 | integration [SLOW] | P0 | Inject a failure at each store call site in turn (lock, read, parse, write, replace, fsync, restore, audit append, audit read) | Call every new endpoint and `POST /documents` per failure | Status is always one of the specific `503` codes (or the documented `401`/`403`/`422`); never `500` |
| TC-AC-20.13 | UC-AC-20-EC6, UC-AC-20-A5 | integration | P1 | See TC-AC-5.32 and TC-AC-4.15 | Run | Rehash write failure and corrupt `sessions.json` are NOT degradation events |

---

## 21. Demo and Deployment Bootstrap, `docker compose --profile accounts` (UC-AC-21)

All cases here are `[COMPOSE]` unless marked static.

| # | Use Case | Level | Pri | Preconditions | Steps | Expected Result |
| --- | --- | --- | --- | --- | --- | --- |
| TC-AC-21.1 | UC-AC-21 primary | compose E2E | P1 | Chain initialised (`init` profile) | For N in 1..4: `docker compose --profile accounts run --rm -T accounts-nodeN create --role operator --username op1 --password-stdin` (password on stdin); create an issuer; start the nodes; login at each node | Files appear in node N's OWN volume only, owned by uid 10001 with `0700`/`0600`; nodes started with `--no-proxy-headers`; each node loads only its own accounts; login works per node |
| TC-AC-21.2 | UC-AC-21 postconditions, UC-AC-21-EC4 | unit (static) | P0 | Parse `docker-compose.yml` | Inspect services | Four `accounts-node1..4` share one YAML anchor; each mounts only its own volume (each volume appears in exactly one accounts service and its node); `network_mode: none`; user via `setpriv` to 10001; the old single `accounts` service with a node argument is gone |
| TC-AC-21.3 | UC-AC-21-A1 | compose E2E | P2 | Accounts created on node2 only | Boot all; issue at node1 and node2 | Nodes 1, 3, 4 log the zero-operator WARNING, issuance `401`; node2 works |
| TC-AC-21.4 | UC-AC-21-A2 | manual | P2 | Compose file | Review adding `accounts-node5` and its volume | Requires no cross-node coordination |
| TC-AC-21.5 | UC-AC-21-A3 | compose E2E | P1 | Accounts on node3 | `run --rm -T accounts-node3 list`, `disable`, `reset-password --password-stdin`, `audit-verify`, `audit-repair` | Each acts on node3's volume only (other volumes' hashes unchanged) |
| TC-AC-21.6 | UC-AC-21-E1, UC-AC-17-EC5 | unit (static) / compose E2E | P0 | Repository, compose file, built image | Scan files and `docker history` / image layers | No credential, no build argument that takes a password, no committed secret file |
| TC-AC-21.7 | UC-AC-21-E2 | compose E2E | P2 | Compose | `run --rm -T accounts-node9 list` | Compose rejects an unknown service; no volume content created |
| TC-AC-21.8 | UC-AC-21-E3 | compose E2E [POSIX] | P1 | Volume with wrong ownership/mode | `run ... create ...` | CLI refuses with the `chmod`/`chown` fix; exit `2` |
| TC-AC-21.9 | UC-AC-21-E4 | compose E2E | P1 | With and without `-T`; with and without `--password-stdin` | Run combos | No `--password-stdin` and no TTY (`-T`): exit `2`; pseudo-TTY allocated and no flag: prompt path used |
| TC-AC-21.10 | UC-AC-21-EC1 | compose E2E | P1 | Nodes started before any account exists | Create accounts afterwards; login | Boot WARNING logged; accounts picked up without restart |
| TC-AC-21.11 | UC-AC-21-EC2, UC-AC-19-A2, UC-AC-25-A2, UC-AC-17-EC3 (README part) | manual | P2 | README | Checklist | Documents: first-start sequence; `icacls` note; `--no-proxy-headers --workers 1` run command and reason; audit-repair runbook and archive procedure; limitations L1 to L11; TLS limitation |
| TC-AC-21.12 | UC-AC-21-EC3 | unit (static) | P1 | Test fixtures | Scan fixtures and `conftest` | Passwords come from `secrets`/random generation; none reused outside tests |
| TC-AC-21.13 | UC-AC-21-EC5 | integration | P1 | `NODE` boot concurrently with a CLI `create` | Run | Both go through `auth.lock` (SPY); no skipped lock; both finish consistent |

---

## 22. CLI `audit-repair` (UC-AC-22)

| # | Use Case | Level | Pri | Preconditions | Steps | Expected Result |
| --- | --- | --- | --- | --- | --- | --- |
| TC-AC-22.1 | UC-AC-22 primary | CLI subprocess | P0 | Valid log of 6 entries plus a 57-byte fragment without `\n`; node stopped | `audit-verify` (reports damaged tail); `audit-repair`; `audit-verify` | `audit-repair` removes exactly the fragment, `fsync`s file and dir (SPY), appends `audit_tail_repaired` (`seq=7`, `prev_hash`=entry 6's hash, `cli_user` set, `account_id`/`username`/`role`/`target_account_id`/`document_hash` null, `removed_bytes=57` (D-7)); prints bytes removed and new head; exit `0`; final `audit-verify` exit `0` |
| TC-AC-22.2 | UC-AC-22 postconditions, UC-AC-22-A2 | integration + CLI subprocess | P0 | `NODE` running, audit-degraded by a torn tail (`503 audit_unavailable`) | CLI `audit-repair`; then issue and log in on the same node without restart | CLI waits for the lock like any writer; node leaves degraded mode at its next append attempt (D-2); issuance and login succeed; removed bytes recorded only as a count, never as content |
| TC-AC-22.3 | UC-AC-22-A1 | CLI subprocess | P1 | (a) absent file; (b) empty file; (c) valid file ending with a complete line | `audit-repair` | Exit `0`, "no repair needed"; `HASH(audit.log)` unchanged; no `audit_tail_repaired` entry |
| TC-AC-22.4 | UC-AC-22-A3 | CLI subprocess | P1 | File consisting only of a torn first entry | `audit-repair` | Truncated to empty; marker entry `seq=1`, `prev_hash` 64 zeros; exit `0` |
| TC-AC-22.5 | UC-AC-22-A4 | compose E2E | P2 | Torn tail on node2's volume | `docker compose --profile accounts run --rm -T accounts-node2 audit-repair` | Repairs node2's volume only |
| TC-AC-22.6 | UC-AC-22-E1, UC-AC-14-E9 | CLI subprocess | P0 | Last COMPLETE line (ends with `\n`) with a wrong `entry_hash` | `audit-repair` | Exit `1`; `HASH(audit.log)` unchanged; message tells the operator to archive the file and follow the README runbook; no repair attempted |
| TC-AC-22.7 | UC-AC-22-E2 | CLI subprocess | P0 | Parametrize: edited line, gap, reorder before the tail, plus a torn tail | `audit-repair` | Exit `1` naming the first broken line; file unchanged |
| TC-AC-22.8 | UC-AC-22-E3 | CLI(unit) | P1 | `auth.lock` held beyond 10 s (injected clock) | `audit-repair` | Exit `2`; file unchanged |
| TC-AC-22.9 | UC-AC-22-E4 | CLI subprocess [POSIX] | P1 | Insecure permissions or unwritable file | `audit-repair` | Exit `2`; file unchanged |
| TC-AC-22.10 | UC-AC-22-E5, UC-AC-23-EC4 | CLI(unit) | P0 | `FAULT(audit.append)` after truncation | `audit-repair`; then `audit-verify`; then `audit-repair` again | Exit `2` with a message that the fragment was removed but the marker is missing; `audit-verify` exit `0` (chain valid); the second run reports nothing to repair (TC-AC-22.3 path) |
| TC-AC-22.11 | UC-AC-22-E6 | CLI subprocess | P1 | Any | `audit-repair --foo bar`, `audit-repair --acc D` (abbreviation), extra positional `Sentinel9PasswordXyz` | Exit `2`; no value echoed; nothing changed |
| TC-AC-22.12 | UC-AC-22-EC1 | CLI(unit) | P1 | Fragment cutting a multi-byte UTF-8 character in half | `audit-repair` | `removed_bytes` counts bytes; repair works; removed bytes are never decoded |
| TC-AC-22.13 | UC-AC-22-EC2 | CLI subprocess | P2 | After a successful repair | Run `audit-repair` again | Second run is the "no repair needed" case; no new entry |
| TC-AC-22.14 | UC-AC-22-EC3 (D-8) | CLI(unit) | P1 | Fragment that is a complete valid JSON entry but lacks the final `\n` | `audit-repair` | The fragment is removed (every valid entry ends with `\n`); `removed_bytes` equals its length |
| TC-AC-22.15 | UC-AC-22-EC4, UC-AC-13-EC10 | integration | P1 | Repaired log, `tok(OP)` | `GET /admin/audit?event=audit_tail_repaired`; `audit-verify` | Entry returned like any other (with `removed_bytes`); filter accepted; verify exit `0` |
| TC-AC-22.16 | UC-AC-22-EC5 | CLI subprocess | P0 | Valid prefix of 6 entries + fragment; `SHA-256(prefix)` noted | `audit-repair` | The bytes before the cut are byte-identical (prefix hash unchanged) |
| TC-AC-22.17 | UC-AC-22-EC6 | CLI subprocess [WIN] | P2 | Windows host | `audit-repair` | Prints the permission WARNING of TC-AC-1.29; otherwise identical behaviour |

---

## 23. Atomic State Change with Audit, Rollback and Event Policy (UC-AC-23)

State changes under test: `create`, `disable`, `enable`, `reset-password` (HTTP and CLI) and `change-password` (HTTP). Event policy: fail-closed = `issue_requested`, `login_success`, `account_created`, `account_disabled`, `account_enabled`, `password_reset`, `password_changed`; best effort = `issue_result`, `login_failure`, `login_lockout`, `authz_denied`, `logout`.

| # | Use Case | Level | Pri | Preconditions | Steps | Expected Result |
| --- | --- | --- | --- | --- | --- | --- |
| TC-AC-23.1 | UC-AC-23 primary, UC-AC-23-A1 | unit | P0 | SPY on lock, read, write, replace, fsync, audit append, in-memory effects; run for HTTP `disable` and CLI `disable` | One state change each | Order: take `auth.lock`; fresh read; keep previous bytes; temp write, `fsync`, `os.replace`, `fsync(dir)`; audit append (one canonical line, `fsync`); release lock; ONLY THEN in-memory effects (session revocation) and the `200`/`204` (CLI exit `0`); CLI entry has `cli_user` and null acting fields |
| TC-AC-23.2 | UC-AC-23 postconditions | integration | P0 | Fault at each step in turn (write, replace, append) for each state change | Run | File state and audit entry exist together or neither; no other process (CLI `list`, node request) ever observes a state without its entry |
| TC-AC-23.3 | UC-AC-23-E1, UC-AC-12-E13, UC-AC-9-E9, UC-AC-2-E6, UC-AC-1-EC6 | integration + CLI(unit) | P0 | `FAULT(audit.append)` after the file write; parametrize: create, disable, enable, reset-password, change-password; HTTP and CLI | Run | Previous `accounts.json` bytes restored (byte-identical); HTTP `503 audit_unavailable` `Retry-After: 5`, CLI exit `2`; target account, its hash, `sessions_valid_after` and sessions exactly as before; no in-memory effect applied |
| TC-AC-23.4 | UC-AC-23-E2 | integration | P0 | `FAULT(audit.append)` plus `FAULT(accounts.restore)` | Disable via HTTP; then fix the file (valid content) | `503 audit_unavailable` (CLI exit `2` with "state uncertain" message); ERROR logged; node enters auth-degraded mode (fail closed) and answers `503 auth_store_unavailable` to valid Bearers until a fresh read validates `accounts.json` (D-10), then recovers |
| TC-AC-23.5 | UC-AC-23-E3 | integration + CLI(unit) | P1 | `FAULT(accounts.write)` | Each state change | Nothing appended to the audit; HTTP `503 auth_store_unavailable`, CLI exit `2`; previous file intact |
| TC-AC-23.6 | UC-AC-23-E5 | integration | P0 | `FAULT(audit.append)` for best-effort events; parametrize: `login_failure` (wrong password), `login_lockout` (5th failure), `authz_denied` (operator on `POST /documents`), `logout`, `issue_result` | Trigger each event | Response exactly as without the failure (`401`, `429` on the next attempt, `403`, `204`, the issuance outcome); ERROR logged |
| TC-AC-23.7 | UC-AC-23-E6 | integration / CLI subprocess [SLOW] | P2 | Hook that kills the process after the `accounts.json` write and before the audit append | Kill; restart; compare `list` with the audit | Account change exists without its audit entry (documented residual); no automatic repair; `audit-verify` still exit `0`; detectable by comparing `list` with the audit |
| TC-AC-23.8 | UC-AC-23-EC1 | unit | P0 | Event enum and policy table | Iterate every event: for fail-closed ones inject append failure and expect refusal; for best-effort ones expect unchanged response; assert every event in the enum is classified in exactly one list | No unclassified event; behaviour matches the policy for all 12 events |
| TC-AC-23.9 | UC-AC-23-EC2 | integration | P0 | Pause hook between the write and the rollback; reader process (`list`) and node request waiting | Resume | Waiting readers block on `auth.lock` and never see the transient post-write file |
| TC-AC-23.10 | UC-AC-23-EC3 | integration | P1 | Record the change key before; fail the audit append | After rollback compare keys; both node and CLI read | Key `(st_ino, st_mtime_ns, st_size)` differs from the pre-change value (new inode); every process reloads; reloaded content equals the pre-change state |
| TC-AC-23.11 | UC-AC-23-EC5 | integration | P1 | Audit count noted | A failed state change (rolled back) | No extra audit entry for the failed attempt, over HTTP or CLI |

---

## 24. Cross-Process Consistency and Single Node Instance (UC-AC-24)

| # | Use Case | Level | Pri | Preconditions | Steps | Expected Result |
| --- | --- | --- | --- | --- | --- | --- |
| TC-AC-24.1 | UC-AC-24 primary | integration + CLI subprocess | P0 | `NODE` holding `node.lock`; users logging in over HTTP in a loop | CLI `create` a user while logins run; then the new user logs in | Both the CLI-created and HTTP-created accounts exist (no lost update); the node sees the CLI change on its next authenticated request without restart (change key) |
| TC-AC-24.2 | UC-AC-24 postconditions | integration | P1 | `NODE` running | Inspect lock files | Exactly one node process holds `node.lock`; `auth.lock` is short-lived |
| TC-AC-24.3 | UC-AC-24-A3 | integration [WIN] | P1 | Windows host | Node reads/writes `accounts.json` while a CLI replaces it 200 times | No `os.replace` failure from an open handle (reads are under `auth.lock`); `msvcrt` lock loop times out as specified (2 s node, 10 s CLI) |
| TC-AC-24.4 | UC-AC-24-E1, UC-AC-18-EC5, UC-AC-24-EC2 | integration (UVI) | P0 | `uvicorn --workers 2` against one `ACCOUNTS_DIR`; plus a second independent node process | Start | The first worker keeps serving; the second worker is refused at boot — as built by the CHAIN store lock (`ChainStoreLockedError`), which is taken before `node.lock` because both workers share `CHAIN_PATH`; a second independent node with its OWN chain but the same `ACCOUNTS_DIR` exits with `BootError` naming `node.lock` (TC-AC-4.16); no store file changed; the failure is a configuration error, not auth-degraded mode |
| TC-AC-24.5 | UC-AC-24-E4 | integration | P0 | Hook in a node request after the handler started and before `auth.lock` is taken | CLI creates `newacct` in the hook; the node request (an HTTP `create` of another user) then proceeds | Both accounts present: the node did a fresh read under the lock and did not overwrite the CLI write |
| TC-AC-24.6 | UC-AC-24-EC1 | integration | P1 | Two quick state changes with identical size; `mtime_ns` forced identical (`os.utime`) | `disable` immediately after another change | The second change is not missed (inode in the key plus fresh read under lock) |
| TC-AC-24.7 | UC-AC-24-EC3 | integration [POSIX] | P1 | Boot fresh | Stat `node.lock`; then `chmod 0644` it and reboot | Created `0600`; the insecure mode puts the node into degraded mode (D-11; see TC-AC-4.12) |
| TC-AC-24.8 | UC-AC-24-EC4 | integration | P1 | Hold `auth.lock` in a helper; run `ChainState` persistence concurrently | Node store call blocks while `ChainState`/chain store saves | Store and lock operations run on the dedicated single-thread "auth-io" executor (thread name), not the default executor; chain persistence still completes during the stall |
| TC-AC-24.9 | UC-AC-24-EC5 | integration | P1 | Node stopped cleanly and killed (`kill -9`) in separate runs | Restart | New process takes `node.lock` (OS released the old one; on Windows after a short delay, so the start is retried); unexpired sessions loaded |

---

## 25. Transport Source IP and Proxy Headers (UC-AC-25)

`TestClient` bypasses uvicorn and therefore CANNOT prove proxy-header behaviour: cases marked `UVI` use a real `uvicorn` process started exactly as `docker/entrypoint.sh` starts it, driven by `httpx` on loopback (a second loopback address such as `127.0.0.2` is used as the "victim" IP where the OS allows).

| # | Use Case | Level | Pri | Preconditions | Steps | Expected Result |
| --- | --- | --- | --- | --- | --- | --- |
| TC-AC-25.1 | UC-AC-25 primary steps 1-3, UC-AC-25-E2, UC-AC-6-EC3 | integration (UVI) | P0 | Real uvicorn with `--no-proxy-headers`; defaults (20 per IP, 5 per username) | 25 failed logins from one transport address, each with a different `X-Forwarded-For` and a DIFFERENT username (at most 4 failures per username, so the username limit does not mask the IP limit) | `429` appears after the 20th failure; the per-IP lock keys on the transport address; the forged header changes nothing |
| TC-AC-25.2 | UC-AC-25 primary step 4 | integration (UVI) | P0 | Victim client on `127.0.0.2` | Attacker sends 25 failures with `X-Forwarded-For: 127.0.0.2` | Victim's counter and lockout unaffected: the victim still logs in normally |
| TC-AC-25.3 | UC-AC-25-E3, UC-AC-5-EC7 | integration (UVI) | P0 | Real uvicorn | Successful login with `X-Forwarded-For: 203.0.113.9` | Audit `login_success.source_ip` equals the transport address (`127.0.0.1`), not `203.0.113.9` |
| TC-AC-25.4 | UC-AC-25-E1, UC-AC-25-A2 | unit (static) | P0 | Read `docker/entrypoint.sh` and the README run command | Search for flags | Both contain `--no-proxy-headers` and `--workers 1`; the test fails if either is missing |
| TC-AC-25.5 | UC-AC-25-EC1 | integration (UVI) | P1 | Real uvicorn | Failures with `X-Real-IP`, `Forwarded` (RFC 7239) and several `X-Forwarded-For` values | All ignored equally; keys are the transport address |
| TC-AC-25.6 | UC-AC-25-EC2 | integration | P2 | IPv6 loopback available (else skip); also `TestClient(client=("0:0:0:0:0:0:0:1", p))` | Failed login then success | `source_ip` is the canonical compressed string (`::1`) and exactly one limiter key per address |
| TC-AC-25.7 | UC-AC-25-EC3 | unit | P2 | Env `TRUSTED_PROXIES=127.0.0.1`; grep config | Boot; send forged `X-Forwarded-For` | No such setting exists; variable has no effect; recorded as an Epic 6 obligation |
| TC-AC-25.8 | UC-AC-25-EC4 | integration | P1 | ASGI scope with no `client` (address unavailable) | Login (success and failure) and issuance | No crash and no `500`; audit `source_ip` is `null` (D-12); every such request uses the one IP key `"<unknown>"` (B-6), so the tracker grows by at most one key |

---

## 26. Cross-Cutting Cases

| # | Use Case | Level | Pri | Preconditions | Steps | Expected Result |
| --- | --- | --- | --- | --- | --- | --- |
| TC-AC-26.1 | UC-AC-19-E4, UC-AC-9-E4 (structural guarantee), common conventions | unit | P0 | The FastAPI route table / AST of the new routers | For every route under `/auth/` (except `/auth/login`) and `/admin/`, inspect the signature and `route.body_field` | No route declares a body parameter (the framework would parse it before the auth dependency); handlers call `parse_strict(raw, content_type, model)` |
| TC-AC-26.2 | UC-AC-7-E1, UC-AC-8-E2, UC-AC-10-E3, UC-AC-12-E1, UC-AC-9-E4, UC-AC-13-E2 | integration | P0 | Parametrize EVERY protected route (`POST /documents`, `GET /auth/me`, `POST /auth/logout`, `POST /auth/change-password`, the 7 `/admin/*` routes) | Call with: no header; random token; expired token; revoked token; each combined with a malformed in-limit body | Always `401 unauthenticated` with `WWW-Authenticate: Bearer` and ONE identical message/body; never `422`; no audit entry |
| TC-AC-26.3 | Common conventions "Request evaluation order" | integration | P0 | Combinations on `POST /documents` and `POST /admin/accounts` | Oversize no token; invalid body no token; must-change token + invalid body; wrong-role token + invalid body; correct token + invalid body; correct token + not-ready node + invalid body | `413`; `401`; `403 password_change_required`; `403 forbidden`; `422`; `422` (first failure in the binding order wins) |
| TC-AC-26.4 | Common conventions "Error codes and Retry-After" (OQ-13) | integration | P0 | Provoke each code | `login_busy`, `audit_unavailable`, `auth_store_unavailable` (and the lock-timeout variant), `login_rate_limited`, `unauthenticated`, `invalid_credentials`, `forbidden`, `password_change_required`, `invalid_current_password`, `operator_account_protected`, `username_taken` | Each uses the Epic 3 envelope `{"error":{"code","message","details"}}`; statuses and `Retry-After` exactly per the table (1 / 5 / 5 / 2 / remaining lock seconds >= 1 / none + `WWW-Authenticate: Bearer`) |
| TC-AC-26.5 | UC-AC-11, UC-AC-13 (audit schema) | unit | P1 | One entry of every event type | Validate against the schema | Every entry has exactly the fields `seq, ts, event, request_id, account_id, username, role, cli_user, target_account_id, document_hash, removed_bytes, outcome, status, error_code, source_ip, prev_hash, entry_hash`; `event` in the known set (incl. `audit_tail_repaired`); `outcome` is one of `success`, `failure`, `denied`, `requested`, `accepted`, `rejected`, `error`; unused fields are `null` |
| TC-AC-26.6 | UC-AC-1, 9, 10, 12, 13, 3 (golden path) | integration + CLI subprocess | P0 | Fresh node, no accounts | CLI bootstrap operator; operator login; HTTP create issuer; issuer login (forced change) then change password; issue; operator reads `GET /admin/audit`; CLI `audit-verify` | Whole path succeeds; audit shows `account_created` (by operator), `login_success`, `password_changed`, `issue_requested`, `issue_result`; `audit-verify` exit `0` |
| TC-AC-26.7 | UC-AC-16, UC-AC-15 (thesis demo) | manual | P2 | 4-node compose demo | Walk the README: init, accounts, start, login, issue, verify without login, show audit on the issuing node only | Demonstrates authentication separated from authority; verification needs no account |
| TC-AC-26.8 | UC-AC-4-EC6, UC-AC-1-EC7 (platform split) | unit | P2 | AST scan of the Epic 3b tests | Find tests using POSIX modes, `chmod`, symlinks, `fcntl`, `SIGKILL` | Each carries `skipif(sys.platform == "win32")`; Windows-only tests carry the inverse; the suite passes on Windows with POSIX cases skipped |

---

## 27. Coverage Matrix and Totals

### 27.1 Coverage matrix, UC scenario to test case

Notation: `P` = primary flow (including its numbered steps and postconditions), `A<k>` alternative flow, `E<k>` error flow, `EC<k>` edge case; numbers are `TC-AC-<section>.<n>` (written `<section>.<n>`). Every scenario of `issuer_operator_accounts_use_cases.md` (504 in total: 25 primary flows plus 479 alternative-flow, error-flow and edge-case ids) maps to at least one test case; the "Gaps" column is empty for every UC.

| UC | Scenarios | Mapping | Gaps |
| --- | --- | --- | --- |
| UC-AC-1 | 28 | P 1.1, 1.2, 1.3, 1.33, 1.34; A1 1.4; A2 1.5; A3 1.6; A4 1.7, 2.1; A5 1.8; E1 1.9; E2 1.10; E3 1.11; E4 1.12; E5 1.13; E6 1.14; E7 1.15, 1.16; E8 1.17; E9 1.18; E10 1.19; E11 1.20; E12 1.21; E13 1.22; EC1 1.23; EC2 1.24; EC3 1.25; EC4 1.26; EC5 1.27; EC6 1.28; EC7 1.29, 1.30; EC8 1.31; EC9 1.32 | none |
| UC-AC-2 | 21 | P 2.1 to 2.6; A1 2.7; A2 2.8; A3 2.9; A4 2.10; A5 2.11; E1 2.12; E2 2.13; E3 2.14; E4 2.15; E5 2.16; E6 2.17; E7 2.18; EC1 2.19; EC2 2.20; EC3 2.21; EC4 2.22; EC5 2.16; EC6 2.23, 12.30; EC7 2.24; EC8 2.25 | none |
| UC-AC-3 | 20 | P 3.1, 3.2, 3.3; A1 3.4; A2 3.5; A3 3.6; E1 3.7; E2 3.8; E3 3.9; E4 3.10; E5 3.11; E6 3.12; E7 3.13; E8 3.14; E9 3.15, 3.16; E10 3.17; EC1 3.18; EC2 3.19, 14.11; EC3 3.15; EC4 3.14; EC5 3.20; EC6 3.21 | none |
| UC-AC-4 | 23 | P 4.1, 4.2, 4.3; A1 4.4; A2 4.5; A3 4.6; A4 4.7; A5 4.8; A6 4.9; E1 4.10; E2 4.11; E3 4.12; E4 4.13; E5 4.14; E6 4.15; E7 4.16; E8 4.17; EC1 4.18; EC2 4.19; EC3 4.20; EC4 4.21; EC5 4.3; EC6 4.22, 1.29; EC7 4.10, 20.3; EC8 4.23 | none |
| UC-AC-5 | 33 | P 5.1, 5.2, 5.3; A1 5.4; A2 5.5; A3 5.6; A4 5.7; A5 5.8; A6 5.9; E1 5.10; E2 5.11, 5.12; E3 5.13; E4 5.14; E5 5.15; E6 5.16; E7 5.17; E8 5.18; E9 5.19; E10 5.20; E11 5.21, 5.22; E12 5.23; E13 5.24; EC1 5.25; EC2 5.26; EC3 5.10, 5.11; EC4 5.27, 12.27; EC5 5.28; EC6 5.29; EC7 5.30; EC8 5.31; EC9 5.32; EC10 5.33; EC11 5.10, 5.34; EC12 5.35, 9.16; EC13 5.36 | none |
| UC-AC-6 | 26 | P 6.1, 6.2, 6.3; A1 6.4; A2 6.5; A3 6.2; A4 6.6; A5 6.7; A6 2.24; A7 6.8; A8 6.9, 5.24; E1 6.10; E2 6.1; E3 6.11; E4 6.12; E5 6.13, 5.23; E6 5.36; EC1 6.14; EC2 6.15; EC3 25.1; EC4 6.16; EC5 6.17; EC6 6.18; EC7 6.19; EC8 6.20 (blocked, Epic 6); EC9 6.10; EC10 6.21; EC11 6.22 | none |
| UC-AC-7 | 26 | P 7.1, 7.2; A1 7.3; A2 7.4; A3 7.5, 4.9, 2.6; A4 7.6, 5.8; A5 7.7; A6 7.8; A7 7.9, 2.4; A8 7.10; A9 7.11; E1 7.12; E2 7.13; E3 7.14; E4 5.18; E5 7.15; E6 7.16; EC1 7.17, 5.2; EC2 18.2; EC3 7.18; EC4 7.19; EC5 7.20; EC6 7.21; EC7 7.22; EC8 7.2; EC9 7.23; EC10 4.15 | none |
| UC-AC-8 | 18 | P 8.1, 8.2; A1 8.3; A2 8.4; A3 8.5; A4 8.6; A5 8.7; E1 8.8; E2 8.9, 26.2; E3 7.16; E4 7.11, 20.1; E5 7.23; E6 8.10; EC1 8.11; EC2 8.12; EC3 8.1; EC4 8.13; EC5 7.23; EC6 8.7 | none |
| UC-AC-9 | 24 | P 9.1, 9.2; A1 9.3; A2 9.4; A3 9.3, 7.7; A4 8.3; E1 9.5, 6.6; E2 9.6; E3 9.7; E4 9.8; E5 9.9; E6 9.10; E7 9.1; E8 9.1; E9 9.11; E10 9.12; E11 9.6; E12 9.13; EC1 9.12; EC2 9.14; EC3 9.15; EC4 2.22; EC5 9.16; EC6 9.17; EC7 9.11 | none |
| UC-AC-10 | 29 | P 10.1, 10.2; A1 10.3; A2 10.4; A3 10.5; A4 10.6; A5 11.3; E1 10.7; E2 6.20 (blocked, Epic 6); E3 10.8; E4 10.9; E5 10.10; E6 10.5, 10.11; E7 10.12; E8 10.13; E9 10.14, 7.11; E10 10.15; E11 10.16; EC1 10.17; EC2 10.18, 9.15; EC3 7.16; EC4 7.16, 10.8; EC5 10.9; EC6 8.13; EC7 10.19, 10.20; EC8 10.21; EC9 18.6; EC10 10.22; EC11 10.2; EC12 10.23 | none |
| UC-AC-11 | 24 | P 11.1; A1 11.3; A2 11.4, 10.11; A3 11.5; A4 11.6; A5 11.7; E1 11.8; E2 11.9; E3 11.10; E4 11.11; E5 11.12; E6 14.11; E7 11.13; EC1 11.14, 10.2; EC2 11.15; EC3 11.16; EC4 11.17; EC5 11.18; EC6 11.19; EC7 11.20; EC8 11.21; EC9 16.1; EC10 11.2; EC11 11.22 | none |
| UC-AC-12 | 31 | P 12.1 to 12.7; A1 12.8; A2 12.9; A3 12.7; A4 12.6, 7.8; A5 12.10; E1 12.11; E2 12.12; E3 12.13; E4 12.14; E5 12.15; E6 12.16; E7 12.17; E8 12.18; E9 12.19; E10 12.20; E11 12.21; E12 12.22; E13 12.23; E14 12.24; EC1 12.25; EC2 12.10; EC3 12.26; EC4 12.3; EC5 12.15; EC6 10.18; EC7 12.22, 12.27; EC8 12.28; EC9 12.29; EC10 12.14; EC11 12.30 | none |
| UC-AC-13 | 25 | P 13.1, 13.2; A1 13.3; A2 13.4; A3 13.5; A4 11.6; A5 13.6; A6 13.7; E1 12.12; E2 13.8; E3 13.9; E4 13.10; E5 13.11; E6 12.13; E7 13.12; E8 12.24; EC1 13.13; EC2 13.14; EC3 13.15; EC4 13.1; EC5 13.16; EC6 6.3; EC7 11.18; EC8 13.17; EC9 13.11; EC10 22.15 | none |
| UC-AC-14 | 22 | P 14.1, 14.2, 14.3; A1 14.4, 11.15; A2 14.5; A3 14.6; E1 14.7, 14.8, 3.7; E2 3.8; E3 3.9; E4 14.8, 11.12, 4.13; E5 14.9; E6 3.12; E7 14.10; E8 14.11; E9 14.12, 3.16, 22.6; EC1 3.2, 11.2; EC2 14.13; EC3 14.14; EC4 14.15; EC5 11.8; EC6 14.16; EC7 14.17; EC8 14.18; EC9 14.3 | none |
| UC-AC-15 | 16 | P 15.1, 15.2, 15.3; A1 15.4, 10.3; A2 15.5, 10.4; A3 15.6, 10.6; A4 15.7; E1 15.8; E2 15.9; E3 15.10; EC1 15.11; EC2 15.16, 16.1; EC3 15.12, 19.1; EC4 15.13; EC5 6.16; EC6 15.14; EC7 15.11; EC8 15.15 | none |
| UC-AC-16 | 9 | P 16.1, 16.2; A1 16.3 (blocked, Epic 6), 14.6; A2 16.4; A3 16.5; E1 16.6; E2 16.7; EC1 16.2; EC2 16.8; EC3 16.9 | none |
| UC-AC-17 | 16 | P 17.1, 17.2; A1 17.3, 1.3; A2 17.4, 12.3; A3 17.5; A4 17.6; E1 17.7; E2 17.8, 9.6; E3 1.17, 4.12; E4 1.21; E5 1.19; EC1 17.9; EC2 17.10; EC3 1.33, 21.11; EC4 5.29; EC5 17.11, 21.6; EC6 6.6 | none |
| UC-AC-18 | 12 | P 18.1; A1 18.2; A2 18.3; E1 18.4; E2 18.5; E3 18.6; EC1 18.7; EC2 18.4; EC3 18.8; EC4 18.9; EC5 18.10, 4.16, 24.4; EC6 18.11 | none |
| UC-AC-19 | 14 | P 19.1, 19.2; A1 19.3, 5.14; A2 19.4, 21.11; A3 19.5; E1 19.6; E2 19.7; E3 5.33; E4 19.8, 9.8, 26.1; EC1 19.9; EC2 19.10; EC3 19.4; EC4 19.1; EC5 19.1, 15.12; EC6 19.3 | none |
| UC-AC-20 | 17 | P 20.1, 20.2, 20.3, 20.4, 5.20, 15.7; A1 20.5, 4.17; A2 20.6; A3 20.7; A4 20.2, 8.7; A5 4.15, 20.13; E1 20.8; E2 20.9; E3 5.18; E4 13.12; E5 10.14; EC1 20.10; EC2 4.23; EC3 20.4; EC4 20.11; EC5 20.12; EC6 5.32, 20.13 | none |
| UC-AC-21 | 13 | P 21.1; A1 21.3; A2 21.4; A3 21.5; E1 21.6; E2 21.7; E3 21.8; E4 21.9, 1.19; EC1 21.10; EC2 21.11; EC3 21.12; EC4 21.2; EC5 21.13 | none |
| UC-AC-22 | 17 | P 22.1, 22.2; A1 22.3; A2 22.2; A3 22.4; A4 22.5; E1 22.6; E2 22.7; E3 22.8; E4 22.9; E5 22.10; E6 22.11; EC1 22.12; EC2 22.13; EC3 22.14; EC4 22.15; EC5 22.16; EC6 22.17 | none |
| UC-AC-23 | 15 | P 23.1, 23.2; A1 23.1; A2 2.19, 12.10; A3 5.3; E1 23.3; E2 23.4; E3 23.5, 1.16; E4 5.21; E5 23.6; E6 23.7; EC1 23.8; EC2 23.9; EC3 23.10; EC4 22.10; EC5 23.11 | none |
| UC-AC-24 | 14 | P 24.1, 24.2; A1 14.4; A2 7.20; A3 24.3; A4 1.6; E1 24.4, 4.16; E2 20.9, 1.22; E3 14.15; E4 24.5; EC1 24.6; EC2 24.4, 18.10; EC3 24.7; EC4 24.8; EC5 24.9 | none |
| UC-AC-25 | 11 | P 25.1, 25.2, 25.3; A1 6.21; A2 25.4, 21.11; A3 15.15; E1 25.4; E2 25.1; E3 25.3, 11.20; EC1 25.5; EC2 25.6; EC3 25.7; EC4 25.8 | none |
| Cross-cutting | n/a | TC-AC-26.1 to 26.8 (route-table/AST no-body-param test, 401 uniformity across all protected routes, evaluation-order matrix, error envelope and `Retry-After` table, audit schema, golden path, demo walk-through, platform split) | n/a |

Result: 504 of 504 scenarios covered, 0 gaps.

### 27.2 Requested focus areas and where they are tested

| Focus area | Test cases |
| --- | --- |
| Auth boundaries: unauthenticated, wrong role, `must_change_password`, disabled, expired, revoked | 7.1, 7.3, 7.9, 7.12, 7.13, 7.14, 9.1, 10.8, 10.10, 10.11, 12.11 to 12.14, 13.8, 13.9, 26.2, 26.3 |
| Parallel logins vs the hash semaphore | 5.17, 5.27, 6.9, 6.17, 12.27 |
| CLI vs node cross-process writes | 1.6, 1.27, 2.25, 14.4, 24.1, 24.5, 24.6, 7.20, 23.9 |
| Concurrent `POST /documents` and audit ordering | 10.2, 11.14, 11.15, 11.16, 11.3 |
| Regression of public and node-to-node surfaces (no session required) | 15.1 to 15.11, 15.16, 6.16 |
| Audit tamper tests: edit, middle delete, reorder, insert, tail truncation limitation, head-seq regression | 3.7, 3.8, 3.9, 3.10, 3.19, 3.12, 14.10, 14.11 |
| Degraded-mode matrix | 20.1, 20.2, 20.4, 20.6, 20.8, 20.12, 4.10 to 4.13, 15.7 |
| CLI leak tests: argv, abbreviations, error echo, non-TTY | 1.3, 1.9, 1.19, 1.21, 2.14, 22.11 |
| `--no-proxy-headers` and `X-Forwarded-For` spoof | 25.1 to 25.5, 6.21 |
| POSIX-only permission tests (skipped on Windows) | 1.17, 1.33, 3.13, 4.8, 4.12, 4.17, 4.20, 5.28, 20.6, 21.8, 22.9, 24.7 |
| AST import-boundary test | 17.6, 26.1 |
| No staff data on chain | 16.1 to 16.9, 15.16 |

### 27.3 Totals

Counted as table rows with a `TC-AC-` id. Level is the FIRST level listed in the Level column (a case written as "integration + CLI subprocess" counts once, as integration); `unit` includes the in-process `CLI(unit)` form and static scans.

| Section | UC | Count | Section | UC | Count |
| --- | --- | --- | --- | --- | --- |
| 1 | UC-AC-1 | 34 | 14 | UC-AC-14 | 18 |
| 2 | UC-AC-2 | 25 | 15 | UC-AC-15 | 16 |
| 3 | UC-AC-3 | 21 | 16 | UC-AC-16 | 9 |
| 4 | UC-AC-4 | 23 | 17 | UC-AC-17 | 11 |
| 5 | UC-AC-5 | 36 | 18 | UC-AC-18 | 11 |
| 6 | UC-AC-6 | 22 | 19 | UC-AC-19 | 10 |
| 7 | UC-AC-7 | 23 | 20 | UC-AC-20 | 13 |
| 8 | UC-AC-8 | 13 | 21 | UC-AC-21 | 13 |
| 9 | UC-AC-9 | 17 | 22 | UC-AC-22 | 17 |
| 10 | UC-AC-10 | 23 | 23 | UC-AC-23 | 11 |
| 11 | UC-AC-11 | 22 | 24 | UC-AC-24 | 9 |
| 12 | UC-AC-12 | 31 | 25 | UC-AC-25 | 8 |
| 13 | UC-AC-13 | 18 | 26 | cross-cutting | 8 |

**Total: 462 test cases** (460 at creation; TC-AC-12.31 and TC-AC-13.18 added in the D3b doc sync for B-4).

| Level (first listed) | P0 | P1 | P2 | Total |
| --- | --- | --- | --- | --- |
| unit (incl. `CLI(unit)`, static scans) | 29 | 29 | 17 | 75 |
| integration (incl. `UVI`, `PBFT4` harness, `ASGITransport`) | 159 | 122 | 34 | 315 |
| CLI subprocess | 22 | 21 | 7 | 50 |
| compose E2E | 3 | 9 | 5 | 17 |
| manual | 0 | 0 | 5 | 5 |
| **Total** | **213** | **181** | **68** | **462** |

Markers (a case may carry several): `[SLOW]` 22; `[REAL-HASH]` 7; `[POSIX]` 13 whole-case (plus POSIX sub-variants inside 1.15, 2.15, 15.7, 18.5, 20.1 and 20.4, which are `skipif` per parameter); `[WIN]` 4 (1.29, 4.22, 22.17, 24.3); `[BLOCKED-E6]` 3 (4.19, 6.20, 16.3); cases needing docker or a 4-node network: 21 (`compose E2E`, `PBFT4`, `POW4`).

### 27.4 Platform matrix

| Platform | Runs | Skips |
| --- | --- | --- |
| Linux CI / container | Everything except `[WIN]` and `[BLOCKED-E6]` | 1.29, 4.22, 22.17, 24.3 (Windows-only); 4.19, 6.20, 16.3 until Epic 6 ships |
| Windows developer host | All unmarked cases; `[WIN]` cases | Every `[POSIX]` case and POSIX parametrizations (permission modes, symlink refusal, `kill -9` specifics, `fcntl` behaviour); compose cases when docker is absent |

---

## 28. Open Points, Gaps and Contradictions Found While Writing the Test Cases

No use-case scenario is left without a test case (section 27.1). The items below are ambiguities or inconsistencies between the documents that the implementation or the author must resolve; the test cases state which reading they follow.

**Status 2026-12-09 (D3b doc sync): every item is RESOLVED.** Points 2–6 and 9 by the binding decisions B-2…B-9 (PRD v2.4, use cases revision 3, rows amended above); point 1 by the test migration of Slice 3b-9 (no Epic 3 test depended on readiness before validation); points 7, 8, 10–12 as written (implemented that way); point 13 stays blocked on Epic 6; point 14 by the use-case traceability table, which now cites PRD v2.4 FR numbers. Each point carries its resolution in **Resolved:** below.

1. **D-1 versus existing Epic 3 tests.** With validation before readiness, an invalid body sent to a not-ready node is now `422`. Epic 3 tests that post an invalid body to a not-ready node and expect `503` (none is evident in `consensus_network_test_cases.md`, where TC-4.7 uses a readiness failure, but the `tests/node` readiness tests must be checked) have to be reviewed; PRD AC-6 "exactly as before" holds only after validation. TC-AC-10.16 pins the new order, TC-AC-10.12 compares post-validation statuses with the Epic 3 fixtures. **Resolved:** D-1 is implemented; the migrated Epic 3 tests pass and TC-AC-10.16 pins the order.
2. **`sessions.json` with an unknown `format_version`.** UC-AC-4-E2 says degraded mode; UC-AC-4-E6 and PRD FR-11 say a corrupt `sessions.json` gives an empty session set and "is the one store problem that does not degrade the node". The two agree only if "corrupt" means unparseable. TC-AC-4.11(b) follows UC-AC-4-E2 (parseable file with an unknown version is degraded) and TC-AC-4.15 follows E6 (unparseable is not). Please confirm. **Resolved (B-2):** an unknown version is treated like an unparseable file — ERROR and an empty session set, never degraded; TC-AC-4.11(b) amended.
3. **Zero-operator WARNING text.** PRD FR-3 says "no active operator account exists", UC-AC-4 step 5 says "no operator account exists". TC-AC-4.18 asserts only the stable substrings `operator` and `create --role operator`. **Resolved (B-3):** the text is "no active operator account exists"; UC-AC-4 step 5 and TC-AC-4.18 aligned.
4. **Default page size versus `MAX_PAGE_SIZE`.** `GET /admin/accounts` has default `limit` 100 and `GET /admin/audit` default 50, while `MAX_PAGE_SIZE` (Epic 3, `config.py`: default 100, range 1..1000) can be set below those defaults. Whether an omitted `limit` is clamped to `MAX_PAGE_SIZE` or answers `422` is unspecified; TC-AC-12.8, 13.1 and 18.9 test explicit `limit` values only. **Resolved (B-4):** an omitted `limit` means `min(default, MAX_PAGE_SIZE)`, an explicit value above the maximum is `422`; TC-AC-12.31 and TC-AC-13.18 added.
5. **D-5 versus D-2.** After a head-seq regression the node stays audit-degraded until restart (D-5) although degraded modes otherwise recover without restart (D-2). TC-AC-14.11 asserts only what D-5 states: restoring the file does not clear it, a restart does. Whether `audit-repair` should clear it is NOT specified and is not asserted. **Resolved (B-5):** `audit-repair` does NOT clear a head-seq regression; only a restart does; TC-AC-14.11 amended.
6. **Limiter key when the transport address is unavailable (D-12).** `source_ip` is `null`, but which key the login limiter uses for such requests is not stated (a shared "unknown" bucket would make the per-IP lock global for them). TC-AC-25.8 requires only that the key is defined and bounded, with no crash and no `500`. **Resolved (B-6):** all such requests share the one IP key `"<unknown>"`; TC-AC-25.8 amended.
7. **Test-harness limits.** `TestClient` cannot prove `--no-proxy-headers`, access-log redaction, chunked-body bounding or `--workers` behaviour (it bypasses uvicorn): those cases are specified as `UVI` (real uvicorn plus `httpx`). Concurrency cases need `httpx.AsyncClient` with `ASGITransport` (the sync `TestClient` serialises calls). A second loopback address (`127.0.0.2`) used in TC-AC-25.2 exists by default on Linux and Windows but not on macOS. **Resolved:** the `UVI` cases run against a real uvicorn server (`tests/node/test_auth_uvicorn.py`, `test_accounts_service.py`).
8. **Rotating-XFF test design.** UC-AC-25-E2 says "25 failed logins" with rotating `X-Forwarded-For`; with a single username the per-username lock (5) would answer `429` first and mask the IP threshold. TC-AC-25.1 therefore rotates usernames (at most 4 failures each). **Resolved:** implemented as written.
9. **Injectable waits.** The use cases name an injectable clock for TTL, lockout and windows, but the 2 s hash-slot wait (UC-AC-5-E7, 9-E12, 12-E12), the 2 s node lock wait and the 10 s CLI lock wait (UC-AC-24-E2, 1-E13, 3-E10, 22-E3) also need an injectable time source, otherwise those cases take real seconds (TC-AC-1.22 keeps one real 10 s run marked slow). This is a testability requirement for the implementation plan. **Resolved (B-9):** every wait and clock is injectable (PRD v2.4 NFR "Testability").
10. **Message text is not pinned.** UC-AC-3-E1 names the failed check `entry_hash mismatch`; other CLI messages are described but not worded. The test cases assert the exit code, the line number and one stable substring, never the full sentence; the implementation should fix the wording. **Resolved:** tests assert exit codes, line numbers and stable substrings only.
11. **Inode-based change detection (UC-AC-7-EC5).** The guarantee holds for the specified write path (temp file plus `os.replace`). A filesystem that reuses an inode number after unlink could defeat a delete-then-create replacement; TC-AC-7.20 and 24.6 exercise only the specified path, so this residual is neither tested nor claimed. **Resolved:** residual accepted; the accounts directory must be on a local filesystem (PRD v2.4 FR-17).
12. **UC-AC-18-E1 value list.** The listed out-of-range values (59, 86401, 0, 101, 1001, 10001, 9, 86401, 99, 0, 17) do not name their variables; TC-AC-18.4 enumerates explicit values per variable (including the lower bound of each range). **Resolved:** TC-AC-18.4 enumerates the values per variable.
13. **Epic 6 dependencies.** Three cases are specified but blocked until Epic 6 delivers its pieces (limiter ordering TC-AC-6.20, snapshots TC-AC-4.19 and 16.3); `GET /metrics` is exercised in TC-AC-15.1 and 17.10 only "when delivered". **Open by design:** still blocked until Epic 6.
14. **Traceability numbering.** The use-case traceability table uses PRD v2.2 FR numbers while the PRD is now v2.3 (FR-22 auth-degraded mode exists, FR-3/FR-15 were extended). Test cases cite use-case ids only; no FR numbers are used, so they stay valid after the doc-sync. **Resolved:** the use-case traceability table cites PRD v2.4 (FR-1..FR-22).
