# Use Cases: Consensus & Node Network (Epic 3)

> Based on [PRD](../PRD.md) v1.9 — Epic 3: Consensus & Node Network
>
> Updated 2026-12-09 (Epic 3b as built, PRD v2.4): UC-4 now requires an issuer Bearer session (Actor, Preconditions) and gains UC-4-E9 (authentication before body parsing, `401`/`403`/`503` codes, validation before readiness D-1, fail-closed `issue_requested` audit). Nothing renumbered; node-to-node channels and public `GET` endpoints are unchanged.
>
> Updated 2026-11-20, wave E (as built): UC-1-E5 (older registration only as a TTL refresh, gossip verification off the loop), UC-3-EC7 (DNS pools, extra netguard ranges, page-by-page suffix checks, validator backoff escalation), UC-6-EC5 (bounded Byzantine log, `BYZANTINE_RESET_ON_BOOT` as a one-shot digest), UC-7-E3 / UC-7-E4 (8 handshakes, bounded link state, cancelled handshake closes the socket), UC-11-E3. No UC IDs renumbered or renamed.
>
> Updated 2026-11-20 (hardening pass before Slice 19, as built). Changed: UC-1-E5 (EVERY signed registration, validators and non-validators, with proof of possession; 10-minute freshness window; verified with the key in force now; normalized PEM), UC-1-A (seed registration in parallel and periodic), UC-1-E4 (own keys must be in force at boot), UC-1-EC2 (registry cap 256, TTL, eviction), UC-2 (`GET /peers` pagination), UC-3 (step 3: divergence validated from the common ancestor with a pre-check of the first divergent block, replacing "full from genesis"; polled set, per-peer backoff), UC-6 / UC-15-E3 / UC-16 (the `WS /ws/pbft` wording is a logical channel on the authenticated peer link), UC-12 (`GET /node/info` has 15 fields: adds `liveness`, `byzantine_events`, `serving`; `quorum_status` vs `liveness` precedence), UC-14 (`valid_from`), UC-16-EC6 (censorship is now detected and tested), UC-17 (replace validated outside the lock). Wave D (final security review follow-ups, as built): UC-1-E5 (key rotation replaces the stored validator key; `stale_registration` only beyond `MAX_FUTURE_SKEW_MS`), UC-3-F (boot applies the future-timestamp cap), UC-3-EC7 (validator backoff cap 30 s, outbound address guard), UC-3-EC8 (replace re-runs the adoption rule under the lock), UC-6-EC4 / UC-6-EC5 (`PBFT_ALLOW_MISSING_STATE` warning, event deduplication, `BYZANTINE_RESET_ON_BOOT`), UC-7-E4 (non-validator links 8, dial loops), UC-11-E3, UC-14-EC6 (new: `revoked`), UC-17 / UC-17-A4. New: UC-1-E6 (address rules), UC-1-E7 (registry full), UC-3-EC7, UC-3-EC8, UC-4-E8 (body limits, strict JSON), UC-5-EC4 (PoW staleness bound), UC-6-EC4, UC-6-EC5 (PBFT state file, persisted Byzantine events), UC-7-E3, UC-7-E4 (network DoS limits), UC-11-E3 (config bounds), UC-12-EC4 to UC-12-EC6, UC-14-EC3 to UC-14-EC5, UC-16-EC7 (full primary mempool answers `not_primary`), UC-17-A4. No UC IDs renumbered or renamed.
>
> Updated 2026-11-06 (review fixes, multi-institution topology approved). Added: UC-3-F (startup sync before serving, bounded by `STARTUP_SYNC_TIMEOUT_S`), UC-3-G (tamper demo self-healing, FR-27(c)), UC-3-EC4 (startup sync timeout, no all-nodes-start-at-once deadlock), UC-3-EC5 (`INIT_CHAIN` first-start only), UC-1-EC4 (cold start of all 4 nodes at once), UC-11-EC2 (startup bounds and `INIT_CHAIN`), UC-16-EC6 (Byzantine primary censorship, known limitation, no test). Changed: UC-1-D (own issuer set by env `ISSUER_ID`, registry holds all four, issuerN<->nodeN pairing NOT enforced by code; `issuer_name` rules), UC-4-A2 (what the cross-institution scenario means in PoW per PRD FR-22), UC-4-A3 (PBFT-only), UC-4-E6 (hash-capture known limitation, decision D-A), UC-12 (`GET /node/info` now 11 fields: adds `issuer_id`, `issuer_name`, decision D-B), UC-13 (`issuer_name` rules). No UC IDs renumbered or renamed.
>
> Updated 2026-11-06 (approved topology decision, multi-institution model): The earlier "single shared issuer identity" simplification is REMOVED. Topology is now one validator node per institution (4 institutions node1..node4, n=4, f=1), each institution with its OWN issuer identity/key (issuer1..issuer4 paired with node1..node4). Changed: UC-1-C (one validator per institution; extra same-institution nodes are non-validator peers), UC-1-D (four-issuer `IssuerRegistry`, optional `name`, per-institution pairing), UC-1-E4 (NEW: boot cross-check of issuer/node key stores against `IssuerRegistry`/`ValidatorSet`, fail fast), UC-1-EC3 (NEW: static-config governance limitation / divergent-registry known risk), UC-4 (record carries the RECEIVING node's institution issuer_id; PBFT forward branch; new UC-4-A2 cross-institution demo scenario, UC-4-A3 mixed-issuer blocks, UC-4-E7 signing with a foreign issuer key), UC-13 (`issuer_name` in lookup response), UC-14-EC2 (multi-issuer is now the primary configuration). No UC IDs renumbered or renamed.
>
> Updated 2026-10-28 (PRD v1.9 alignment): UC-16-E9 gains the adjacent check pair 4/5 (applies once Epic 6 Slice 31b exists; owned by Slice 31b; cross-references E6-UC-4-E1). No UC IDs added or removed.
>
> Updated 2026-10-28 (PRD v1.8 alignment, architecture-review round 3): Added UC-15 (PBFT `forward_record` contract: `RecordForwarder` and reply-code-to-HTTP mapping; owned by plan Slice 13), UC-16 (`forward_record` channel on `WS /ws/pbft`: authentication, handler check order, dedupe, view change, late replies; owned by plan Slice 17b) and UC-17 (`ChainState` append-vs-chain-sync-replace concurrency, PRD FR-32; owned by plan Slice 16a). Numbering note: the plan maps E3-UC-15 (reply-code-to-HTTP mapping, Slice 13), E3-UC-16 (`forward_record` channel, Slice 17b) and E3-UC-17 (`ChainState`, Slice 16a) to UC-15, UC-16 and UC-17 of this file. UC-4 step 3 and UC-4-E2 now cross-reference UC-15/UC-16. These behaviours were previously described only in the Epic 6 file (former E6-UC-4-A4...A10, E2, E3, E7, E8); Epic 6 now keeps only its additions (the `IssuerRegistry` check and `unregistered_issuer` reply, PoW block-level evidence, snapshot copy). Existing UC-1 to UC-14 are otherwise unchanged.
>
> Updated 2026-09-07 (v1.3 pass): Revised UC-1, UC-4, UC-14 to align with PRD v1.3 (architecture-review polish, FINAL). Key changes: `IssuerRegistry` (UC-1-D) is redefined from "which issuer identity(ies) this node signs as" into a **network-wide** `issuer_id → public_key` trust store covering every issuer identity used anywhere in the network, since it also backs verification of OTHER nodes' `DocumentRecord` signatures (Epic 2 UC-4's new explicit signature-check step) — (superseded 2026-11-06: the demo network now has one issuer per institution, see the 2026-11-06 note above); UC-4's PBFT forward-to-primary branch is clarified to state which `issuer_id` ends up on the record (the RECEIVING node's own institution issuer, signed by whichever node received and signed the submission — never the forwarded-to primary's identity); the key resolver constructed/injected in UC-14 (and consumed by UC-3, UC-6, UC-8, UC-12) is now explicitly time-aware — `resolve_node_key(node_id, at_timestamp)` / `resolve_issuer_key(issuer_id, at_timestamp)` — rather than a single-valued map, since a single-valued map cannot represent both a retired and an active key for the same identity; UC-4-E6's duplicate-hash rejection and UC-4-EC2's concurrent-submission lock scenario are updated to explicitly state the broadened scope — a `hash` already present in the current pending batch/mempool is also rejected with `409`, not only a hash already in a finalized block — making UC-4-EC2's lock scenario a direct, explicit consequence of this rule rather than an implicit exception. No use cases were removed; numbering is unchanged.
>
> Updated 2026-09-07 (v1.2 pass): Revised UC-1, UC-3, UC-4, UC-5, UC-6, UC-12, UC-13 and added UC-14 to align with PRD v1.2 (second architecture-review round). Key changes: `POST /documents` (UC-4) now explicitly accepts an UNSIGNED `{hash, metadata}` body — the node signs the resulting `DocumentRecord` server-side with its configured `IssuerKeyPair` (confirmed architectural decision), and rejects with `409 Conflict` any `hash` already present in ANY finalized block (single, authoritative duplicate-hash policy — no more "return earliest match" ambiguity, see UC-13-EC1); each node now also loads a boot-time `IssuerRegistry` (`issuer_id → public_key`) alongside the existing `ValidatorSet`, and `ValidatorSet` gains a per-entry `retired_at` field so rotated validator keys stay resolvable (UC-1-C, UC-1-D, new UC-14); the hashed preimage's `proposer_id` (present for BOTH PoW and PBFT) is now the single source of truth for proposer identity — PBFT's `sealed_consensus.primary_id` is removed (UC-5, UC-6); chain-sync (UC-3) and the `GET /node/info` validity cache (UC-12) now explicitly run the SAME full Epic 2 validation checklist — including PBFT `commit_signatures[]` quorum verification — via an injected key resolver/`expected_difficulty`/`ValidatorSet` (new UC-14); `GET /node/info` (UC-12) now reads from a continuously, incrementally-updated validity cache rather than performing a full revalidation on every call; the fork tie-break rule (UC-3-EC1) is now explicitly PoW-only — a same-height PBFT fork is a Byzantine-fault event, never silently tie-broken. No existing use cases were removed; numbering is unchanged except for the new UC-14 at the end.
>
> Updated 2026-09-07 (v1.1 pass): Revised UC-1, UC-3, UC-4, UC-5, UC-6, UC-7, UC-8, UC-9 and added UC-12, UC-13 to align with PRD v1.1 (post architecture-review). Key changes: a static, boot-time `ValidatorSet` is now distinct from the dynamic `PeerInfo` gossip registry and is the sole basis for PBFT quorum counting (closes C-4); each node is now both a WS server and WS client via a `PeerConnectionManager` with reconnect/backoff (closes M-5); PBFT view-change is documented as an explicit simplified round-robin mechanism (closes M-6); the primary's own pre-prepare counts toward its own prepare quorum (closes M-7); crash faults and Byzantine faults are now distinguished failure classes (closes M-9); fork tie-break is lowest-tip-hash-only; chain-sync requires full revalidation on divergence before the local tip (closes M-14); `GET /chain` requires pagination; `POST /blocks/submit` is renamed `POST /documents`; `GET /documents/search` is renamed/relocated to `GET /documents/{hash}` (owned by Epic 3, new UC-13); a new `GET /node/info` endpoint is added (new UC-12); and a standard error envelope plus Pydantic validation (hash pattern, metadata size limit) applies across endpoints (closes M-11). No existing use cases were removed; numbering is unchanged except for the two additions at the end.

This document covers the multi-node network layer built on top of Epic 2's core library: peer registration/discovery, REST chain synchronization, WebSocket block/PBFT-message broadcast, the PoW and PBFT consensus implementations, and the docker-compose multi-node deployment. Actors include node processes (self and peers), the network operator (running docker-compose), and adversarial/byzantine nodes (base rejection behavior — full attack scenarios are exercised in Epic 5).

**Cross-cutting API contract (PRD FR-19, closes M-11):** every REST endpoint in this document returns errors using a single JSON envelope: `{"error": {"code": "<machine_readable_code>", "message": "<human_readable_message>", "details": {...}}}`. All request bodies are validated with Pydantic models; hash-valued fields (`document_hash`, `previous_hash`, `block_hash`, etc.) must match `^[0-9a-f]{64}$`; `DocumentRecord.metadata` has a server-enforced maximum size, with oversized metadata rejected as a validation error. Error flows below reference this envelope rather than restating its shape each time.

---

## UC-1: Node Startup and Peer Registration

**Actor**: Node process (self), peer node
**Preconditions**: Node process starts with configuration specifying its own identity, a list of known/seed peers (for `PeerInfo`), and — independently — its boot-time `ValidatorSet` (see UC-1-C below)
**Trigger**: Node startup, or an explicit `POST /peers/register` call from another node

**Scope note (closes C-4):** this use case governs the dynamic `PeerInfo` gossip registry only — connectivity and broadcast fan-out. It has no effect whatsoever on PBFT quorum counting. Quorum (2f+1) is computed exclusively over the separate, static `ValidatorSet` described in UC-1-C and referenced by UC-6; growing `PeerInfo` via registration never changes the quorum threshold.

### Primary Flow (Happy Path)

1. Node A calls `POST /peers/register` on node B with `{node_id, host, port, public_key, issued_at, signature}` (the `public_key` here is A's `NodeKeyPair` public key, used for peer/transport authentication — not the `IssuerKeyPair`; as built, `issued_at` and `signature` are required for EVERY identity, see UC-1-E5).
2. Node B adds A to its `PeerInfo` peer list (recording `last_seen`) and returns its current peer list to A (at most 256 entries, UC-2).
3. Node A merges B's returned peer list into its own known peers (basic gossip-style discovery).

**Postconditions**: Node A is aware of node B and of B's other known peers via `PeerInfo`; B is aware of A. `ValidatorSet` membership and PBFT quorum threshold are unaffected by this flow.

### Alternative Flows

- **UC-1-A: Startup with multiple seed peers** — node registers with each configured seed peer at startup, accumulating peer knowledge from each. **As built (2026-11-20):** all seeds are contacted in parallel, each with its own retry backoff (an unreachable seed never delays the others), and the node re-registers with every seed periodically (every 30 s, `SEED_REFRESH_S`) with a freshly signed payload (new `issued_at` per attempt), which keeps the node's entry alive against the peer TTL (UC-1-EC2). The HTTP client is bounded: no redirects are followed, the reply is capped at 1 MiB, the whole request times out after 5 s, and a non-object reply is refused.
- **UC-1-C: Static `ValidatorSet` boot configuration (closes C-4; extended in v1.2 with `retired_at`)** — independently of any `POST /peers/register` traffic, each node loads a fixed, static `ValidatorSet` from boot-time config: a list of validator node identities/`NodeKeyPair` public keys, with a fixed `n` (size) and derived `f` (`n ≥ 3f + 1`). **Topology (2026-11-06): exactly ONE validator node per institution.** The demo network has 4 institutions (node1..node4), so `n=4`, `f=1`. Any additional node run by the same institution is a non-validator peer (`PeerInfo` only) and is never in the `ValidatorSet`, because BFT assumes independent failures and a blockchain is meaningful only when several mutually distrusting parties each hold the chain. The node logs its `ValidatorSet` (`n`, `f`) at boot. The `ValidatorSet` is never mutated at runtime and is never derived from or updated by `PeerInfo` registrations — it is the sole input to PBFT quorum counting (UC-6). Each entry carries a nullable `retired_at` (epoch-ms) field (v1.2, NEW): when a validator's `NodeKeyPair` is rotated or the validator is removed, its old entry is marked `retired_at` rather than deleted, so its public key remains resolvable — via the key resolver constructed in UC-14 — for verifying `proposer_signature`/`commit_signatures` on blocks it produced/attested to BEFORE the rotation.
- **UC-1-D: `IssuerRegistry` boot configuration (NEW in v1.2; scope broadened and redefined in v1.3, closes second-round CRITICAL — key registries)** — each node also loads a static, boot-time `IssuerRegistry`: `issuer_id → public_key`. **v1.3: this is redefined as a network-wide trust store** covering every issuer identity used anywhere in the network — NOT merely "which issuer identity(ies) this node itself signs as." It serves two roles: (a) identifying which `issuer_id` this node signs new `DocumentRecord`s as when it produces them via `POST /documents` (UC-4) — always its OWN institution's issuer, AND (b) supplying the issuer-half of the key resolver used by Epic 2's chain-validation function to VERIFY `DocumentRecord` signatures found in blocks received from ANY node in the network (Epic 2's new explicit per-block signature-check step). **Multi-issuer is the primary model (2026-11-06; replaces the earlier single-shared-issuer simplification):** each institution has its OWN issuer identity and key, paired with its validator node (institution i = node_i + issuer_i, i.e. issuer1..issuer4 with node1..node4). A node signs new `DocumentRecord`s ONLY with its own institution's `IssuerKeyPair` and holds only that private key. **The node's own issuer is set by the env variable `ISSUER_ID`; the `IssuerRegistry` (identical on all nodes, static boot config) holds all four issuers' public keys.** The conventional pairing issuerN<->nodeN is NOT enforced by code (known limitation: a misconfigured `ISSUER_ID` that is still registered and matches the node's issuer key store boots normally); the only boot checks are those of UC-1-E4. Blocks may therefore contain records of different issuers. Each registry entry carries an OPTIONAL display field `name` (institution name; defaults to `issuer_id` when omitted) — additive only, not part of the signed record or any hashed preimage. **`issuer_name` rules (2026-11-06):** (1) `name` values are unique across the registry (a duplicate name makes boot fail fast with an error naming the duplicated name); (2) `name` is non-empty and at most 100 characters (an empty or over-length name makes boot fail fast); (3) when a record's `issuer_id` is not present in the registry, the displayed `issuer_name` equals that `issuer_id`; (4) the name is display-only and is NOT covered by any record signature, Merkle proof or block hash, so changing a name in config never invalidates the chain. The node logs its loaded `IssuerRegistry` (`issuer_id`) at boot, alongside its `ValidatorSet` (UC-1-C). Together, `IssuerRegistry` and `ValidatorSet` back the injected, time-aware key resolver constructed in UC-14 and consumed by every Epic 2 chain-validation call this node makes (UC-3, UC-6, UC-12).

### Error Flows

- **UC-1-E1: Seed peer unreachable at startup** — the configured seed peer's container/process is not yet up (common during docker-compose cold start). Node retries with backoff rather than crashing or giving up permanently.
- **UC-1-E2: Duplicate registration** — the same `node_id` registers again (e.g., after a restart). System updates the existing `PeerInfo` entry's `last_seen`/`host`/`port` rather than creating a duplicate entry. As built, the repeat must be a newer signed registration (UC-1-E5); an older one is `409 stale_registration`, and for a non-validator a different public key than the held one is `409 peer_key_mismatch`.
- **UC-1-E4: Issuer key store does not match `IssuerRegistry` at boot (NEW 2026-11-06; the Slice 10 boot cross-check, spelled out because every institution has its own issuer key)** — at startup the node cross-checks its own key material against the static boot config before accepting any traffic. Three cases: (a) the private key in the node's issuer key store does not derive the public key registered in `IssuerRegistry` for its `ISSUER_ID`; (b) `ISSUER_ID` is absent from `IssuerRegistry`; (c) no issuer private key is present in the key store. In all three the node refuses to boot (fail fast, non-zero exit) with an explicit error naming the failed check and the `ISSUER_ID`, containing NO key material (no private or public key bytes, no key-file contents). The same fail-fast rule applies to the `NodeKeyPair` versus its own `ValidatorSet` entry: a private key that does not derive the registered public key, a `node_id` absent from `ValidatorSet`, or a missing `NodeKeyPair` each abort boot with a key-material-free error. The node never silently generates a replacement key and never starts in a degraded signing mode. **As built (2026-11-20):** the node's own `NodeKeyPair` and issuer key must also be IN FORCE at boot (a `valid_from` in the future, UC-14-EC3, is a boot error), and the issuer key and the node key must not be the same key (Epic 2 UC-8-E10), and a key file that is a symlink or group/other-accessible on POSIX is refused (Epic 2 UC-8-E9): each aborts boot with a key-material-free error. The persisted chain is judged at boot with the full runtime checklist, including cross-block duplicate documents (UC-3-EC6 (c)), not only the core checks.
- **UC-1-E5: Unauthenticated, mismatched, stale or unsigned registration (security fix H4; extended 2026-11-20, as built)** — EVERY registration, for a `ValidatorSet` identity and for any other identity, must carry `issued_at` (epoch ms) and a `signature` over `{domain: "node/peer-register/v1", node_id, host, port, public_key, issued_at}`. For a `node_id` that belongs to the `ValidatorSet` the signature is verified with the key the `ValidatorSet` holds for that id AT THE CURRENT TIME (a retired or not-yet-valid key cannot register); for any other identity the signature must verify with the very key it registers (proof of possession, so nobody can register a key they do not hold). Freshness: `now - 10 min <= issued_at <= now + MAX_FUTURE_SKEW_MS`. The node responds, via the standard error envelope, with: `403 registration_unauthenticated` when `issued_at` or `signature` is missing, the signature is invalid (including a validator signature by another key or over another host/port, and a non-validator signature by a key other than the registered one), `issued_at` is more than `MAX_FUTURE_SKEW_MS` ahead of the node's clock, or `issued_at` is older than 10 minutes (the fixed `REGISTRATION_MAX_AGE_MS` window, which bounds replay of a captured registration); `409 peer_key_mismatch` when a validator id supplies a key that differs from the `ValidatorSet` key, or a registered non-validator id re-registers with a different key (the held entry stays unchanged); `409 stale_registration` when `issued_at` is older than the held entry's by MORE than `MAX_FUTURE_SKEW_MS` (any identity; wave D R11 — a clock step back must not lock a validator out of re-registering). **Wave E (N1):** a registration older than the held one but inside that tolerance is accepted only as a TTL refresh with the SAME `host:port`; a changed address needs `issued_at >=` the held one (otherwise `409 stale_registration`), and the held `issued_at` never goes back, so replaying older published registrations cannot walk it back. Gossip signature checks run off the event loop, and gossip and the endpoint store keys through one helper. After a key rotation (wave D R2) a re-registration or gossiped entry of a `ValidatorSet` id replaces the stored key with the `ValidatorSet` key in force now, so a rotated validator is never refused forever; only non-validator ids keep the `peer_key_mismatch` rule. The own-address check (UC-1-E6) is a plain string comparison, so an alias of the node's own address is not caught (accepted, harmless). Keys are compared and stored as normalized PEM (a validator id stores the `ValidatorSet` key), so formatting differences neither bypass nor trigger the mismatch check. In every error case `PeerInfo` is not modified, so nobody can squat an id or redirect its address; a legitimate address change needs a newer signed registration. The same rules apply to gossiped peer lists (the merge of a seed's reply): any entry without a valid signature, a routable address (UC-1-E6) or a fresh `issued_at` is skipped, and the seed's own entry in its reply is signed. Non-validator identities still carry no quorum weight and never affect the `ValidatorSet`.
- **UC-1-E6: Unroutable peer address (NEW 2026-11-20, as built)** — a registration (or gossiped entry) whose `host`/`port` is a loopback address, `localhost` or `*.localhost`, a link-local, unspecified or multicast IP, a legacy IPv4 form (for example a decimal, octal or short dotted form), or this node's own `(NODE_HOST, NODE_PORT)` is refused with `422 invalid_peer_address`; private ranges and DNS names are allowed. The optional boolean `ALLOW_LOOPBACK_PEERS` (default false) admits loopback addresses for single-machine development. At boot, a node whose own `NODE_HOST` is loopback/`localhost` while `SEED_PEERS` is set fails with a configuration error (unless `ALLOW_LOOPBACK_PEERS` is true), because it could not be reached by those seeds. The check applies to validator ids too.
- **UC-1-E7: Peer registry full (NEW 2026-11-20, as built)** — see UC-1-EC2: when the registry is at its cap and every entry is protected (a `ValidatorSet` identity), a new id is refused with `503 peer_registry_full`; otherwise the stale-most non-validator entry is evicted to make room.
- **UC-1-E3: Malformed registration payload** — missing `public_key` or `host`, or a `public_key` that fails Pydantic validation. System returns a 400-level validation error using the standard error envelope (PRD FR-19).

### Edge Cases

- **UC-1-EC1**: A node attempts to register itself (`node_id` equals the receiving node's own id). System rejects/ignores the self-registration.
- **UC-1-EC2**: Peer list grows very large due to many registrations (potential Sybil flood, see Epic 5). The base engine must not crash or exhaust memory. **As built (2026-11-20):** `PeerInfo` is bounded: at most 256 entries (`DEFAULT_MAX_PEERS`), a non-validator entry that has not been refreshed for 600 s (`PEER_TTL_S`) is evicted, and a full registry makes room by evicting its stale-most non-validator entry; `ValidatorSet` identities are never evicted, so a flood cannot push a validator out; only when every entry is protected is a new id refused (`503 peer_registry_full`, UC-1-E7). Registrations also need a proof of possession and a routable address (UC-1-E5, UC-1-E6), and a request body over 8 KiB is refused (UC-4-E8). Rate-limiting beyond this remains a known gap measured by Epic 5. Critically, since `PeerInfo` growth never affects `ValidatorSet`-based quorum (see Scope note above), even a `PeerInfo` flood cannot bias PBFT consensus outcomes — it can at most affect connectivity/broadcast load.
- **UC-1-EC4 (NEW 2026-11-06 — all four nodes start at once)**: `docker-compose up` starts node1..node4 simultaneously; every node's seeds are still unreachable and every node's startup sync (UC-3-F) has no responsive peer. Expected: registration retries with backoff (UC-1-E1) and no node waits forever; each node's startup sync is bounded by `STARTUP_SYNC_TIMEOUT_S` (UC-3-EC4), after which it serves its local chain with a logged warning. All four nodes reach serving state without deadlock; later peer contact re-syncs normally (UC-3).
- **UC-1-EC3 (NEW 2026-11-06 — static-config governance limitation and known risk)**: `ValidatorSet` and `IssuerRegistry` are static boot config and must be identical on all four nodes. Adding or removing an institution is a coordinated config change on EVERY node plus restart (documented governance limitation; no runtime membership protocol). KNOWN RISK / future work only (NOT a requirement): if a node's registries diverge from the others, that node silently forks its own view (e.g., it rejects blocks containing records of an issuer it does not know, or counts a different quorum); a registry fingerprint exchanged at peer registration is a possible future hardening. No detection behaviour is specified or tested.

### Data Requirements

- **Input**: `{node_id, host, port, public_key}`.
- **Output**: Peer's current `PeerInfo` list.
- **Side Effects**: `PeerInfo` registry updated on both sides (in-memory, and/or persisted `PeerInfo` records). `ValidatorSet` is never written by this flow.

---

## UC-2: List Known Peers

**Actor**: Node process (self), or an operator/monitoring tool
**Preconditions**: None
**Trigger**: `GET /peers`

### Primary Flow (Happy Path)

1. Caller requests `GET /peers`.
2. Node returns its current list of known `PeerInfo` records. This endpoint reflects `PeerInfo` only — it does NOT reflect `ValidatorSet` membership; the static validator list is exposed instead via `GET /node/info` (UC-12). **As built (2026-11-20):** the list is paginated with `limit` (1..256, default 256) and `offset`; the reply of `POST /peers/register` carries at most 256 entries.

**Postconditions**: Caller has an up-to-date view of the node's known `PeerInfo` peers.

### Error Flows

- **UC-2-E1**: Node has not yet registered with anyone (fresh start). Returns an empty list — not an error.

### Data Requirements

- **Input**: None.
- **Output**: List of `PeerInfo` (`node_id`, `host`, `port`, `public_key`, `last_seen`).

---

## UC-3: Chain Synchronization

**Actor**: Node process (requesting node), peer node (source of truth for this request)
**Preconditions**: Two or more nodes online; local chains may differ in length/content
**Trigger**: A node requests `GET /chain` from a peer — periodically, on startup, or upon detecting it is behind (e.g., a broadcast referenced a block it doesn't recognize)

### Primary Flow (Happy Path)

1. Node A requests `GET /chain` (optionally paginated via `?from=&to=`, see UC-3-D) from node B.
2. A validates B's returned chain using Epic 2's chain-validation function (Epic 2 UC-4), invoked with **A's own injected key resolver, `expected_difficulty` (PoW), and `ValidatorSet` (PBFT)** — constructed and maintained per UC-14 — never by having Epic 2 look up keys/policy itself.
3. A determines whether B's chain is a **simple, non-diverging extension** of A's local chain (i.e., B's chain shares A's current tip as an ancestor) or **diverges before A's local tip**:
   - **Simple extension**: A validates only the new blocks incrementally from its current tip forward (Epic 2 UC-4-A), using the identical injected resolver/checklist.
   - **Diverging fork (closes M-14; as built 2026-11-20 — replaces "full validation from genesis")**: A finds the last common block with its OWN trusted chain (a binary search with small requests), PRE-CHECKS the first divergent block before downloading more (a single-block extension against A's own parent: hash, link, proposer signature, Merkle root, PoW difficulty or PBFT quorum, future timestamp, duplicate document — a fork whose first block fails is rejected without a large download), and then validates the divergent suffix with the extension checklist (`validator.extension`) starting from the common ancestor, which is A's own already-validated block. The ancestry below the common ancestor is A's own trusted chain, so nothing is skipped that A has not itself validated; validation still never starts from B's claims about blocks A holds. The full chain checklist from genesis (`validator.full`) is used only when not even genesis is a trusted common ancestor. For a PBFT same-height divergence see UC-3-EC1 and UC-3-EC8.
   - **Single validation checklist, always (v1.2, closes second-round MAJOR; the per-block order is now structural, hash, link, difficulty/quorum, Merkle, signatures, index/timestamp/duplicates — Epic 2 UC-4)**: whichever mode runs, the checklist is the SAME one used for live proposal validation (UC-6/UC-8) and for refreshing the `GET /node/info` validity cache (UC-12) — for PBFT chains this explicitly includes `commit_signatures[]` quorum verification (≥2f+1 over the injected `ValidatorSet`, `failure_type = "quorum"` on failure). Chain-sync never uses a lighter or partial check.
4. If B's chain is valid and longer (PoW: longest-valid-chain rule; PBFT: higher latest-finalized-height rule) than A's own, A adopts B's chain, replacing its local state.

**Postconditions**: A's local chain reflects the most advanced valid chain it has observed, or remains unchanged if no peer offered a better one.

### Alternative Flows

- **UC-3-A: Range-based sync** — A requests only blocks after its current tip index, rather than the full chain, for efficiency on long chains. This is valid only for the simple-extension case (step 3); a diverging fork always triggers the divergence procedure of step 3 (common ancestor, pre-check, suffix validated from the ancestor) regardless of range requested, never an unchecked append from the tip.
- **UC-3-B: PBFT finalized-height rule** — under PBFT, the comparison uses latest-finalized-height rather than raw chain length, since PBFT blocks are only adopted once finalized by quorum (counted over the `ValidatorSet`, see UC-6).
- **UC-3-D: Paginated `GET /chain` (PRD FR-18)** — `GET /chain` supports `?from=<index>&to=<index>` to return a bounded range of blocks, with a server-enforced maximum page size; a request for a full historical sync on a long chain is expected to be issued as multiple paginated requests rather than one unbounded dump.

- **UC-3-F (NEW 2026-11-06): Startup sync before serving (PRD FR-27(c))** — on every restart a node loads its persisted chain, then runs UC-3 against its peers BEFORE it serves requests or proposes (this closes the locally undetectable rollback-to-valid-prefix gap of Epic 2). The wait is bounded by `STARTUP_SYNC_TIMEOUT_S` (UC-3-EC4). Once sync completes (a peer chain adopted, or no peer offers a better valid chain), the node begins serving `POST /documents` and the rest of its API; until then `POST /documents` is rejected with the retry-later status of UC-4-E4. As built (2026-11-20), readiness is observable as `serving` in `GET /node/info` (UC-12): false until the startup sync is done (and while shutting down); a failure of the background go-live task is logged at ERROR and `serving` stays false. At boot the future-timestamp cap (`MAX_FUTURE_SKEW_MS`) is applied to the persisted chain too (wave D): a block stamped beyond the skew window makes the chain invalid at that index (`failure_type = timestamp_in_future`; an earlier checklist failure wins), and this startup sync heals it like any invalid chain.
- **UC-3-G (NEW 2026-11-06): Tamper demo self-healing (acceptance flow, PRD FR-27(c))** — an operator corrupts a block in node X's persisted chain store while X is stopped (Epic 5 UC-4 style), then restarts X. Expected: (1) X loads the persisted chain and its validity check fails; X LOGS the invalid persisted chain including `first_invalid_index`; (2) X does not serve from the invalid chain: it runs startup sync (UC-3-F), validates the peers' longer-or-equal valid chain and adopts it, replacing the corrupted local state and persisting the adopted chain; (3) only then does X start serving; `GET /node/info` shows `chain_valid = true` and `first_invalid_index = null`, and the tampered document hash resolves with the original content-consistent data and a verifying Merkle proof. If no peer is reachable within `STARTUP_SYNC_TIMEOUT_S`, see UC-3-EC4 (X serves its local chain, `chain_valid = false` and `first_invalid_index` populated via UC-12-E1, with the logged warning).

### Error Flows

- **UC-3-E1: Peer's chain fails validation** — B's returned chain fails Epic 2's hash-chain/signature checks (any `failure_type`). A rejects the entire sync attempt, keeps its own local chain, and flags B as a potentially malicious/faulty peer (used by Epic 5's tamper/Sybil detection).
- **UC-3-E2: Peer unreachable or timeout** — the sync request times out or the connection fails. A's sync attempt fails gracefully; A continues operating on its local chain and retries later.
- **UC-3-E3: Malformed/truncated response** — B's response is not valid JSON or is truncated mid-transfer, or fails Pydantic validation. A rejects the response (via the standard error envelope, PRD FR-19) without crashing.
- **UC-3-E4: Requested page range exceeds the server-enforced maximum** — A (or any caller) requests a `?from=&to=` range larger than the configured max page size. B returns either a truncated page (fewer blocks than requested) or a validation error, per its documented policy — never an unbounded full-chain dump.

### Edge Cases

- **UC-3-EC1: Fork with equal-length, differing valid chains — tie-break scope restricted to PoW only (v1.2, closes second-round MAJOR)** — this behaves differently per algorithm:
  - **PoW**: two peers report chains of equal valid length but different content — an expected, benign occurrence under PoW. The deterministic tie-break rule is: select the chain whose tip has the **lowest `block_hash`** (unsigned integer / lexicographic hex comparison) — this is the ONLY tie-break rule, and it applies **exclusively to PoW chains**. "First-observed" or any other node-local/order-dependent tie-break is explicitly disallowed, since it would make different nodes converge on different chains under identical global state (PRD FR-17).
  - **PBFT (v1.2 — this tie-break rule MUST NOT be applied)**: because PBFT finalization already requires a `2f+1` quorum, two *different, independently finalized* blocks at the same height is not a normal fork — it is only possible if the quorum was corrupted (e.g., equivocating validators, UC-6-E2). A node that observes two differently-finalized blocks at the same height on a PBFT chain MUST NOT silently pick one by lowest-hash or any other tie-break; it MUST report/log the condition as a **Byzantine-fault/safety-violation event** (per UC-6-E2's Byzantine-fault reporting) and surface it via `quorum_status` in `GET /node/info` (UC-12).
- **UC-3-EC2**: A sync request arrives while the node is mid-mining or mid-PBFT-round. The in-progress consensus state must not be corrupted by a concurrent chain replacement; the node handles this as a defined transition (e.g., abandon and restart the in-progress round against the newly adopted chain).
- **UC-3-EC4 (NEW 2026-11-06 — startup sync is bounded)**: startup sync (UC-3-F) waits for peers at most `STARTUP_SYNC_TIMEOUT_S` seconds. On timeout the node serves its LOCAL chain and logs a warning (naming the timeout and that no peer chain was confirmed); it does not abort and does not wait forever. This prevents deadlock when all 4 nodes start simultaneously and each is waiting for another (UC-1-EC4). After serving begins, normal periodic/broadcast-triggered sync (UC-3, UC-7) still runs and adopts a better valid chain when a peer becomes reachable.
- **UC-3-EC6 (As built, Slice 16b)**: (a) periodic sync runs every `SYNC_INTERVAL_S` seconds (float, default 5, minimum 0.05), next to `STARTUP_SYNC_TIMEOUT_S` (float seconds, default 10, minimum 0); (b) startup sync is confirmed only by a chain from a `ValidatorSet` member; (c) cross-block `document_hash` uniqueness is enforced on append, on sync and in full chain validation; a chain that repeats a hash is rejected with `failure_type = "duplicate_document"` (UC-3-E1 behaviour); (d) synced blocks with a timestamp beyond the allowed future skew are rejected with `failure_type = "timestamp_in_future"`; (e) a locally invalid chain is replaced only by a chain that beats its valid prefix (the blocks before `first_invalid_index`), never rolled back to a shorter chain (UC-3-G).
- **UC-3-EC7 (NEW 2026-11-20, as built — polled set and per-peer backoff)**: each sync round polls every `ValidatorSet` member that has a known address plus at most 8 other `PeerInfo` peers (`MAX_EXTRA_PEERS_PER_ROUND`), the extras rotated round-robin across rounds, so neither the size of `PeerInfo` nor a flood of registrations sets the node's sync traffic or validation work. A non-validator peer that served an invalid or malformed chain is backed off exponentially (5 s doubling to a 300 s cap), and so is an unreachable non-validator; a VALIDATOR's backoff is capped at 30 s (`VALIDATOR_BACKOFF_CAP_S`, wave D), is never applied for link or consistency failures an honest peer produces (a peer reorg between pages, inconsistent answers), and an unreachable validator is never backed off (restart scenarios must reconnect promptly). Before a chain request the peer's host is resolved and the peer is treated as unreachable if it is, or resolves to, a loopback (unless `ALLOW_LOOPBACK_PEERS`), link-local, unspecified or multicast address (`src/node/netguard.py`, wave D R6; wave E N9 adds all of 0.0.0.0/8, IPv4-compatible `::/96` and the IPv6 cloud-metadata address `fd00:ec2::254`; the IPv4 metadata address 169.254.169.254 is link-local); residual risk: DNS rebinding between the check and the connect, deferred to the Epic 6 TLS client factory. **Wave E (N2):** name resolution runs in dedicated bounded thread pools (2 workers for validators, 4 for the others; 5 s timeout; 30 s cache) and `HttpChainFetcher` has separate pools for validators and others, so slow DNS cannot starve mining, PBFT or sync. **(N7)** the suffix is link/timestamp-checked page by page while downloading (abort at the first break); a validator whose suffix fails after a passed pre-check gets a 5 s backoff that escalates to the 30 s validator cap only after 3 such failures in a row. Seed gossip verification uses a small dedicated pool. A peer whose chain is invalid stays flagged (UC-3-E1) and the local chain is kept.
- **UC-3-EC8 (NEW 2026-11-20, as built — divergence procedure)**: (a) the last common block is located by a probe at the node's trusted tip and, on divergence, a binary search over single-block requests, never by downloading the peer's chain; the trusted blocks are the whole local chain while it is valid, else its valid prefix. (b) The first block after the common ancestor is pre-checked against the node's own parent (hash, link, proposer signature, Merkle root, PoW work or PBFT quorum, future timestamp, duplicate document) before more is downloaded; a PoW fork must also show valid work on the probe page, so a fork without proof of work is refused before the full download. (c) PBFT same-height divergence: if the peer's block is itself a valid quorum-signed block at a height this node finalized differently, a Byzantine event is reported (UC-3-EC1); a divergent block that fails the checks is NOT a Byzantine alarm and the peer is flagged `invalid` (and backed off, UC-3-EC7). (d) Adoption goes through `ChainState.replace` only; the candidate is validated outside the lock, and under the lock the adoption rule is re-run against the CURRENT chain (UC-17-A4; wave D R1): a candidate that still wins and whose common ancestor is still trusted is installed even though local appends landed meanwhile, so a PoW node on a minority fork that keeps appending still converges; one that no longer wins is refused.
- **UC-3-EC5 (NEW 2026-11-06 — `INIT_CHAIN` is first-start only)**: the explicit init flag `INIT_CHAIN` creates the genesis chain only on the first start when no persisted chain exists (Epic 2 UC-8: absent chain without the flag aborts with `ChainStoreMissingError`). On any later start where a persisted chain exists, `INIT_CHAIN` is ignored and never overwrites or re-initialises the existing chain, so a restarted node always goes through load-then-sync (UC-3-F), not through fresh genesis creation. **As built (Slice 19):** the flag only allows the node to boot a fresh in-memory chain and writes no chain file; the deployment's one-shot first-start step is `python -m node.init_chain --chain-path <file>` (compose profile `init`), which writes genesis and refuses over an existing chain or a leftover `.pbft-state.json` (UC-10-E3). `INIT_CHAIN` is not set in `docker-compose.yml`.
- **UC-3-EC3**: Node is far behind (many blocks) and requests a full historical sync via repeated paginated `GET /chain?from=&to=` requests (UC-3-D). Large-transfer/timeout handling must not hang indefinitely.

### Data Requirements

- **Input**: Requesting node's current tip/height (for range sync); optional `?from=&to=` pagination parameters; peer's full/partial chain in response.
- **Output**: Updated local chain (if adopted).
- **Side Effects**: Local chain state may be replaced; persistence (Epic 2 UC-8) triggered on adoption.

---

## UC-4: Submit a Document for Issuance — Unsigned Request, Server-Side Signing, Duplicate Rejection

**Actor**: Client (Epic 4 web UI, or an automated script — including Epic 5 attack scripts) acting for a logged-in staff member with role `issuer` (Epic 3b, 2026-12-09)
**Preconditions**: The request carries `Authorization: Bearer <token>` of a valid, unexpired session of an ACTIVE `issuer` account of THIS node whose `must_change_password` is false (PRD Epic 3b FR-1, FR-13; login per `issuer_operator_accounts_use_cases.md` UC-AC-5). Node is online, connected to the network, and has its own institution's configured `IssuerKeyPair` and a matching `IssuerRegistry` entry (UC-1-D; node_i signs only as issuer_i)
**Trigger**: `POST /documents` (renamed from `POST /blocks/submit` in PRD v1.1; **v1.2 — confirmed architectural decision**: the request body is UNSIGNED `{hash, metadata}` — `hash` is the SHA-256 hex of the document content, computed client-side by Epic 4's Issue page; `metadata` is subject to the FR-19 size cap. The endpoint does NOT accept a pre-signed `DocumentRecord` or any client-supplied `signature` field — the browser/UI never touches `IssuerKeyPair` private-key material.)

### Primary Flow (Happy Path — PoW)

1. Node receives the unsigned `{hash, metadata}` submission.
2. Node checks whether `hash` already appears in ANY finalized block anywhere in its local chain, OR is already present in the node's current pending batch/mempool awaiting inclusion in a not-yet-finalized block (v1.3 broadening) — see UC-4-E6 for the rejection path if so.
3. Node assembles `{document_hash: hash, issuer_id: <this node's configured IssuerRegistry issuer_id, UC-1-D>, issued_at: <now, epoch-ms>, metadata}` and **signs it server-side with the node's configured `IssuerKeyPair` private key** (Epic 2 UC-1/UC-9) to produce the full signed `DocumentRecord` — the node performs this signing step itself; the client never supplies or sees a signature.
4. Node adds the signed record to its local pending-batch/mempool.
5. Node begins mining (UC-5) toward finalizing a block containing this batch.
6. Node responds to the caller with an accepted/queued acknowledgment (finalization is asynchronous).

### Primary Flow (Happy Path — PBFT)

1. Node receives the unsigned submission and performs the duplicate-hash check and server-side signing exactly as steps 2–3 above — **the receiving node signs the record with its own configured `IssuerRegistry` `issuer_id`, regardless of which node ends up proposing the block**. Since each institution has its own issuer (UC-1-D), the resulting `DocumentRecord.issuer_id` is the RECEIVING node's institution issuer (e.g., a submission received at node2 carries `issuer2`) — it is determined by the node that received and signed the submission, not by whichever node later proposes/primary-drives the containing block. Consequently a PBFT block proposed by the primary may contain records of several different issuers.
2. If this node is the current primary/leader for the active view, it initiates a proposal round (UC-6) including this already-signed batch.
3. If this node is not the primary, it forwards the **already-signed** `DocumentRecord` (not the raw unsigned submission) to the known primary via the `forward_record` message of UC-16 (awaiting one synchronous reply, mapped to HTTP per UC-15). A non-primary NEVER queues a forwarded record locally; during a view change the client receives 503 with `Retry-After` (UC-16-A3) — the record's `issuer_id`/`signature` were fixed at step 1 by the receiving node and are never re-signed or reassigned by the primary that eventually proposes the block.
4. Node responds to the caller with an accepted/queued acknowledgment.

**Postconditions**: The submission is accepted for asynchronous processing; a signed `DocumentRecord` now exists in the node's pending batch, produced entirely server-side; actual finalization is tracked separately (UC-5/UC-6/UC-7, and observed by the caller via Epic 4's confirmation flow).

### Alternative Flows

- **UC-4-A**: Batch of multiple documents submitted together, vs. a single-document submission — both follow the identical flow, differing only in batch size, and each hash is independently checked for duplicates (step 2) before batching.
- **UC-4-A2 (NEW 2026-11-06 — cross-institution demo / acceptance scenario, PoW and PBFT)**: A document is issued at institution B's node (node2; under PBFT a non-primary, so UC-4 PBFT step 3 forwarding applies) via `POST /documents`. **Meaning per mode (PRD FR-22):** under PBFT the record is forwarded to the primary via `forward_record` (UC-16). Under PoW there is NO primary and NO forwarding mechanism: node2 queues the signed record in its OWN mempool and mines it (UC-5, "triggers local mining"), so the containing block is mined by node2 and then broadcast and adopted by node1, node3 and node4 (UC-7). The PoW expectations (1)-(4) below therefore hold with the block's `proposer_id` = node2. Expected: (1) the signed `DocumentRecord` carries `issuer_id = issuer2` (never the primary's issuer); (2) the record is finalized in a block present identically on all 4 nodes (same block hash/index) in BOTH PoW mode and PBFT mode; (3) `GET /documents/{hash}` on institution C's node (node3) returns 200 with `issuer_id = issuer2` and `issuer_name` = institution B's configured name, plus the Merkle proof; (4) the Verify UI pointed at node3 shows B's issuer_id and issuer_name.
- **UC-4-A3 (NEW 2026-11-06 — mixed-issuer block; PBFT ONLY)**: This scenario exists only under PBFT, where non-primaries forward signed records to the single primary (UC-16) and one proposal can batch records of several issuers. Under PoW each node mines only its own mempool (no forwarding, PRD FR-22), so a block normally contains only its miner's institution's records and the scenario does not apply (a PoW test for it is out of scope). Under PBFT: documents are submitted concurrently at node1 and node2 so that one finalized block contains records with `issuer_id = issuer1` and `issuer2`. Expected: the block passes full chain validation (Epic 2 UC-4) on all 4 nodes, each record's signature verified against its own issuer's registry key; `GET /documents/{hash}` returns the correct per-record `issuer_id`/`issuer_name` for each.

### Error Flows

- **UC-4-E1: Client supplies a `signature` field** — the request body includes a `signature` (or any pre-signed `DocumentRecord` shape) rather than the plain `{hash, metadata}` contract. Node rejects with a 400-level Pydantic validation error in the standard error envelope (PRD FR-19); this enforces the unsigned-submission contract, not merely documents it (v1.2).
- **UC-4-E2: No reachable primary under PBFT** — the node is not primary, and the known primary is unreachable (e.g., down, no view-change completed yet). Node either queues the submission for retry or returns an explicit "no primary available" error — behavior must be deterministic and documented, not silently dropped. Normative behaviour (v1.8): connection failure, ack timeout and view-change-in-flight all return HTTP 503 with `Retry-After` via the envelope (UC-15-E2, UC-15-E3, UC-16-A3).
- **UC-4-E3: Empty/malformed request** — a submission missing `hash` or `metadata` entirely. Rejected with a 400-level validation error.
- **UC-4-E4: Node not yet synced** — the node is mid-shutdown or has not completed initial chain sync. Submission is rejected with a retry-later status rather than being accepted into an inconsistent local state.
- **UC-4-E5: Malformed hash or oversized metadata (closes M-11)** — `hash` does not match the Pydantic-enforced pattern `^[0-9a-f]{64}$`, or `metadata` exceeds the server-enforced maximum byte-length cap. Node rejects the entire submission with a 400-level validation error in the standard error envelope, before any duplicate check or queueing — since metadata is broadcast to every peer, this closes an otherwise-unbounded DoS/amplification vector.
- **UC-4-E6: Duplicate hash — `409 Conflict` (v1.2, single authoritative policy, closes prior ambiguity; scope broadened in v1.3)** — `hash` already appears in ANY finalized block anywhere in the local chain, **OR is already present in the node's current pending batch/mempool awaiting inclusion in a not-yet-finalized block (v1.3 — broadened from "finalized block" only, to match the batch-level duplicate check in Epic 2 FR-5 and to cover concurrent-submission races before a block is finalized)**. Node rejects with `409 Conflict` via the standard error envelope (PRD FR-19) — before assembling or signing any `DocumentRecord`, and before Epic 2's batch/Merkle construction is ever invoked for that hash (Epic 2 UC-2-E3 covers the separate, within-batch duplicate case). This is the single, authoritative duplicate-document-hash rule for the whole system: no "return the earliest match" behavior, no silent deduplication, no "duplicates legal within a batch" exception anywhere, and no window where the same hash can be queued twice while pending. The rule is network-global across institutions: a hash already finalized with another institution's issuer is also rejected with `409`. **Known limitation — "hash capture" (decision D-A, no contract change):** because the duplicate policy is network-global, an institution A that obtains institution B's document bytes (and therefore its SHA-256) can issue that hash first; B's later submission receives `409` and Verify shows A as the issuer (`issuer_id`/`issuer_name`; attribution stays with A and is never reassigned). This is not prevented by design. B can detect it through the `409` on its own legitimate submission and by looking up the hash (`issuer_name` shows A). Documented and narrated as a limitation; see Epic 5 attack scenario UC-4-EC3 in `attack_resistance_testing_use_cases.md`.
- **UC-4-E7 (NEW 2026-11-06 — foreign issuer selection rejected)**: The request body includes an `issuer_id` (or tries to select another institution's issuer). Node rejects with a 400-level validation error in the standard error envelope; a node signs only with its own institution's `IssuerKeyPair`, and the receiving node's `issuer_id` is never client-selected nor reassigned by the proposer/primary.

- **UC-4-E8 (NEW 2026-11-20, as built — request body limits and strict JSON)**: (a) every HTTP request body is size-limited before it is parsed: `POST /documents` at most `4 * METADATA_MAX_BYTES + 1024` bytes, `POST /peers/register` at most 8 KiB, every other path 16 KiB; a larger body (including a streamed one with no `Content-Length`) is refused with `413 payload_too_large` in the standard envelope. (b) `POST /documents` parses JSON strictly: a duplicate JSON key anywhere in the body (top level or inside `metadata`) is a `422 validation_error`, and a body or `metadata` nested too deeply is a `422` (never a `500`), so the signed record can never differ from what a lenient parser would have shown the caller. The documented submit body `{hash, metadata}` is unchanged.

- **UC-4-E9 (NEW 2026-12-09, Epic 3b as built — issuer session and check order)**: `POST /documents` is checked in this order (PRD Epic 3b FR-13, D-1; details in `issuer_operator_accounts_use_cases.md` UC-AC-10 and UC-AC-11): (1) authentication BEFORE the body is read — a missing, malformed or multiple `Authorization` header, an unknown, expired or revoked token, or a session of a disabled account gives `401 unauthenticated` with `WWW-Authenticate: Bearer`; (2) authorization — a valid session of an `operator` gives `403 forbidden`, a session with `must_change_password = true` gives `403 password_change_required` (both audited best effort as `authz_denied`); an account store that cannot be read gives `503 auth_store_unavailable` (`Retry-After: 5`); (3) strict body parsing and validation (UC-4-E1, E3, E5, E7, E8: `422`/`413`) — so an invalid body sent to a node that is NOT ready is now answered `422`, not `503` (D-1); (4) the fail-closed audit entry `issue_requested`: if it cannot be appended the answer is `503 audit_unavailable` (`Retry-After: 5`) and NOTHING is signed; (5) the unchanged Epic 3 path (readiness `503`, duplicate `409`, signing, forwarding UC-15/UC-16, `202`); (6) the best-effort `issue_result` entry with the final status (an unhandled exception is recorded as `500`, `error_code = internal_error`). The staff account is never written to the chain (Epic 3b FR-16); the forwarded record and the `forward_record` channel are unchanged.

### Edge Cases

- **UC-4-EC1 (v1.2 — redefined; see UC-4-E6 for the normative behavior)**: A submission whose `hash` was already finalized in a prior block, or is already sitting in the pending batch/mempool (v1.3), is, by definition, always and only handled via the `409` rejection in UC-4-E6 — there is no alternate "no-op" or silent-success behavior for this case.
- **UC-4-EC2 (v1.3 — now a direct, explicit consequence of UC-4-E6's broadened scope, not an implicit exception)**: Concurrent submissions arrive at the same node simultaneously, including two submissions for the *same* `hash` racing each other. Because UC-4-E6's duplicate check now explicitly covers the pending batch/mempool (not only finalized blocks), the node's per-hash or global submission lock — serializing the duplicate-check-then-sign-then-queue sequence — is the mechanism that makes this rule enforceable under concurrency: without it, two concurrent submissions for the same hash could each observe "not yet pending" and both pass the check before either is queued. With the lock in place, only one submission can win the check-then-queue sequence; the loser observes `409` per UC-4-E6 (now correctly attributed to the "already in pending batch/mempool" branch, not a race-condition double-issuance).

### Data Requirements

- **Input**: `{hash, metadata}` (unsigned).
- **Output**: Acknowledgment (accepted/queued/rejected with `409`/`400`).
- **Side Effects**: A signed `DocumentRecord` is produced server-side (using the node's `IssuerKeyPair`) and added to the pending-batch/mempool; mining or proposal round initiated.

---

## UC-5: Proof-of-Work Block Mining and Broadcast

**Actor**: Node process (self, running in PoW mode)
**Preconditions**: Node has a pending batch (UC-4); PoW difficulty is configured
**Trigger**: Mining begins automatically after a batch is accepted

### Primary Flow (Happy Path)

1. Node repeatedly varies the `sealed_consensus.nonce` field within the hashed preimage (Epic 2 UC-2), recomputing `block_hash`, until the hash meets the configured `sealed_consensus.difficulty` target (e.g., N leading zero bits).
2. Upon success, node attaches the `proposer_signature` attestation field (a `NodeKeyPair` signature over the winning preimage, Epic 2 UC-2 step 7) and finalizes the block locally (Epic 2 UC-3 append).
3. Node broadcasts the finalized, attested block to all connected peers over `WS /ws/blocks`, via its `PeerConnectionManager`'s outbound connections (see UC-7).

**Postconditions**: Block is finalized on the originating node and broadcast to the network.

### Alternative Flows

- **UC-5-A**: Difficulty is changed via configuration (no code changes); resulting time-to-finalize measurably scales with difficulty (verifiable via the metrics endpoint, UC-9).

### Error Flows

- **UC-5-E1: Lost the race** — while this node is still mining, it receives a valid competing block for the same height from a peer first. Node abandons its own in-progress mining attempt, adopts the peer's block (via UC-7), and re-queues its own pending batch if it was not included in the winning block.
- **UC-5-E2: Broadcast delivery failure** — the broadcast does not reach some peers (network partition, WS disconnect). Those peers catch up later via chain sync (UC-3) rather than being permanently stuck.

### Edge Cases

- **UC-5-EC1**: Two nodes find a valid nonce at nearly the same time (temporary fork). Resolved later via the longest-valid-chain rule during the next chain sync (UC-3).
- **UC-5-EC2**: Extremely low/zero difficulty (test configuration) — immediate finalization; still produces a fully valid block.
- **UC-5-EC3**: Extremely high difficulty causing long mining times — the mining loop must remain interruptible if a peer's competing block arrives (ties to UC-5-E1), rather than blocking indefinitely on a stale target.
- **UC-5-EC4 (NEW 2026-11-20, as built — PoW timestamp window and batch bound)**: the block screen rejects a PoW block whose `timestamp` is older than `now - MAX_FUTURE_SKEW_MS` with the reason `timestamp_too_old` (in addition to the future bound and the monotonic bound against the tip), so a back-dated block cannot be mined off-line and replayed; PBFT blocks are exempt from the lower bound (a re-proposed block carried over a view change keeps its original timestamp, and the commit quorum guards it). While mining, the miner refreshes the block timestamp (a long mining run still produces a fresh timestamp) and re-verifies the record signatures at the final timestamp (issuer keys can change validity between start and finish). The batch size `max_batch` is at most `MAX_BLOCK_RECORDS` (500, Epic 2 UC-2-E4); a larger configured value is refused.

### Data Requirements

- **Input**: Pending batch, current difficulty, current chain tip.
- **Output**: Finalized `Block` with hashed preimage `proposer_id` (this node's `node_id`, v1.2 — present in the preimage for both PoW and PBFT) and `sealed_consensus = {nonce, difficulty}`, plus attestation field `proposer_signature` attached after hashing.
- **Side Effects**: Local chain append; WebSocket broadcast; metrics recorded (UC-9), including a per-node hash-rate sample.

---

## UC-6: PBFT Block Proposal and Commit

**Actor**: Node process (primary and replica roles), byzantine/faulty node (adversarial variant)
**Preconditions**: A `ValidatorSet` of n ≥ 4 members is configured at boot (UC-1-C) and online; the current view has a designated primary
**Trigger**: The primary receives a submission (UC-4) and initiates a consensus round

**Quorum scope (closes C-4):** every quorum count in this use case (`2f+1` prepares, `2f+1` commits) is computed **exclusively over the static `ValidatorSet`** loaded at boot — never over the dynamic `PeerInfo` registry (UC-1), regardless of how many additional peers have registered. `n` and `f` are fixed for the process lifetime.

### Primary Flow (Happy Path)

1. Primary broadcasts `pre-prepare(block_candidate, view, seq)` to all `ValidatorSet` members over the PBFT message channel (a logical channel on the authenticated peer link, see "As built (Slice 17)" below; there is no separate `/ws/pbft` socket), using its `PeerConnectionManager`'s outbound connections (see UC-7) so delivery does not depend on which side initiated the underlying WebSocket connection.
2. Each `ValidatorSet` replica validates the candidate block (Epic 2 hash-chain + `proposer_signature` checks); if valid, it broadcasts `prepare` to all other `ValidatorSet` members.
3. Each node collects `prepare` messages from `ValidatorSet` members; upon reaching 2f+1 matching prepares (for the same view/seq/block) counted over the `ValidatorSet`, it moves to the commit phase and broadcasts `commit`. **Quorum-counting rule (closes M-7, explicit):** the primary's own `pre-prepare` message counts as its implicit vote toward its own prepare quorum — the primary does not separately send itself a `prepare` message to be counted; this is standard PBFT semantics and must be implemented unambiguously.
4. Each node collects `commit` messages from `ValidatorSet` members; upon reaching 2f+1 matching commits (again counted over the `ValidatorSet`), it finalizes the block locally (Epic 2 UC-3 append) and the block is now committed at this node.

**Postconditions**: The block is finalized identically and deterministically on every correct (non-faulty) `ValidatorSet` member.

**As built (Slice 17):** `WS /ws/pbft` is not a separate socket: PBFT messages are multiplexed over the authenticated peer link of UC-6-F/UC-7 and distinguished by message type. UC-6-E3 is enforced as "a commit never counts toward finalization before this node has its own prepare quorum": earlier commits are held (needed for reordered delivery, UC-6-EC3) but not counted.

### Alternative Flows

- **UC-6-A: Replica (non-primary) role** — a node only responds to `pre-prepare`/other nodes' `prepare`/`commit` messages; it does not initiate.
- **UC-6-B: Successful round with f=1 tolerated fault among n=4** — see UC-6-EC1.
- **UC-6-F: `PeerConnectionManager` bidirectional connectivity (closes M-5)** — each `ValidatorSet` member's `PeerConnectionManager` maintains outbound WebSocket connections to every other `ValidatorSet` member (and every `PeerInfo` peer) in addition to accepting inbound connections, so `pre-prepare`/`prepare`/`commit` fan-out reaches all parties regardless of which node initiated the connection. On connection loss, the manager reconnects with capped exponential backoff and exposes per-peer connection health (surfaced via `GET /node/info`, UC-12).

### Error / Byzantine Flows

- **UC-6-E1: Primary proposes an invalid block** — the candidate fails Epic 2's signature/hash-chain checks. Replicas reject at the `pre-prepare` stage and do not send `prepare`. The round fails to reach quorum; a **view-change** is triggered — see UC-6-D for the concrete simplified mechanism now specified.
- **UC-6-E2: Equivocating byzantine node (Byzantine fault — safety risk)** — a faulty `ValidatorSet` member sends conflicting `prepare`/`commit` messages to different peers for the same (view, seq) but different claimed block hashes. Honest nodes count votes only per exact-matching (view, seq, block_hash) tuple and deduplicate/ignore additional or conflicting messages from the same `node_id` beyond the first counted vote, preventing double-counting toward quorum. This is logged/reported as an **equivocation/Byzantine event**, distinct from a crash-fault report (see UC-6-E5), surfaced in `quorum_status` (UC-12) and in metrics/logs (PRD FR-15, closes M-9).
- **UC-6-E3: Commit without valid prepare quorum** — a byzantine node sends a `commit` message without the protocol having actually reached prepare-quorum. Honest nodes enforce protocol-phase ordering and ignore/reject such out-of-sequence commits.
- **UC-6-E4: Quorum timeout** — 2f+1 matching messages (over the `ValidatorSet`) are never reached within a configured timeout (network issue, or too many faulty/silent nodes). The round times out and the simplified view-change (UC-6-D) is initiated, rather than hanging indefinitely.
- **UC-6-E5: Fault tolerance exceeded — crash fault (liveness loss, not Byzantine)** — 2 of 4 `ValidatorSet` members are stopped/unresponsive (f=2 exceeds the tolerated f=1 for n=4). The network cannot reach 2f+1=3 matching commits. The system explicitly reports **loss of quorum due to unreachable peers** (a crash-fault / liveness classification, e.g. `quorum_status` reflecting "insufficient responsive replicas") — distinct and separately labeled from the Byzantine/equivocation classification in UC-6-E2 (closes M-9) — rather than silently hanging with no observable state (directly matches the Epic 3 acceptance criterion). No wrong block is ever finalized in this case; consensus simply stalls.

### Simplified View-Change (closes M-6 — documented, intentional simplification)

- **UC-6-D: Deterministic round-robin view-change.** Primary election is `primary = view_number mod n`, computed over the `ValidatorSet`. When the current primary fails to drive a round to completion within a configured timeout (UC-6-E1 or UC-6-E4), nodes increment the view number and deterministically select the next primary via the round-robin formula. This implementation explicitly does **NOT** include a state-transfer, checkpoint, or watermark protocol as found in full PBFT specifications — this is an intentional, scoped-down simplification for the thesis prototype, documented here and at the implementation site, not an undocumented gap.
  **As built (Slice 18):** triggers are a round with no progress for `PBFT_ROUND_TIMEOUT_S`, an unreachable primary for that long, or an invalid proposal (at once). A view is installed when a quorum of members vote for it (or a higher one); f+1 members wanting a higher view make a node join. Prepared certificates and locks (persisted before voting) keep a block that may be final in an earlier view: the new primary re-proposes it unchanged. A node that missed the change, or restarts, adopts the view from a signed proof of the votes or from a finalized block.

### Edge Cases

- **UC-6-EC1**: Exactly 1 of 4 `ValidatorSet` members is stopped (f=1, tolerated — a crash fault within tolerance). Consensus still finalizes correctly using the remaining 3 members' matching commits (directly matches the Epic 3 acceptance criterion); this is reported as normal operation, not as any fault event.
- **UC-6-EC2**: Repeated primary failures cause successive view-changes ("view-change storm") under the round-robin mechanism (UC-6-D). Since there is no checkpoint/watermark protocol, the system must eventually converge on a working primary within the `ValidatorSet` or clearly and persistently report the failure condition rather than looping silently forever.
- **UC-6-EC3**: A `prepare`/`commit` message is duplicated or arrives out of order due to WebSocket-level retransmission (including from the bidirectional `PeerConnectionManager` connections, UC-6-F). Protocol handling is idempotent — a duplicate message does not corrupt the vote count or cause double-processing.
- **UC-6-EC4 (NEW 2026-11-20, as built — PBFT state file fails closed)**: the votes and locks of UC-6-D are persisted in `<CHAIN_PATH>.pbft-state.json`. A fresh chain creates the file at once. If the file is missing while the chain is past genesis, the node refuses to start (`PbftStateError`, fail closed): a node that forgot its votes could sign a second block for a `(view, seq)` it already voted on. The operator may accept this risk explicitly with `PBFT_ALLOW_MISSING_STATE=true` (boolean, default false); a node that only synced blocks and restarted before voting is not refused. A state path that is a directory, a symlink or another non-regular file is refused, and a malformed file is refused rather than treated as empty. Every boot with `PBFT_ALLOW_MISSING_STATE` set logs a WARNING (wave D R9), also when the file exists.
- **UC-6-EC5 (NEW 2026-11-20, as built — Byzantine events survive a restart)**: the Byzantine/equivocation events behind the sticky `byzantine_event_detected` status (UC-6-E2, UC-12) are written to the same state file and restored at boot, so a restart does not silently clear a recorded safety violation (the restored events are not re-reported as new). Events are deduplicated on `(reason, offender)` (wave D R3): the first sighting is kept, so a divergence that sync re-detects every round cannot flood the bounded log (32) and evict the original evidence; wave E (N6): the log keeps the first event of every offender, at most 4 per offender, at most 32 offenders and 128 events overall. The only way to clear the sticky status is the operator's explicit `BYZANTINE_RESET_ON_BOOT=<token>` (wave E N8: a one-shot digest, unset by default): on every boot with persisted events a WARNING logs the reset token (first 16 hex characters of SHA-256 over the canonical JSON of the persisted event list); only if the variable equals it are the events discarded and cleared from the state file (WARNING "operator reset"); any other value is refused with a WARNING and the events are kept, so a forgotten value cannot erase new evidence (a count could repeat after events are replaced under the per-offender cap). Malformed persisted events fail closed. The set of `(index, hash)` pairs the equivocation judge remembers is a bounded LRU (4096): when full it evicts the oldest entry instead of going blind.

### Data Requirements

- **Input**: Candidate block (hashed preimage), view number, sequence number, per-message `NodeKeyPair` signatures from `ValidatorSet` members.
- **Output**: Finalized `Block` with hashed preimage `proposer_id` (the primary's `node_id` for this round — v1.2, the single source of truth for proposer identity, present in the preimage for both PoW and PBFT) and `sealed_consensus = {view_number}` (`primary_id` is intentionally NOT duplicated here in v1.2, since `proposer_id` already covers it), plus attestation fields `proposer_signature` and `commit_signatures[]` (≥2f+1 `ValidatorSet` attestations, attached after hashing) — or an explicit round-failure/quorum-loss status distinguishing crash-fault vs. Byzantine-fault causes.
- **Side Effects**: Local chain append on success; metrics recorded (round-trip/message counts, UC-9); view-change state updated on failure per UC-6-D.

---

## UC-7: New Block Broadcast and Peer Adoption

**Actor**: Node process (broadcasting node), peer nodes (receiving)
**Preconditions**: Each node's `PeerConnectionManager` (PRD FR-12, closes M-5) has established WebSocket connections to its peers — every node is simultaneously a WS server (accepting inbound connections) and a WS client (maintaining outbound connections to every `PeerInfo` peer and every `ValidatorSet` member)
**Trigger**: A node finalizes a new block (via UC-5 or UC-6)

### Primary Flow (Happy Path)

1. The finalizing node's `PeerConnectionManager` pushes the new block over `WS /ws/blocks` to all connected peers in real time, using whichever connection direction (inbound or outbound) is currently established for each peer — fan-out is not limited to peers that happened to dial in.
2. Each receiving peer validates the block (Epic 2 hash-chain + `proposer_signature` checks) against its own current tip.
3. If valid and it correctly extends the peer's current tip, the peer appends it directly (a fast path that avoids a full chain-sync round-trip).

**Postconditions**: All connected, correctly-functioning peers converge on the same new tip shortly after broadcast.

### Alternative Flows

- **UC-7-A: Reconnect-with-backoff fallback (closes M-5)** — a peer whose WS connection was temporarily down misses the broadcast; the `PeerConnectionManager` on both sides reconnects automatically with capped exponential backoff, and once reconnected the peer falls back to REST chain-sync (UC-3) to catch up on any missed blocks. Per-peer connection health (up/reconnecting/down) is exposed for metrics (UC-9) and `GET /node/info` (UC-12).

### Error Flows

- **UC-7-E1: Broadcast block fails validation on a receiving peer** — bad `proposer_signature`/hash-chain link. The peer rejects the block outright: it does NOT append it and does NOT re-broadcast it further, and flags/logs the originating peer as a source of an invalid block (directly matches the Epic 3 acceptance criterion "rejects it and does not re-broadcast it").
- **UC-7-E2: Broadcast block does not extend the peer's current tip** — the peer is behind, or on a differing fork. The peer does not use the fast-append path; instead it falls back to full chain-sync (UC-3), which applies the divergence procedure (common ancestor, pre-check, suffix validated from the ancestor) if the divergence is before the peer's tip (UC-3 step 3).
- **UC-7-E3: Handshake flood on the peer link (NEW 2026-11-20, as built)** — a remote address that opens connections and never completes the handshake cannot starve the handshake slots: each connection must complete its handshake within 2 s (`DEFAULT_HANDSHAKE_TIMEOUT`), at most 2 handshakes may be in progress per remote address (the next is refused with close code 1013), and the node-wide cap of concurrent handshakes (`MAX_CONCURRENT_HANDSHAKES` = 8; 32 before wave E) still applies. A dial or an inbound handshake cancelled mid-way closes its socket (wave E N5). A validator connecting from a busy address succeeds as soon as slots free up.
- **UC-7-E4: Link and frame limits for non-validator peers (NEW 2026-11-20, as built)** — an authenticated peer that is not in the `ValidatorSet` may hold at most 8 concurrent links (`MAX_NON_VALIDATOR_LINKS`; lowered from 32 in wave D because the server buffers a whole frame, up to 8 MiB, before the application's 64 KiB check), and a frame larger than 64 KiB from such a peer is dropped before it is parsed (validator links keep the protocol maximum of 8 MiB; the server must be started with `ws_max_size = 8 MiB`, `SERVER_WS_MAX_SIZE`, wired by the Docker/uvicorn setup of Slice 19). Screening of a received block (signatures, Merkle root) runs off the event loop so a heavy block cannot stall the node's other traffic. Outbound dial loops (this node dialing peers) are bounded too (wave D, R5): at most `max_dialed` loops serve non-validator peers, validators never count toward that bound, and a loop whose peer id is no longer known (evicted from the registry or without an address) is cancelled so its slot goes to a listed peer. Wave E (N3): stale links are pruned and the per-peer flag counters are bounded (LRU of 1024; ValidatorSet members are never evicted), so `peer_health` in `GET /node/info` cannot grow without limit.

### Edge Cases

- **UC-7-EC1**: The same broadcast block arrives twice (duplicate delivery), e.g. once over an inbound and once over an outbound `PeerConnectionManager` connection to the same peer. Handling is idempotent — the second copy is a no-op if the block is already appended.
- **UC-7-EC2**: Many peer connections receive the broadcast simultaneously (fan-out over both inbound and outbound connections). No data race or state corruption occurs in the per-node append logic under this concurrent load.

### Data Requirements

- **Input**: Finalized, attested `Block` pushed over WebSocket.
- **Output**: Peer's local chain updated (on success) or unchanged (on rejection/fallback).
- **Side Effects**: Local chain append; possible fallback chain-sync request; `PeerConnectionManager` reconnect/backoff state updated on connection loss.

---

## UC-8: Reject Invalid or Unsigned Proposals/Blocks

**Actor**: Node process (validating any inbound block/proposal, regardless of source: peer broadcast, PBFT pre-prepare, or chain-sync response)
**Preconditions**: Node is online and receiving an inbound block/proposal message
**Trigger**: Any incoming block or proposal message

### Primary Flow (Happy Path)

1. Node runs Epic 2's `proposer_signature` verification (the proposing/broadcasting node signed the block's canonical preimage, which now includes `proposer_id`, with its `NodeKeyPair`) and hash-chain validation (including, for PBFT, `commit_signatures[]` verification against `ValidatorSet` members), using the node's injected key resolver/`expected_difficulty`/`ValidatorSet` constructed per UC-14, before accepting.
2. If all checks pass, the block/proposal is accepted and processed per the relevant flow (UC-6 for PBFT messages, UC-7 for direct broadcasts).

**Postconditions**: Only cryptographically authenticated, structurally valid blocks/proposals are ever accepted or propagated.

### Error Flows (this use case is primarily its own error-path validator)

- **UC-8-E1: Unsigned proposal** — the incoming message has no `proposer_signature` field, or it is empty. Rejected outright without further processing (matches the NFR requiring authenticated node-to-node messages).
- **UC-8-E2: Signature by an unrecognized key** — the proposal is signed by a `NodeKeyPair` that does not belong to any known peer/`ValidatorSet` member's public key (spoofing attempt). Rejected.
- **UC-8-E3: Valid signature, broken chain-link** — the `proposer_signature` checks out, but the block's `previous_hash` or `merkle_root` is inconsistent with the chain it claims to extend. Rejected with `failure_type = "link"` or `"merkle"` (Epic 2 UC-4).
- **UC-8-E4: Conflicting finalization at the same index (equivocation)** — the proposal conflicts with a block this node has already finalized at the same index. Rejected; the first-finalized block wins, and the conflicting proposal is not processed further. If the conflicting proposals came from a `ValidatorSet` member, this is logged as a Byzantine/equivocation event (UC-6-E2), distinct from a crash-fault report.

### Edge Cases

- **UC-8-EC1**: A proposal arrives from a `node_id` not present in the receiving node's `PeerInfo` list (never registered, per UC-1) nor in its `ValidatorSet` (for PBFT messages). Rejected unless/until registration/`ValidatorSet` membership is established.
- **UC-8-EC2**: A previously valid but now-stale proposal (for an index that has since been finalized by other means) is replayed later. Rejected as stale/duplicate; not re-processed as if new.

### Data Requirements

- **Input**: Inbound block/proposal message, sender's claimed identity/signature.
- **Output**: Accept (pass to UC-6/UC-7) or reject (with reason).
- **Side Effects**: None on rejection (no chain mutation, no re-broadcast); logging/flagging of the offending peer for later analysis (used by Epic 5).

---

## UC-9: Consensus Metrics Retrieval

**Actor**: Client (Epic 4 UI, Epic 5 chart-generation scripts, or an operator)
**Preconditions**: Node has processed zero or more blocks
**Trigger**: `GET /metrics/consensus`

### Primary Flow (Happy Path)

1. Caller requests `GET /metrics/consensus`.
2. Node returns per-block finalization timestamps, per-block time-to-finalize, and algorithm-specific counters (PoW: hash attempts and a node-local hash-rate sample, used by Epic 5's hash-power-share Sybil metric; PBFT: message round-trip counts).

**Postconditions**: Caller has data sufficient to compute/plot finalization-latency comparisons (feeds Epic 5's charts).

### Alternative Flows

- **UC-9-A: Range query** — caller requests metrics for only the last N blocks, if a range parameter is supported.

### Error Flows

- **UC-9-E1**: No blocks finalized yet (fresh node). Returns an empty metrics array/list — not an error.

### Edge Cases

- **UC-9-EC1**: Metrics requested while a block/round is mid-flight (not yet finalized). Only completed blocks are included; the in-progress round is excluded from the response, not reported with partial/misleading data.
- **UC-9-EC2**: Extremely high difficulty produces very large hash-attempt counts. No integer overflow or truncation in the reported value.

### Data Requirements

- **Input**: Optional range parameters.
- **Output**: List of `ConsensusMetric` (`block_index`, `algorithm`, `proposed_at`, `finalized_at`, `attempts_or_rounds`, and — PoW only — `hash_rate`).
- **Side Effects**: None (read-only).

---

## UC-10: Docker-Compose Multi-Node Network Bootstrap

**Actor**: Network operator (thesis author) running `docker compose up`
**Preconditions** (as built, Slice 19): `python docker/gen_demo_keys.py` has written the per-node keys (`data/keys/<node_id>/`) and the identical registries `config/validators.json` / `config/issuers.json`; the image is built (`docker compose build`); the one-shot init step has written genesis into every node volume (`docker compose --profile init run --rm init`, once per fresh volume). A `docker-compose.yml` defines four node services `node1`..`node4` — one validator per institution (`nodeN` paired with `issuerN`), `n = 4`, `f = 1` — on a shared Docker network
**Trigger**: `docker compose up -d` (PBFT by default; `CONSENSUS_MODE=pow` for the PoW demo)

### Primary Flow (Happy Path)

1. All four node containers start at once; no node waits for another (no `depends_on`), and each node's bounded startup sync (`STARTUP_SYNC_TIMEOUT_S`) prevents a startup deadlock (UC-1-EC4).
2. Each node auto-registers with its configured seed peers (UC-1) and logs its `ValidatorSet` (`n = 4`, `f = 1`) and the network-wide `IssuerRegistry`.
3. Within a short convergence window, the network reaches full peer awareness across all nodes.
4. Each node is reachable at a distinct host port on `127.0.0.1` only (`node1` 8001, `node2` 8002, `node3` 8003, `node4` 8004, all mapped to container port 8000), and its healthcheck passes once `GET /node/info` reports `serving = true`.

**Postconditions**: A 4-node network is operational and ready to accept submissions (UC-4).

### Alternative Flows

- **UC-10-A**: Scaling to more than the minimum 4 nodes. **Deferred to Slice 35b** (`docker-compose.scale.yml`): it needs an `n = 7`, `f = 2` registry from `docker/gen_demo_keys.py --ids node1,...,node7`, because every node must itself be a `ValidatorSet` member (a non-validator `PeerInfo` node cannot boot). Slice 19 ships the fixed 4-node topology only; any further node of an existing institution would be a non-validator `PeerInfo` peer and is not part of Slice 19.

### Error Flows

- **UC-10-E1: Port conflict** — two containers are configured to bind the same host port. `docker compose up` fails to start with a clear error surfaced to the operator. In the shipped compose file the four published host ports are distinct (checked statically); the same host port is also the reason two compose projects (for example the demo network and the crash-loop test project) cannot run side by side.
- **UC-10-E2: One container fails to start (crash loop)** — e.g., misconfiguration in one node's environment. The remaining nodes continue operating with a reduced peer set and do not hang indefinitely waiting for the failed node (no `depends_on`; the crashing service is limited by its restart policy in the test).
- **UC-10-E3: Init step run over an existing chain (as built)** — `python -m node.init_chain` (the compose `init` profile) refuses and exits non-zero, writing nothing, when a chain file already exists or when the `.pbft-state.json` of an earlier chain is present; the compose `init` service reports every failing node and tells the operator to reset with `docker compose down -v`.

### Edge Cases

- **UC-10-EC1**: Configured node count is below the safe minimum for the configured PBFT fault tolerance (n < 3f+1 for the intended f). The node refuses to start (boot fails with an explicit error naming `n`, `f` and the `n ≥ 3f+1` rule, in either consensus mode; decision L4, hardening pass H1, checked in a real container in Slice 19) rather than silently running an under-provisioned, unsafe PBFT cluster. `docker/gen_demo_keys.py` also refuses to generate fewer than 4 nodes.

### Data Requirements

- **Input**: `docker-compose.yml`, per-node environment/config (consensus mode, seed peers, difficulty, etc.), the key directories and registries written by `docker/gen_demo_keys.py`.
- **Output**: Running multi-container network.
- **Side Effects**: Container creation, shared Docker network creation, one named data volume per node (chain file and `.pbft-state.json`); each container mounts only its own node's key directory read-only and copies the keys into a tmpfs with mode 0600 (a Windows bind mount shows mode 0777 and would be refused by the key store).

---

## UC-11: Consensus Mode Configuration at Startup

**Actor**: Node process (self, at startup), operator (supplying config)
**Preconditions**: Node configuration (environment variable or config file) specifies the desired consensus mode
**Trigger**: Node process startup

### Primary Flow (Happy Path)

1. Node reads its configured consensus mode (`pow` or `pbft`) at startup.
2. Node initializes the corresponding consensus engine implementation.
3. For the lifetime of the process, the node's behavior (mining loop vs. proposal/prepare/commit rounds) follows the configured mode.

**Postconditions**: The same codebase runs correctly in either mode, enabling reproducible A/B comparison for the thesis.

### Error Flows

- **UC-11-E1: Invalid/unrecognized mode value** — e.g., a typo in config. Node fails to start with a clear, explicit error (fail-fast) rather than silently defaulting to an unintended mode.
- **UC-11-E2: Missing config entirely** — no consensus mode specified. Node applies a documented, explicit default (e.g., PoW) rather than behaving unpredictably; if no safe default is defined, the node instead fails fast with a clear message — this default-vs-fail-fast choice must be documented and consistent across the codebase.

- **UC-11-E3: Out-of-range hardening settings (NEW 2026-11-20, as built)** — the following boot settings are validated and a violation fails the start with a configuration error naming the key: `MAX_PAGE_SIZE` must be in 1..1000; `MAX_FUTURE_SKEW_MS` at least 1000 (it is also the PoW staleness bound, UC-5-EC4); `ALLOW_LOOPBACK_PEERS` and `PBFT_ALLOW_MISSING_STATE` must be boolean values (default false; for example `yes` and `maybe` are rejected); `BYZANTINE_RESET_ON_BOOT` (wave D, UC-6-EC5; a digest token since wave E N8) must be a 16-lowercase-hex-character token (anything else fails the start with a configuration error), unset by default; a well-formed token that differs from the current boot token is refused with a WARNING and discards nothing; a loopback/`localhost` `NODE_HOST` together with `SEED_PEERS` is rejected unless `ALLOW_LOOPBACK_PEERS` is true (UC-1-E6).

### Edge Cases

- **UC-11-EC1: Mixed-mode cluster misconfiguration** — some nodes are started as `pow`, others as `pbft`, within what was intended to be a single homogeneous cluster. Nodes must detect and reject fundamentally incompatible blocks/messages from mismatched-mode peers (e.g., a PoW node receiving PBFT `pre-prepare` messages, or a PBFT node receiving a PoW-style nonce-only block) rather than silently corrupting their local consensus state or crashing unhandled. **As built (Slice 19, no protocol change):** the block itself names the algorithm that sealed it. A non-genesis block received on the block link whose `algorithm` differs from the local mode is flagged against its sender as `consensus_mode_mismatch: peer block <alg>, local <mode>` (a WARNING through the peer-flag log, which logs a peer's first 5 flags and then every 100th) and rejected before any CPU-bound validation: it is not stored or re-broadcast, the local chain is unchanged and the node keeps running; chain sync never adopts a chain of the other mode. An `algorithm` outside the closed set `genesis`/`pow`/`pbft` is a `malformed_block` flag and the peer-supplied string is never logged. Genesis blocks are never a mismatch. PBFT messages arriving at a PoW node are ignored with no state change (UC-16 no-state-change rule).

- **UC-11-EC2 (NEW 2026-11-06 — startup bounds, any mode)**: in both `pow` and `pbft` the startup sequence is load persisted chain -> bounded startup sync (`STARTUP_SYNC_TIMEOUT_S`, UC-3-F/UC-3-EC4) -> serve. If the timeout expires the node serves its local chain with a logged warning, so a cluster started all at once (UC-1-EC4) cannot deadlock waiting on itself. `INIT_CHAIN` takes effect only on the first start with no persisted chain (UC-3-EC5); a restart of a mode-configured node never re-initialises genesis.

### Data Requirements

- **Input**: Consensus-mode configuration value.
- **Output**: Initialized consensus engine (PoW or PBFT).
- **Side Effects**: None beyond process initialization.

---

## UC-12: Query Node Status via `GET /node/info` (NEW, closes M-10)

**Actor**: Client (Epic 4 UI for consensus-mode/chain-validity display, Epic 5 attack scripts for verification, or an operator/monitoring tool)
**Preconditions**: Node is online (any state — including a freshly started node with zero blocks)
**Trigger**: `GET /node/info`

### Primary Flow (Happy Path)

1. Caller requests `GET /node/info`.
2. Node returns a single-call health/identity summary: `{node_id, algorithm, n, f, node_public_key, tip_index, chain_valid, first_invalid_index, quorum_status, liveness, byzantine_events, issuer_id, issuer_name, peer_health, serving}` (**15 fields** as built; `issuer_id` and `issuer_name` were ADDITIVE 2026-11-06, `liveness` and `byzantine_events` came with Slice 18, `serving` with the 2026-11-20 hardening pass).
   - `issuer_id` / `issuer_name` — the node's OWN institution: `issuer_id` is the node's configured `ISSUER_ID` (UC-1-D) and `issuer_name` is that registry entry's `name`, defaulting to `issuer_id` when no name is configured. Served from boot config, available even on a freshly started node.
   - `node_id`, `algorithm` (`"pow"`|`"pbft"`), `n`/`f` (from the node's `ValidatorSet`, UC-1-C — for PoW nodes `n`/`f` reflect the configured `ValidatorSet` size even though PoW does not use it for quorum), `node_public_key` (this node's `NodeKeyPair` public key).
   - `tip_index`, `chain_valid`, `first_invalid_index` — **v1.2: read from a continuously, incrementally-updated validity cache**, NOT recomputed by a full chain revalidation on every call. The cache is updated whenever a block is appended or the chain is replaced via sync (UC-3/UC-14), using the identical Epic 2 UC-4 checklist (injected resolver, `expected_difficulty`/`ValidatorSet`, including PBFT `commit_signatures[]` quorum verification) that backs live proposal validation and chain-sync — so the *content* of the check is identical to a full revalidation, but the *cost* of this endpoint is independent of chain length (closes second-round MINOR — prior revalidation-cost concern).
   - `quorum_status` — for PBFT, distinguishes healthy quorum vs. crash-fault quorum loss (UC-6-E5) vs. Byzantine/equivocation event detected (UC-6-E2), per PRD FR-15 (closes M-9), and now also reflects the Byzantine-fault event of a same-height PBFT fork (UC-3-EC1, v1.2); for PoW, reflects mining/liveness status. The value `byzantine_event_detected` is sticky: once a Byzantine event is reported it is not cleared while the node runs (As built, Slice 16b), and as built (2026-11-20) it survives a restart (UC-6-EC5).
   - **`quorum_status` vs `liveness` (As built, Slice 18, 2026-11-20)** — `quorum_status` is one combined status; `liveness` is the PBFT engine's own state, always shown on its own: `healthy` | `view_change_in_progress` | `crash_fault_quorum_loss`. The view-change and crash-loss values live in `liveness` and are layered into `quorum_status` only when nothing of higher precedence applies. **Precedence of `quorum_status`: `byzantine_event_detected` (sticky) > `quorum_invalid` (the chain failed the PBFT commit-quorum check, `failure_type = "quorum"`) > the engine's `liveness` (`crash_fault_quorum_loss` / `view_change_in_progress`) > `healthy`.** Because a sticky Byzantine status or an invalid-quorum verdict would otherwise hide a later crash fault or view change, `liveness` is the field that always tells the current liveness. Within `liveness`, `crash_fault_quorum_loss` (fewer than a quorum of members responsive, including the node itself) takes precedence over `view_change_in_progress`; exactly `f` members down is still `healthy`. For PoW nodes `liveness` stays `healthy`.
   - `byzantine_events` — the most recent (at most 32) equivocation / safety-violation reports with the offender, persisted across restarts; empty when none.
   - `serving` — readiness: false until the startup sync is done (UC-3-F) and while shutting down, true once the node accepts writes; a failed go-live is logged at ERROR and leaves it false.

**Postconditions**: Caller has an authoritative, single-request snapshot of the node's identity, chain health, and consensus status, served at a cost independent of chain length.

### Alternative Flows

- **UC-12-A: Fresh node, zero blocks beyond genesis finalized** — `tip_index` reflects only the genesis block (never a zero-block/empty chain, v1.2 — genesis always exists from process startup), `chain_valid = true` (validity cache initialized at boot per Epic 2 UC-4-EC1/EC2), `quorum_status` reflects normal/idle state for a PoW node (`healthy`); a PBFT node that has not yet reached any other validator reports `crash_fault_quorum_loss` (UC-12-EC4) until enough members are connected. This endpoint remains cheap and meaningful even before any blocks beyond genesis exist — closing the prior "empty metrics list on a fresh node" ambiguity that `GET /metrics/consensus` alone had for mode/status determination, and requiring no expensive computation to answer.

### Error Flows

- **UC-12-E1: Chain is invalid at query time** — the validity cache reports `chain_valid = false` and `first_invalid_index` populated with the index of the earliest failing block (last computed by the same Epic 2 UC-4 checklist, on the append/sync event that introduced the failure). This is a normal, well-formed response (HTTP 200), not an endpoint failure — it reports a genuine chain-health problem for the caller to act on.

### Edge Cases

- **UC-12-EC1**: Node is mid-view-change (PBFT) at query time. `liveness` is `view_change_in_progress` and, when no higher-precedence status applies, so is `quorum_status`, rather than a misleading "healthy" or "lost" binary state.
- **UC-12-EC2**: A PoW node reports `n`/`f` from its configured `ValidatorSet` even though PoW consensus never uses `ValidatorSet` for quorum — this is intentional (the field exists uniformly across both algorithms for a consistent response shape) and must not be misread as PoW having PBFT-style quorum semantics.
- **UC-12-EC3 (NEW, v1.2)**: `GET /node/info` is called repeatedly on a node with a very long chain (hundreds of blocks). Latency does not measurably scale with chain length, since the endpoint reads the pre-computed validity cache rather than re-running full chain validation per call — this is directly testable by comparing call latency on a short vs. long chain.
- **UC-12-EC4 (NEW 2026-11-20 — lone PBFT node reports a crash fault)**: a PBFT node that reaches no other `ValidatorSet` member (for example a single node started alone, or all peers down) cannot form a quorum, so both `quorum_status` and `liveness` read `crash_fault_quorum_loss` even on a valid genesis-only chain; it is a crash-fault/liveness classification, `byzantine_events` stays empty and nothing is conflated with a Byzantine event. It returns to `healthy` once at least a quorum of members (counting itself) is responsive (exactly `f` members down is `healthy`, UC-6-EC1).
- **UC-12-EC5 (NEW 2026-11-20 — precedence and the separate `liveness` field)**: with a sticky Byzantine event recorded and a later crash fault or view change, `quorum_status = byzantine_event_detected` while `liveness` reports the current crash fault or view change; with a chain whose commit quorum check fails (`chain_valid = false`) `quorum_status = quorum_invalid` takes precedence over `liveness`, which is still reported separately.
- **UC-12-EC6 (NEW 2026-11-20 — readiness)**: `serving = false` on a node whose startup sync is still running (UC-3-F) or after a failed go-live, `true` afterwards; the endpoint answers in both states (it is how an operator observes readiness).

### Data Requirements

- **Input**: None.
- **Output**: `{node_id, algorithm, n, f, node_public_key, tip_index, chain_valid, first_invalid_index, quorum_status, liveness, byzantine_events, issuer_id, issuer_name, peer_health, serving}` (15 fields).
- **Side Effects**: None (read-only; reads the incrementally-maintained validity cache, updated by UC-3/UC-5/UC-6/UC-14's append/sync flows — never triggers a fresh full chain-validation pass itself).

---

## UC-13: Document Lookup by Hash via `GET /documents/{hash}` (relocated from Epic 4, renamed from `GET /documents/search?hash=`)

**Actor**: Client (Epic 4's Verify page, Epic 5 attack/verification scripts, or any direct API caller)
**Preconditions**: Node is online with a local chain (possibly genesis-only)
**Trigger**: `GET /documents/{hash}`, where `{hash}` is a path parameter validated against `^[0-9a-f]{64}$` (PRD FR-19)

### Primary Flow (Happy Path — found)

1. Caller requests `GET /documents/{hash}` with a well-formed 64-character hex hash.
2. Node searches its local chain for a `DocumentRecord` matching `document_hash`.
3. If found, node returns HTTP 200 with: issuer identity (`issuer_id`) and the institution display name (`issuer_name`, from the optional `name` of the `IssuerRegistry` entry; falls back to `issuer_id` when no name is configured, and ALSO equals `issuer_id` when the record's `issuer_id` is not in the registry; names are unique, non-empty, max 100 chars (UC-1-D); the name is display-only and not covered by signatures or proofs; additive field), issuance timestamp (`issued_at`), the containing block's `index`, and Merkle-inclusion-proof data (sibling hash path, per Epic 2 UC-5) sufficient for the caller to independently verify inclusion against the block's `merkle_root`.

**Postconditions**: Caller has a complete, independently-verifiable record of the document's issuance, without needing to fetch the full chain.

### Alternative Flows

- **UC-13-A: Not found** — the hash does not match any `DocumentRecord` on this node's local chain. Node returns HTTP 404 via the standard error envelope (PRD FR-19), explicitly distinguishing "not found" from a server error — the prior v1.0 `GET /documents/search?hash=` query-parameter shape returned an ambiguous empty/200 response for this case, which this endpoint's 404 semantics now correct.

### Error Flows

- **UC-13-E1: Malformed hash path parameter** — the `{hash}` segment does not match `^[0-9a-f]{64}$` (wrong length, non-hex characters, uppercase, etc.). Node rejects the request with a 400-level Pydantic validation error in the standard error envelope, before performing any chain search.
- **UC-13-E2: Node's local chain is itself invalid at lookup time** — the node's chain fails validation (Epic 2 UC-4). The node still attempts the lookup but the response should be considered alongside `GET /node/info`'s `chain_valid`/`first_invalid_index` fields (UC-12) — a "found" result from a node with a known-invalid chain is not authoritative and callers (e.g., Epic 4) are expected to cross-check `GET /node/info` before trusting a "found" result at face value.

### Edge Cases

- **UC-13-EC1 (v1.2 — redefined; duplicates across finalized blocks are now structurally impossible)**: Under the v1.2 single duplicate-hash policy (UC-4-E6), a `document_hash` can never appear in two different finalized blocks — `POST /documents` rejects any resubmission of an already-finalized hash with `409` before it ever reaches batch construction. This endpoint therefore never needs "earliest match" tie-break logic; if a lookup were ever to find the same `document_hash` in two blocks, that would indicate a data-integrity bug (e.g., the `409` check was bypassed via direct chain-store mutation, see Epic 5 UC-4) and should be surfaced as an inconsistency, not silently resolved by returning "the first one."
- **UC-13-EC2**: The containing block's document-record content was tampered with in storage (Epic 2 UC-7 scenario). The endpoint still returns "found" with the (now-inconsistent) stored data, but the returned Merkle-proof data fails independent verification against the block's stored `merkle_root` when checked by the caller — demonstrating that this endpoint reports raw stored data plus proof material, and it is the caller's (or Epic 4's) responsibility to verify the proof, not an implicit guarantee of validity baked into a "found" response.

### Data Requirements

- **Input**: `hash` path parameter.
- **Output**: `{issuer_id, issuer_name, issued_at, block_index, merkle_proof}` (found) or HTTP 404 error envelope (not found).
- **Side Effects**: None (read-only).

---

## UC-14: Construct and Inject the Key Resolver for Chain Validation (NEW in v1.2, closes second-round CRITICAL — key registries; resolver contract made time-aware in v1.3)

**Actor**: Node process (self) — an internal, cross-cutting mechanism consumed by UC-3 (chain sync), UC-6 (PBFT commit), UC-8 (proposal rejection), and UC-12 (`GET /node/info` validity cache)
**Preconditions**: The node has loaded its `IssuerRegistry` (UC-1-D) and `ValidatorSet` (UC-1-C, including any `retired_at`-marked entries) at boot
**Trigger**: Node boot, and any subsequent change to `ValidatorSet`/`IssuerRegistry` configuration

### Primary Flow (Happy Path)

1. At boot, the node reads its `IssuerRegistry` (`issuer_id → public_key`, network-wide per v1.3 — UC-1-D) and its full `ValidatorSet` (`node_id → public_key`, including entries with a non-null `retired_at`).
2. The node constructs a single combined **key resolver** object exposing two time-aware functions (v1.3 — the resolver contract is time-aware, not single-valued, because a single-valued `node_id`/`issuer_id → public_key` map cannot represent both a retired and a currently-active key for the same identity): `resolve_node_key(node_id, at_timestamp) → public_key` (covering both active and retired `ValidatorSet` entries, selecting whichever key was active — per `retired_at` — at `at_timestamp`) and `resolve_issuer_key(issuer_id, at_timestamp) → public_key` (from `IssuerRegistry`, likewise selecting the issuer key active at `at_timestamp` where an issuer key has a rotation history).
3. The node injects this resolver — plus, for PoW mode, its boot-configured `expected_difficulty`, and for PBFT mode, its `ValidatorSet` (`n`, `f`, and the node-key resolver) — into every call it makes to Epic 2's chain-validation function (Epic 2 UC-4): chain-sync validation (UC-3), live proposal/block validation (UC-6/UC-8), and the validity-cache refresh backing `GET /node/info` (UC-12). Each call passes the relevant block's own `timestamp` as `at_timestamp`.
4. Epic 2's chain-validation function never looks up keys or policy itself (no registry access, no network call) — it only ever receives this resolver/difficulty/`ValidatorSet` as injected parameters, preserving the dependency direction Epic 3 → Epic 2 only.

**Postconditions**: Every Epic 2 chain-validation call this node makes — regardless of trigger (proposal, sync, cache refresh) — uses the identical, up-to-date resolver, so validation results are consistent across all call sites.

### Alternative Flows

- **UC-14-A: Resolver rebuild on `ValidatorSet`/`IssuerRegistry` change** — if the node's configuration is updated at runtime (e.g., an operator-triggered reload after a validator rotation), the node reconstructs the combined resolver from the updated registries and the change takes effect for all subsequent validation calls; in-flight validations already using the prior resolver snapshot are not retroactively invalidated.

### Error Flows

- **UC-14-E1: Requested `node_id`/`issuer_id` not present in either registry** — `resolve_node_key`/`resolve_issuer_key` returns "not found" for that key at any `at_timestamp` rather than throwing or defaulting to `None`-as-valid; the calling Epic 2 validation treats this as a signature failure (`failure_type = "signature"`, Epic 2 UC-4-EC5).
- **UC-14-E2: `IssuerRegistry` or `ValidatorSet` config file missing/malformed at boot** — node fails to start with a clear, explicit error (fail-fast), since an incomplete resolver would silently weaken chain-validation guarantees for every subsequent call.

### Edge Cases

- **UC-14-EC1**: A `ValidatorSet` entry is retired (`retired_at` set) but its `NodeKeyPair` public key is still present in the resolver's map. `resolve_node_key(node_id, at_timestamp)` called with a timestamp at or before `retired_at` still returns the old key, so blocks proposed/attested to before the rotation continue to validate successfully (Epic 2 UC-4-EC-style historical validation); the entry is excluded from active `n`/`f` quorum-member counting (UC-6) but remains resolvable for signature checks. Called with a timestamp after rotation, the resolver returns the new active key for that same `node_id` — demonstrating the resolver's time-aware contract (Epic 3 acceptance criterion: `resolve_node_key` returns two different keys for the same `node_id` at two different `at_timestamp` values straddling the rotation).
- **UC-14-EC2** (reworded 2026-11-06): Multi-issuer is the PRIMARY configuration, not an edge case — every node's `IssuerRegistry` holds all four institution issuers (issuer1..issuer4) while the node signs only as its own. `resolve_issuer_key` correctly disambiguates by `issuer_id`, not by node identity, so a block proposed by node1 containing a record signed by issuer2 validates on every node.
- **UC-14-EC3 (NEW 2026-11-20, as built — `valid_from`)**: every `ValidatorSet` and `IssuerRegistry` entry may carry an optional `valid_from` (epoch ms, non-negative integer); an invalid value, or a `valid_from` after the same entry's `retired_at`, is a boot error. A key resolves at `at_timestamp` only inside its interval `[valid_from, retired_at]` (inclusive at both ends). `valid_from = null` means "right after the previous key of the same id retired" (for the first key of an id: from the beginning of time), so existing files without `valid_from` keep their meaning, including two retired entries chained one after the other. A key whose `valid_from` is still in the future does not resolve now: the node's own `NodeKeyPair` and issuer key must be in force at boot (otherwise boot fails, UC-1-E4), but a future `valid_from` still counts as active for the validator-count rule of UC-14-EC5.
- **UC-14-EC4 (NEW 2026-11-20, as built — overlapping intervals rejected)**: the intervals of one id must not overlap (two keys of the same `node_id`/`issuer_id` in force at the same instant make `resolve_*_key` ambiguous): an overlap in the config files, or in a registry built in code, is a boot error naming the id. A rotation with a gap between the old key's `retired_at` and the new key's `valid_from`, and a rotation of the same identity, are accepted.
- **UC-14-EC5 (NEW 2026-11-20, as built — more than `n` validators in force)**: at no instant may more than `n` distinct validator ids have a key in force (for example a validator replaced by a NEW id while the old key's `retired_at` is still in the future, or five identities overlapping on a window with `n = 4`): the node refuses to boot, because quorum intersection (and the Epic 2 PBFT check, which fails closed with `"quorum"` for such a block) assumes at most `n` voters at any time. A replacement by a new id after the old key retired is accepted.
- **UC-14-EC6 (NEW 2026-11-20, wave D — revocation)**: every `ValidatorSet` and `IssuerRegistry` entry may carry an optional `revoked` boolean (default false; a non-boolean is a boot error). A revoked key never resolves, at any timestamp, so blocks and records it signed (including back-dated ones obtained through sync) become invalid; retirement alone only ends the interval and keeps old signatures valid. The entry still occupies its interval and its id stays a known `ValidatorSet` id, but it holds no key; to rotate a revoked identity give it a `retired_at` and add a new entry after it. A node whose own node key or issuer key is revoked refuses to boot (UC-1-E4). Accepted limitation (R7): a first key with `valid_from` null is valid from the beginning of time, so set `valid_from` for any identity added after genesis.

### Data Requirements

- **Input**: `IssuerRegistry` config (network-wide, v1.3), `ValidatorSet` config (including `retired_at` entries), boot-time `expected_difficulty` (PoW) / `ValidatorSet` (PBFT).
- **Output**: A combined, injectable, time-aware key-resolver object (`resolve_node_key(node_id, at_timestamp) → public_key`, `resolve_issuer_key(issuer_id, at_timestamp) → public_key`) plus the algorithm-specific injected parameters, consumed by every Epic 2 UC-4 call site.
- **Side Effects**: None persistent — an in-memory construct, rebuilt on config change (UC-14-A).

---

## UC-15: PBFT Record Forwarding Contract — `RecordForwarder` and Reply-Code-to-HTTP Mapping (NEW in v1.8; plan Slice 13, PRD FR-22 (i)-(iv), (vi), (viii), (ix))

**Actor**: Client (calls `POST /documents` on a non-primary node); the non-primary node's `POST /documents` handler; a `RecordForwarder` implementation (stub in Slice 13, real WS implementation in Slice 17b / UC-16)
**Preconditions**: Network in PBFT mode; the receiving node is NOT the current primary; the node has signed the record server-side with its own `IssuerRegistry` issuer identity (UC-4 steps 1-3); `FORWARD_ACK_TIMEOUT_MS` is at its default of 2000
**Trigger**: `POST /documents` with a valid unsigned `{hash, metadata}` body arrives at a non-primary node and the duplicate check (UC-4-E6) passes locally

**Scope split (binding):** this use case is the HTTP-facing half of forwarding and is owned by plan Slice 13. It defines the `RecordForwarder` interface (`src/node/forwarding.py`: a protocol plus a stub), the closed reply-code enum, the mapping of every reply and failure condition to the HTTP response of the ORIGINAL `POST /documents`, the timeout, and the lock discipline. Until Slice 17b lands, `RecordForwarder` is a stub and only the local-queue path (primary-received requests) runs for real; the mapping is tested entirely against the stub. The real WebSocket channel, sender authentication and primary-side decisions are UC-16 (Slice 17b).

**Closed reply-code enum (no other value exists):** `accepted | duplicate | not_primary | not_validator | unregistered_issuer | invalid_record | auth_failed`.

### Primary Flow (Happy Path)

1. The non-primary assembles and signs the `DocumentRecord` (UC-4), acquires the per-hash (or global) submission lock for the duplicate-check-sign-queue sequence, and then RELEASES the lock before forwarding.
2. The node calls `RecordForwarder.forward(record)`, which generates a unique `request_id` (UUID), sends the already-signed record to the primary, and awaits exactly one reply for at most `FORWARD_ACK_TIMEOUT_MS`.
3. The forwarder returns reply code `accepted`.
4. The `POST /documents` handler returns the normal accepted/queued acknowledgement: the same status and body as a primary-received request.

**Postconditions**: The client sees no observable difference between a primary-received and a non-primary-received accepted submission; `issuer_id` and `signature` are those fixed by the receiving node and are never re-signed or reassigned.

### Alternative Flows

- **UC-15-A1: Reply-code-to-HTTP mapping (parameterised, all via the FR-19 envelope)** — each outcome of the forwarder is mapped as follows; a single parameterised test against a stub `RecordForwarder` covers every row:

  | Forwarder outcome | HTTP response on the original `POST /documents` |
  | --- | --- |
  | `accepted` | normal accepted acknowledgement |
  | `duplicate` | 409 Conflict |
  | `not_primary` | 503 with `Retry-After` (error code `not_primary`) |
  | view change in progress (no current primary) | 503 with `Retry-After` |
  | no reply within `FORWARD_ACK_TIMEOUT_MS` | 503 with `Retry-After` (error code `forward_timeout`) |
  | forwarding connection failure | 503 with `Retry-After` |
  | `unregistered_issuer` | 403 |
  | `invalid_record` | 422 |
  | `not_validator` | 502 |
  | `auth_failed` | 502 |

  `not_validator` and `auth_failed` are 502 because a misconfigured or untrusted node-to-node path is a server-side fault; the client never supplies those inputs.
- **UC-15-A2: Forwarder is the primary itself** — if the receiving node is the current primary, `RecordForwarder` is not invoked at all; the record is queued locally (UC-4 PBFT step 2). No `request_id` is generated and no reply is awaited.
- **UC-15-A3: No automatic re-forward** — a `not_primary` reply (stale view at the sender) triggers NO automatic re-forward by the node; the client retries after `Retry-After`, and the retry is forwarded afresh using the then-current primary.
- **UC-15-A4: `FORWARD_ACK_TIMEOUT_MS` override** — a valid configured value (for example 500) is used by the forwarder; the effective value is logged at boot (default 2000 when unset).

### Error Flows

- **UC-15-E1: `FORWARD_ACK_TIMEOUT_MS` invalid at boot** — the value is `0`, negative, non-numeric, or empty. The node fails fast at startup with a clear configuration error; it does not fall back to a default silently. A value of `1` is accepted (boundary).
- **UC-15-E2: Ack timeout (`forward_timeout`)** — no reply arrives within `FORWARD_ACK_TIMEOUT_MS`. The handler returns 503 with `Retry-After` and error code `forward_timeout`. If the primary did queue the record, the client's retry receives `duplicate` (409) rather than a second queued copy.
- **UC-15-E3: Forwarding connection failure** — the primary is unreachable (connection refused, reset, no authenticated peer link to the primary; the `WS /ws/pbft` channel is a logical channel on that link, see UC-16). 503 with `Retry-After`; nothing is silently dropped and nothing is queued twice.
- **UC-15-E4: Late reply discarded** — a `forward_record_reply` arrives after the timeout has already produced the 503. The reply is discarded by `request_id` (no pending request) and never alters the response already sent.
- **UC-15-E5: Reply code outside the enum** — the forwarder receives a code that is not one of the seven enumerated values. It is a defect: the forwarder returns HTTP 502 via the standard envelope, logs the event (without key material), and never treats it as acceptance; a test over the reply parser asserts the 502 and the log entry. A defect in the primary that emits such a code is a test failure (see UC-16-E8).
- **UC-15-E6: Every error body uses the standard envelope** — each non-acknowledgement row of UC-15-A1 returns `{"error": {"code", "message", "details"}}`; 503 rows include a positive-integer `Retry-After`.

### Edge Cases

- **UC-15-EC1: Lock released before awaiting the reply** — a stub forwarder is configured to reply slowly (several seconds). While it is pending, an unrelated submission for a different hash completes normally. A slow primary reply therefore never serialises all submissions. If the lock is per-hash, a second submission of the SAME hash during the await is rejected by the local pending-hash check or reaches the primary as a `duplicate`; it is never queued twice.
- **UC-15-EC2: Timeout boundary** — a reply arriving just inside `FORWARD_ACK_TIMEOUT_MS` yields the mapped response of its code; just outside yields 503 `forward_timeout`.
- **UC-15-EC3: Reply carrying an unknown `request_id`** — dropped without affecting any pending `POST /documents`.
- **UC-15-EC4: Local duplicate short-circuit** — a hash already finalized or already pending in the non-primary's own mempool is rejected 409 locally (UC-4-E6) before any forward is attempted; `RecordForwarder` is not called.

### Data Requirements

- **Input**: Signed `DocumentRecord`; `FORWARD_ACK_TIMEOUT_MS` (integer >= 1, default 2000, validated at boot); a reply `{request_id, code}` from the forwarder.
- **Output**: HTTP response of the original `POST /documents` per UC-15-A1.
- **Side Effects**: None on rejection (a non-primary NEVER queues a forwarded record locally; the primary alone queues, and during a view change the client gets 503 with `Retry-After`); one pending-request entry per in-flight forward, removed on reply or timeout.

---

## UC-16: `forward_record` Channel on `WS /ws/pbft` — Non-Primary to Primary Intake (NEW in v1.8; plan Slice 17b, PRD FR-22 (i)-(ix))

**Actor**: Non-primary `ValidatorSet` member (sender); current PBFT primary (receiver); adversarial or misconfigured sender (error flows)
**Preconditions**: Network in PBFT mode with `n >= 4`; an authenticated peer link between sender and receiver established via `PeerConnectionManager` (UC-6-F), which carries the `WS /ws/pbft` channel as a logical channel (message types `forward_record` / `forward_record_reply`; as built there is no separate socket); view-change (UC-6-D) is implemented; the sender has run UC-15 steps 1-2; `IssuerRegistry` resolution uses the injected key resolver (UC-14)
**Trigger**: A message `{type: "forward_record", request_id, record, sender_id, sender_signature}` arrives on the `WS /ws/pbft` channel (the authenticated peer link, see Preconditions)

**As built (Slice 17b):** the messages travel on the authenticated peer link that also carries the PBFT messages (no separate `/ws/pbft` socket); `sender_id` must equal the link's authenticated peer, and `sender_signature` covers `{domain: "node/forward-record/v1", request_id, record, sender_id}`. A full primary mempool, or a sender that has used up its share of the mempool (per-sender quota = `MEMPOOL_MAX_SIZE` / `n`, at least 1), replies `not_primary` (retryable; the reply enum stays closed, UC-16-EC7). A record or request larger than the allowed size is dropped before any judgement (the link's flag counter is raised, no reply), and at most 4 requests per link are judged at the same time (the rest are dropped).

**Message contract:** `request_id` is a UUID generated by the sender and echoed in the reply; `record` is the already-signed `DocumentRecord`; `sender_id` is the sender's `node_id`; `sender_signature` is a `NodeKeyPair` signature by the sender. The receiver sends EXACTLY ONE `forward_record_reply {request_id, code}` per request, after the accept/reject decision (NOT after finalization). The reply is a WebSocket message, not an HTTP status; the sender maps it per UC-15-A1. The channel exists only in PBFT mode (PoW has no primary and no intake channel; see UC-11-EC1 for mixed-mode rejection).

**Handler check order (binding; the code returned is that of the FIRST failing check):**
1a. Sender authentication: `sender_signature` verifies against the sender's `NodeKeyPair` public key -> else `auth_failed`.
1b. Sender is a member of the static `ValidatorSet` (signature already valid) -> else `not_validator`.
2. This node is the current primary AND no view change is in flight (as built: and it is serving and its chain is valid, like `POST /documents`) -> else `not_primary`.
3. Record shape (required fields, hash pattern `^[0-9a-f]{64}$`, `issuer_id`/signature/`ipfs_cid` patterns, metadata size cap; as built also `issued_at` within `MAX_FUTURE_SKEW_MS` of now, because forwarded records are signed just before they are sent) -> else `invalid_record`.
4. `IssuerRegistry` membership of `record.issuer_id` -> else `unregistered_issuer`. **This check is added by Epic 6 (plan Slice 31b, E6-UC-4) and is absent before it.** Before Epic 6, a record whose issuer the key resolver cannot find fails check 5 and yields `invalid_record` (resolver miss); Slice 31b inserts check 4 and updates that test so the same record yields `unregistered_issuer`.
5. Record signature verification (Epic 2 check, issuer key from the resolver) -> else `invalid_record`.
6. Duplicate `document_hash` against finalized blocks AND the primary's mempool -> else `duplicate`.
7. Otherwise queue the record in the primary's pending batch/mempool and reply `accepted`. As built, check 6 and this step are one atomic step under the submission lock; the "otherwise" also requires that the mempool is not full and the sender's share is not used up (else `not_primary`, UC-16-EC7), and that no view change began during the checks (else `not_primary`, nothing queued).

### Primary Flow (Happy Path)

1. Non-primary N2 signs the record (UC-4), sends `forward_record` with a fresh `request_id` to the primary, and its `POST /documents` handler awaits the reply (UC-15).
2. The primary authenticates the sender (check 1a) and checks `ValidatorSet` membership (check 1b), confirms it is the current primary with no view change in flight (check 2), validates the record shape (3), verifies the record signature (5; check 4 once Epic 6 exists), finds no duplicate (6), and queues the record.
3. The primary sends `forward_record_reply {request_id, code: "accepted"}`.
4. N2 returns the normal accepted acknowledgement; the record is included in the next PBFT proposal and finalized (UC-6). The record's `issuer_id` and `signature` are those fixed by N2 and are not changed by the primary.

**Postconditions**: The record is in exactly one block eventually; the HTTP client of N2 sees the same acknowledgement as for a primary-received request.

### Alternative Flows

- **UC-16-A1: Forwarder is the primary itself** — a `POST /documents` arriving at the primary sends no `forward_record`; the primary signs and queues directly (UC-15-A2, UC-4). No reply is generated.
- **UC-16-A2: Two non-primaries forward the same hash (exactly one `accepted`)** — N2 and N3 both receive a `POST /documents` with the same `hash` at nearly the same time and both forward. The primary's mempool admits the first it processes (`accepted`) and replies `duplicate` to the second, which maps to 409. The mempool holds exactly one entry and exactly one block eventually contains the hash. The test runs both forwards concurrently and asserts exactly one `accepted` and one `duplicate`, regardless of arrival order.
- **UC-16-A3: View change in flight** — a view change is in progress when a `forward_record` arrives at a node (or when `POST /documents` arrives at a non-primary with no established primary). The receiver replies `not_primary` (or the sender does not forward into the void); both map to 503 with `Retry-After`. If the view change begins after the forward was sent and before the reply, the outcome is either a `not_primary` reply or a timeout; both map to 503 with `Retry-After`. After the new primary is elected the retry is forwarded and accepted; the hash then appears exactly once in exactly one finalized block, and no record is lost silently.
- **UC-16-A4: Stale view at the sender (`not_primary`)** — the sender forwards to a node that is no longer (or not yet) the primary. The node does not queue the record and replies `not_primary`. No automatic re-forward occurs (UC-15-A3); the client retry reaches the new primary.
- **UC-16-A5: Duplicate delivery of the same forward** — the same `forward_record` (same `document_hash`) is delivered twice (for example a retry after a connection blip). The record is queued exactly once; the second delivery gets `duplicate`, mapped to 409; the mempool has one entry.

### Error Flows

- **UC-16-E1: Invalid sender authentication (`auth_failed`)** — the message claims a `ValidatorSet` member's `sender_id` but `sender_signature` is missing or does not verify. The primary replies `auth_failed`; nothing is queued; the sender is not treated as that validator. The original `POST /documents` receives 502.
- **UC-16-E2: Non-validator sender (`not_validator`)** — the signature verifies against a well-formed identity that is not a `ValidatorSet` member (for example a peer that registered through `POST /peers/register`, which does not grant `ValidatorSet` membership; UC-1). The primary replies `not_validator`; nothing is queued; later checks are not reached. The original request receives 502.
- **UC-16-E3: `not_primary`** — see UC-16-A3/A4; 503 with `Retry-After`.
- **UC-16-E4: Malformed record (`invalid_record`)** — missing `issuer_id`, malformed hash, or oversized metadata. The primary replies `invalid_record` before any later check; the original request receives 422.
- **UC-16-E5: Bad record signature (`invalid_record`)** — the shape is valid but the record signature does not verify against the issuer key. `invalid_record`, nothing queued, 422. Before Epic 6, an unknown `issuer_id` (resolver miss) takes this same path (`invalid_record`); after Epic 6 it yields `unregistered_issuer` at check 4 (E6-UC-4-E1).
- **UC-16-E6: Duplicate against finalized block or mempool** — `duplicate`, 409; a record already finalized on-chain that is replayed by a slow forwarder is not included in a second block.
- **UC-16-E7: Late reply discarded by `request_id`** — the reply arrives after the sender's `FORWARD_ACK_TIMEOUT_MS`. The sender discards it (no pending `request_id`); the already-sent 503 is unchanged (UC-15-E4). A reply with a never-issued `request_id` is likewise dropped.
- **UC-16-E8: Code outside the enum is a defect** — a test over the primary handler asserts every `forward_record_reply.code` it can produce is one of the seven enumerated values; any other value fails the test.
- **UC-16-E9: Check-order tests** — one test per adjacent pair of checks (1a/1b, 1b/2, 2/3, 3/4 once Epic 6 exists, 3/5 before it, 4/5 once Epic 6 exists, 5/6, 6/7) proves the order (for example a message with an invalid signature from a non-member returns `auth_failed`, not `not_validator`; a message that is both from a non-validator and for a non-primary returns `not_validator`; a non-primary receiving a malformed record returns `not_primary`, not `invalid_record`; a malformed record with an unknown issuer returns `invalid_record`; a bad-signature record for an already-pending hash returns `invalid_record`, not `duplicate`).
  - **Pair 4/5 (applies once Epic 6 Slice 31b exists; owned by Slice 31b)** — a record that has BOTH an unregistered `issuer_id` AND a signature that does not verify returns `unregistered_issuer`, not `invalid_record`, because the `IssuerRegistry` check (step 4) runs before the signature check (step 5). Nothing is queued; the original request receives 403 via the envelope. This pair is not testable before Slice 31b (the IssuerRegistry check does not exist yet; the same record then yields `invalid_record` per UC-16-E5). The full flow and reply mapping are defined in E6-UC-4-E1 (`nfr_operations_use_cases.md`) and are not duplicated here.

### Edge Cases

- **UC-16-EC1: Rejecting a record does not leave a duplicate-hash lock** — after any non-`accepted` reply, the same `document_hash` can later be submitted successfully; a rejected attempt leaves no entry in the mempool.
- **UC-16-EC2: Channel survives rejects** — a reject reply does not close the peer link carrying the `WS /ws/pbft` channel; repeated rejected forwards from the same sender keep getting replies. Rejections are logged without key material.
- **UC-16-EC3: Message-per-request exactly-one-reply** — each `request_id` receives exactly one reply; a duplicated reply emitted by the receiver is ignored by the sender.
- **UC-16-EC4: Concurrency on the mempool** — the duplicate check and queue step on the primary is atomic with respect to other forwards and to the primary's own local `POST /documents` for the same hash (UC-4-EC2).
- **UC-16-EC5: Primary never forwards to itself** — the normal code path never produces a `forward_record` whose `sender_id` equals the receiver's own `node_id` (UC-16-A1).
- **UC-16-EC6 (NEW 2026-11-06 — censorship by a Byzantine primary; as built: detected and tested, the dropped record is not resurrected)**: a Byzantine primary (institution A) may reply `accepted` to a `forward_record` from institution B and then never include the record in any proposal. B's `POST /documents` returned the normal accepted acknowledgement, yet the record never finalizes; B does not retain it (no local queue on non-primaries, FR-22(x)). Prevention by design is not possible, but as built (Slice 17b) detection is automatic: B watches each record the primary accepted, and when it is not finalized within three round timeouts (`PBFT_ROUND_TIMEOUT_S`) under that same primary, B votes for a view change (it takes f+1 nodes noticing for the view to move); a watch that names a primary other than the current one is ignored, a record that finalizes clears its watch, and a rejected forward is never watched. A full block (the primary is busy, not censoring) postpones the deadline; a block with room does not. The view change replaces the primary but does NOT resurrect the dropped record: it is not re-forwarded, B's client must resubmit (observing that the hash does not appear on-chain, UC-13-A 404). Records already in the mempool of a primary that loses its role are likewise not re-forwarded to the new primary. Covered by CN-TC-16.35 (`tests/node/test_forward_record.py`).
- **UC-16-EC7 (NEW 2026-11-20, as built — full mempool and per-sender quota)**: when the primary's mempool is full, or the sender already holds its fair share of the primary's mempool (`MEMPOOL_MAX_SIZE` / `n`, at least 1), the primary answers `not_primary` (retryable, 503 with `Retry-After` at the sender) instead of queuing: the reply enum stays closed (no new code), nothing is queued, and the sender can retry once the mempool drains; another sender's share is unaffected. The same full-mempool condition makes a primary-received `POST /documents` return a retryable `mempool_full` error. Covered by CN-TC-16.36.

### Data Requirements

- **Input**: `{type: "forward_record", request_id, record, sender_id, sender_signature}`; static `ValidatorSet`; current view/primary state; mempool and chain (for the duplicate check); key resolver (UC-14).
- **Output**: `forward_record_reply {request_id, code}` with `code` in the closed enum.
- **Side Effects**: On `accepted`, one mempool entry. On any other code, none. Rejections are logged without key material.

---

## UC-17: `ChainState` — Append vs. Chain-Sync Replace Concurrency (NEW in v1.8; plan Slice 16a, PRD FR-32)

**Actor**: Node process (self): the block-append path (UC-5/UC-6/UC-7) and the chain-sync replace path (UC-3) running concurrently
**Preconditions**: The node holds its in-memory chain in exactly one `ChainState` component (`src/node/chain_state.py`, introduced in plan Slice 16a, the first slice where both append and replace exist; Slices 14/15 are retrofitted to use it and Slices 17/17b use it). `ChainState` is the only code that mutates the chain and owns ONE `asyncio` lock serialising every append and every chain replace
**Trigger**: A block is appended (for example a broadcast block via UC-7, or a locally finalized block) while a chain-sync replace (UC-3 fork adoption) is in progress

### Primary Flow (Happy Path)

1. Chain sync decides to adopt a longer valid chain and calls `ChainState.replace(new_chain)`, which validates the candidate outside the lock and then acquires the lock to re-run the adoption rule against the current chain (wave D R1: the candidate is installed if it still wins and its shared base is still trusted; a call without a `prefer` is refused once the chain moved), install and persist (UC-17-A4).
2. While the replace holds the lock, a block arrives and `ChainState.append(block)` is called; it waits for the lock.
3. The replace completes (new chain installed, persisted, validity cache updated; in-progress mining or PBFT round abandoned and restarted per UC-3-EC2) and releases the lock.
4. The append then runs against the NEW chain tip: if the block extends it, it is appended; otherwise it is rejected as not extending the tip and the node falls back to chain sync (UC-7-E2).

**Postconditions**: The resulting chain passes the full Epic 2 validation checklist; no append is lost or interleaved with a replace; the chain is wholly the old chain plus appends or wholly the new chain plus appends, never a mixture.

### Alternative Flows

- **UC-17-A1: Append wins the lock first** — the append completes against the old chain; the replace then runs and installs the longer chain, dropping the appended block if it is not on the adopted chain. The final state is the new chain; the validity cache and persisted chain match it.
- **UC-17-A2: Two appends racing** — two valid blocks for the same height arrive together; the lock serialises them, the first is appended and the second is rejected as not extending the tip (UC-7-EC1/EC2, UC-8-E4).
- **UC-17-A3: Readers** — a reader needing a consistent view (for example the `GET /node/info` validity cache refresh, UC-12) obtains it from `ChainState` and never from a half-installed chain.
- **UC-17-A4 (NEW 2026-11-20, as built — validation outside the lock, replace re-judged under the lock; wave D R1)**: `ChainState.replace` validates the candidate chain OUTSIDE the lock (the heavy checklist never blocks appends), then takes the lock and re-evaluates the adoption rule (`prefer`) against the chain that is current by then: if the candidate still wins and its shared base (the common ancestor sync validated from) is still in the trusted chain, it is installed even though appends landed meanwhile (so a PoW node on a minority fork that keeps appending converges); if it no longer wins, or its base was dropped, it is refused. A call WITHOUT a `prefer` keeps the generation check: it is refused as stale once the chain moved (a generation counter changed). `ChainState.append` runs the extension check and the store save off the event loop (`asyncio.to_thread`) while holding the lock; an append cancelled during its save still installs what was saved, so memory and the store never disagree. The single lock and the "wholly old or wholly new chain" postcondition are unchanged.

### Error Flows

- **UC-17-E1: Replace fails validation** — the incoming chain fails validation (UC-3-E1). The lock is released with the local chain untouched; a concurrent append is processed against the unchanged chain.
- **UC-17-E2: Exception inside append or replace** — the lock is released (context manager) and the chain is left in its last consistent state; the lock is never leaked and never deadlocks later appends.

### Edge Cases

- **UC-17-EC1: Concurrency test (Epic 3 gate, `tests/node/test_chain_state_concurrency.py`)** — a block is appended while a chain-sync replace is in progress; the test asserts the resulting chain passes the Epic 2 validation checklist and that no append is lost or interleaved. The test is repeated with both orderings (append first, replace first) and with many interleavings.
- **UC-17-EC2: Single owner and single lock** — a static check asserts that no module other than `ChainState` mutates the chain list and that exactly one lock guards append/replace; Slices 14/15/17/17b reference it rather than defining their own.
- **UC-17-EC3: Blocks handed out for copying are immutable** — blocks returned by `ChainState` are frozen `Block` objects or deep copies, so a copy taken under the lock cannot be altered by a later append or replace. This is the contract on which the Epic 6 snapshot extension builds.
- **UC-17-EC4: Snapshot copy is NOT in the Epic 3 scope (Epic 6 extension)** — the Epic 3 concurrency test covers append vs. replace only. The snapshot-copy operation (copy the block list under the same lock, release, then serialise off-loop) is added by Epic 6 (plan Slice 33b; E6-UC-11, E6-UC-12) under this same lock; it creates no new lock and no new owner, and the three-way append/replace/snapshot test (E6-UC-11-E7) belongs to Epic 6.

### Data Requirements

- **Input**: Candidate block (append) or candidate chain (replace).
- **Output**: Updated in-memory chain, or rejection.
- **Side Effects**: Persistence (Epic 2 UC-8) and validity cache update on successful append/replace; in-progress consensus round restarted after a replace.

---

## Traceability: Forwarding and `ChainState` Use Cases (v1.8)

| Use case | PRD FR | Plan slice | Notes |
| --- | --- | --- | --- |
| UC-15 | Epic 3 FR-22 (i)-(iv), (vi), (viii), (ix) | 13 | `RecordForwarder` interface + stub, 7-code HTTP mapping, timeout/connection failure -> 503, lock released before await, `FORWARD_ACK_TIMEOUT_MS` boot validation |
| UC-16 | Epic 3 FR-22 (i)-(ix) | 17b (needs 13, 17, 18) | WS channel, sender auth, check order, dedupe, `not_primary`/view change, late-reply discard; check 4 (`IssuerRegistry`) added by Epic 6 Slice 31 |
| UC-17 | Epic 3 FR-32 | 16 | `ChainState` append vs replace; snapshot copy is Epic 6 (Slice 33) |
| UC-4 (cross-ref) | Epic 3 FR-22 | 13 | PBFT forwarding branch now defined by UC-15/UC-16 |
