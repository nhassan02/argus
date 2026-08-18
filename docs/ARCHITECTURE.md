# Argus Architecture

**Zero-Trust Governance Plane for MCP and A2A Multi-Agent Systems**

Argus is a deterministic governance proxy that intercepts Model Context Protocol (MCP) and Agent-to-Agent (A2A) tool calls, enforcing metadata-driven security policies before requests reach execution layers.

It addresses the fundamental tension in modern AI systems: **agents operate on probabilistic assumptions, but data access requires deterministic enforcement.**

---

## The Core Problem

When AI agents interact with databases and tools via MCP, three critical gaps emerge in standard architectures:

1. **No execution-time enforcement:** RAG provides context, but cannot prevent hallucinated queries from reaching the database.
2. **Binary security models fail:** Traditional allow/deny gates cannot handle the spectrum of agent intent quality without breaking workflows.
3. **No tamper-evident audit:** Probabilistic agents require cryptographic proof of what was authorized and executed.

Argus solves these by implementing a **whitelist-with-graduated-response** security model that enforces governance at the protocol boundary.

---

## The Graduated Response Model

Instead of a binary allow/deny gate, the MCP Gateway's `QueryAllowlist` classifies incoming SQL into three states. This ensures the security boundary is the _data itself_, not just the access decision.

| Query State     | Agent Status    | System Action                                                                                                                                                              |
| :-------------- | :-------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Exact Match** | Any             | **Admitted.** Full execution proceeds through the governance pipeline.                                                                                                     |
| **Close Match** | Authenticated   | **Masked Data.** Minor deviations (typos, whitespace) trigger the `ASTRewriter` to apply PII obfuscation and row bounding (`LIMIT 50`). Agent remains functional but safe. |
| **Close Match** | Unauthenticated | **Rejected.** Hard-rejected with `REJECTED_ALLOWLIST`.                                                                                                                     |
| **No Match**    | Any             | **Rejected.** Hard-rejected with `REJECTED_ALLOWLIST`.                                                                                                                     |

---

## Architectural Principles

> **1. Default-Deny at the Protocol Layer**  
> Every SQL query is rejected unless it matches a boot-time approved allowlist. We enumerate legitimate operations (complete) rather than attacks (incomplete).

> **2. Fail-Closed on All Error Paths**  
> Internal errors, unhandled exceptions, and ambiguous states always result in request denial. The zero-trust claim holds only if the system is provably fail-closed.

> **3. Stateless Verification**  
> The interception pipeline operates without persistent database state. Boot-time locks (schema hashes, allowlists) are loaded once and verified in-memory to keep p99 latency under 1ms.

---

## System Pipeline

Requests are validated at the protocol boundary, authorized against deterministic policy, transformed when necessary, and only then allowed to reach execution. Results pass through a separate return-path security layer.

### 1. Interception (The Perimeter)

- **Size Guard:** Enforces a 4KB hard cap on raw bytes _before_ JSON parsing to prevent AST-bomb memory exhaustion.
- **Parser:** Strictly validates JSON-RPC 2.0 envelopes.
- **Replay Guard:** Fingerprints request IDs. Reusing an ID (even with mutated params) is rejected as a replay attack.
- **Schema Lock:** Hashes tool schemas at boot. Mid-session schema drift (rug-pulls) are detected via SHA-256 hash mismatch.

### 2. Policy & AST Governance

- **Policy Compiler:** Compiles rules (RLS, PII masking, column drops) into a deterministic artifact. Detects contradictory rules at compile time.
- **Structural Equivalence Checker:** Verifies that a rewritten AST preserves the original's projection set, join graph, and row-set containment. _(Scoped strictly to the Select-Project-Join fragment)._
- **AST Rewriter:** Applies compiled transformations in priority order.

### 3. A2A Governance

- **Capability Governor:** Manages agent identities and capability grants with TTL-based expiration and explicit revocation.
- **Content Scanner:** Scans A2A payloads against regex rules for PII, credentials, and injection patterns.

### 4. Audit & Return-Path Security

- **Tamper-Evident Audit:** Signs each decision log entry with HMAC-SHA256, chaining the signature of the previous entry to the current one.
- **Return-Path Sanitizer:** Strips instruction-like syntax (e.g., "Ignore previous instructions") from database results to prevent indirect prompt injection.
- **Canary Injector:** Embeds session-scoped tokens into results to detect and terminate data exfiltration attempts.

---

## Trust Boundaries & Known Limitations

Argus is scoped as a Small-Scale prototype focused on governance logic. Radical transparency requires documenting what the system _does not_ protect against in its current form.

| Limitation                | Current State                                                                                                                                     | Horizon 2 Mitigation                               |
| :------------------------ | :------------------------------------------------------------------------------------------------------------------------------------------------ | :------------------------------------------------- |
| **Single-Process State**  | `ReplayGuard` and `DecisionLog` are in-memory. Horizontal scaling is not supported.                                                               | Move state to Redis/Postgres.                      |
| **Symmetric Audit Chain** | Uses HMAC-SHA256. Tamper-evident against external attackers, but not non-repudiable against a compromised process holding the key.                | Asymmetric signing (Ed25519) with WORM storage.    |
| **Equivalence Scope**     | Verifies structural preservation within the SPJ fragment. Does not perform full semantic proofs (e.g., Chase algorithm) for aggregation/negation. | Extended fragment support with timeout guarantees. |
| **PII Obfuscation**       | Uses deterministic hashing. Protects against casual viewing but does not guarantee mathematical k-anonymity on small datasets.                    | Differential privacy integration.                  |

---

## Validation & Testing

The repository includes comprehensive validation to ensure the fail-closed property holds under adversarial conditions:

- **122 Unit/Integration Tests:** Covering interception boundaries, policy conflict detection, AST equivalence, capability escalation, and cryptographic chain integrity.
- **60 Simulation Steps (22 Scenarios):** End-to-end execution of benign queries, graduated response masking, default-deny enforcement, and attack vectors (AST bombs, rug pulls, replays, indirect injection).
- **Adversarial Fuzzing:** Property-based testing against the parser and allowlist using malformed JSON, missing fields, and boundary-probing payloads.

---

## Comparison to Existing Solutions

| Capability            | API Gateways (Kong/Apigee) | MCP Servers (Atlan/Langchain) | Database Proxies (PgBouncer) | **Argus**                          |
| :-------------------- | :------------------------- | :---------------------------- | :--------------------------- | :--------------------------------- |
| **Protocol**          | HTTP/REST only             | Context layer only            | SQL only                     | **JSON-RPC, MCP, A2A**             |
| **SQL Semantics**     | None                       | None                          | Basic routing                | **Full AST parsing & rewriting**   |
| **Security Model**    | Binary allow/deny          | Context injection             | Connection pooling           | **Graduated response (Masking)**   |
| **Agent Identity**    | API keys                   | None                          | DB Roles                     | **Capability grants w/ TTL**       |
| **Audit Trail**       | Request logs               | None                          | Query logs                   | **Cryptographically chained**      |
| **Injection Defense** | WAF (Regex)                | None                          | None                         | **AST & Return-path sanitization** |

---

## Roadmap: Horizon 2 (Production Hardening)

To transition Argus from a prototype to a production-grade distributed system, the following architectural upgrades are required:

1.  **Distributed State:** Externalize `ReplayGuard` and `DecisionLog` to Redis/Postgres to support horizontal scaling behind a load balancer.
2.  **Asymmetric Audit Signing:** Replace HMAC-SHA256 with Ed25519 to achieve true non-repudiation, anchored to WORM (Write-Once-Read-Many) storage.
3.  **Dynamic Policy Hot-Reload:** Implement epoch-based graceful drain to allow zero-downtime policy updates without blocking in-flight reads.
4.  **Federated Execution:** Implement cross-database AST partitioning with secure Bloom-filter semi-joins to prevent raw PII from entering the proxy's memory.
