Below is the polished, fully formatted Markdown version of your document. Structural scaffolding, code blocks, tables, callout blocks, and LaTeX/formatting best practices have been applied to ensure maximum scannability and professional technical readability.

---

# Argus: Zero-Trust Governance Plane for MCP and A2A Multi-Agent Systems

**Technical Architecture & Implementation Document**

**Author:** Nayab Hassan | **Target Context:** Atlan AI Native Builder Internship

---

## 1. Executive Summary

Argus was built to solve a fundamental tension in modern AI infrastructure: **agents operate on probabilistic assumptions, but data access requires deterministic enforcement.**

As AI agents interact with data warehouses via the Model Context Protocol (MCP), standard RAG and API gateways fail to prevent hallucinated queries, indirect prompt injection, and data exfiltration. Argus is a zero-trust governance proxy that intercepts MCP and Agent-to-Agent (A2A) tool calls at the protocol boundary. Instead of relying on a traditional, incomplete "blacklist" of known attacks, Argus implements a **Whitelist-with-Graduated-Response** security model. It enforces metadata-driven governance, applies AST-level query rewriting, and guarantees a tamper-evident audit trail before any request reaches the execution layer.

This project was explicitly designed to complement Atlan’s Context Layer and the Atlan MCP Server, providing the deterministic execution boundary required for systems like the "Marketing OS" (which orchestrates 15 agents and 38 humans from a shared context repo).

---

## 2. Architectural Principles

- **Default-Deny at the Protocol Layer:** Every SQL query and tool invocation is rejected unless it matches a boot-time approved allowlist. We enumerate legitimate operations (complete) rather than attacks (incomplete).
- **Graduated Response for Authenticated Agents:** When verified agents make minor structural mistakes (typos, whitespace variations), the system returns obfuscated, bounded data rather than hard-rejecting. This preserves agent workflow continuity while maintaining security boundaries.
- **Fail-Closed on All Error Paths:** Internal errors, unhandled exceptions, and ambiguous states always result in request denial. The zero-trust claim holds only if the system is provably fail-closed.
- **Stateless Verification:** The interception pipeline operates without persistent database state. Boot-time locks (schema hashes, allowlists) are loaded once and verified in-memory to keep $p_{99}$ latency strictly bounded.

---

## 3. The Graduated Response Model

The MCP Gateway's `QueryAllowlist` classifies incoming SQL into three states, ensuring the security boundary is the data itself, not just the access decision:

| Query State     | Agent Status    | System Action                                                                                                                               |
| --------------- | --------------- | ------------------------------------------------------------------------------------------------------------------------------------------- |
| **Exact Match** | Any             | **Admitted.** Full execution proceeds through the governance pipeline.                                                                      |
| **Close Match** | Authenticated   | **Masked Data.** Minor deviations trigger the `ASTRewriter` to apply PII obfuscation (deterministic hashing) and row bounding (`LIMIT 50`). |
| **Close Match** | Unauthenticated | **Rejected.** Hard-rejected with `REJECTED_ALLOWLIST`.                                                                                      |
| **No Match**    | Any             | **Rejected.** Hard-rejected with `REJECTED_ALLOWLIST`.                                                                                      |

---

## 4. The 6-Layer Governance Pipeline

Requests traverse a strict sequential pipeline. Any failure short-circuits immediately to prevent downstream allocation.

1. **Interception (The Perimeter):** Enforces a 4KB raw-byte limit (preventing AST-bomb memory exhaustion), validates JSON-RPC 2.0 envelopes, detects replay attacks via request-ID fingerprinting, and locks tool schemas at boot to detect mid-session rug-pulls.
2. **Policy Compilation:** Compiles governance rules (RLS, PII masking, column drops) into a deterministic artifact. Detects contradictory rules at compile time.
3. **AST Governance:** Parses SQL via SQLGlot. The Structural Equivalence Checker verifies that rewrites preserve the projection set, join graph, and row-set containment within the Select-Project-Join (SPJ) fragment.
4. **A2A Governance:** Manages inter-agent identities and capability grants (with TTLs and explicit revocation). Scans message payloads against regex rules for PII, credentials, and injection patterns.
5. **Audit & Observability:** Signs every governance decision with HMAC-SHA256, chaining the signature of the previous entry to the current one to create a tamper-evident audit trail.
6. **Return-Path Security:** Strips instruction-like syntax from database results to prevent indirect prompt injection. Injects session-scoped cryptographic canary tokens to detect data exfiltration.

---

## 5. Threat Model & Trust Boundaries

Radical transparency requires documenting what the system does not protect against in its current prototype state.

### Mitigated Threats

Agent hallucination (default-deny), indirect prompt injection (sanitization + canaries), tool poisoning/rug-pulls (schema locking), replay attacks, privilege escalation (capability grants), and AST-bomb memory exhaustion.

### Known Limitations (Horizon 2)

- **Single-Process State:** `ReplayGuard` and `DecisionLog` are in-memory. Horizontal scaling requires moving state to Redis/Postgres.
- **Symmetric Audit Chain:** Uses HMAC-SHA256. Tamper-evident against external attackers, but not non-repudiable against a compromised process holding the key. Horizon 2 requires Ed25519 and WORM storage.
- **Equivalence Scope:** Verifies structural preservation within the SPJ fragment. Does not perform full semantic proofs (e.g., Chase algorithm) for aggregation/negation.
- **PII Obfuscation:** Uses deterministic hashing. Protects against casual viewing but does not guarantee mathematical $k$-anonymity on small datasets.

---

## 6. Validation & Reproducibility

- **122 Unit/Integration Tests:** Covering interception boundaries, policy conflict detection, AST equivalence, capability escalation, and cryptographic chain integrity.
- **60 Simulation Steps (22 Scenarios):** End-to-end execution of benign queries, graduated response masking, default-deny enforcement, and adversarial attack vectors.
- **Containerized Deployment:** The entire system is packaged in a lightweight Python 3.12 Docker image. The test suite and simulation can be run in an isolated environment with a single command:

```bash
docker run --rm --entrypoint python argus-gateway -m simulation.demo

```

---

## Appendix: Script-Level Implementation Insights

The following notes document the specific architectural intent, flowchart positioning, and Unique Selling Proposition (USP) for every core script in the Argus pipeline.

### Layer 1: Interception

#### 1. `argus/interception/size_guard.py`

- **Script Note:** Built as the absolute first check in Argus's interception pipeline — it runs on raw bytes before any JSON decoder allocates memory, which is the specific reason it exists as a separate module rather than a line inside the parser. It sits at the first node of the Flowchart's **① UNIFIED INTERCEPTION LAYER**, receiving raw bytes from the socket and feeding either a rejection or a validated byte buffer into the parser node. By the time this guard passes, the payload is size-safe for allocation.
- **USP:** Enforces the 4KB cap on raw bytes pre-allocation — a malicious oversized payload never reaches the decoder, making memory exhaustion structurally impossible here.

#### 2. `argus/interception/parser.py`

- **Script Note:** Built to validate JSON-RPC 2.0 envelopes and MCP/A2A-specific structural requirements after the size guard passes. It sits at the second node of the Flowchart's **① UNIFIED INTERCEPTION LAYER** — it receives size-validated bytes from the `size_guard` node and feeds either a structured `ParseResult` into the replay-check node or a protocol-specific error code back to the caller. The malformed-input error path exits here before reaching `schema_lock`, so by the time downstream components run, envelope integrity is already guaranteed.
- **USP:** Validates both MCP and A2A envelope shapes with protocol-specific error taxonomy — not generic JSON parsing, but structure enforcement per JSON-RPC 2.0 spec.

#### 3. `argus/interception/schema_lock.py`

- **Script Note:** Built to enforce boot-time schema-hash locking — every tool's schema is hashed at startup and frozen, so any mid-session drift (a rug-pull attack) is detected by hash mismatch rather than trusting the tool's self-reported definition. It sits at the fourth node of the Flowchart's **① UNIFIED INTERCEPTION LAYER**, receiving validated parse results from the parser node and feeding either a pass-through into the governance layer or a `GOVERNANCE_RUGPULL` terminal error that terminates the session.
- **USP:** Detects rug-pull attacks by hash comparison against an immutable boot-time lock table — zero runtime recomputation on the hot path, $O(1)$ verification per request.

#### 4. `argus/interception/replay.py`

- **Script Note:** Built as the third sequential check in Argus's interception pipeline — after `size_guard` validates payload boundaries and `parser` validates envelope structure, this component verifies that a request ID hasn't been seen before within the session's validity window. It sits at the third node of the Flowchart's **① UNIFIED INTERCEPTION LAYER**, receiving validated `ParseResults` from the parser node and feeding either a cleared request into the `schema_lock` node or a `REPLAY_DETECTED` terminal rejection back to the caller. A replayed request never reaches governance evaluation.
- **USP:** Sliding-window deduplication with cryptographic request-ID fingerprinting — detects replayed requests across rate-limit timing gaps without unbounded memory growth.

#### 5. `argus/interception/mcp_gateway.py`

- **Script Note:** Built as the orchestrating entry point for MCP protocol interception — it composes `size_guard`, `parser`, `replay`, and `schema_lock` into a single sequential validation pipeline that every MCP `tools/call` request must traverse before reaching the governance layer. It sits at the outermost node of the Flowchart's **① UNIFIED INTERCEPTION LAYER**, receiving raw bytes from the transport socket and feeding either a fully-validated `GovernedRequest` into the Policy Compiler (**②**) or a protocol-specific error response back to the calling agent.
- **USP:** Single-pass sequential composition of four independent guards — each rejection short-circuits immediately, so a malicious payload never pays the cost of downstream validation.

#### 6. `argus/interception/a2a_gateway.py`

- **Script Note:** Built as the A2A-specific interception path — it shares the same `size_guard` and `replay_guard` infrastructure as the MCP gateway but applies A2A-specific validation: agent identity verification, capability-level authorization checks, and message-content governance before any inter-agent message reaches the governance layer. It sits at the parallel entry node of the Flowchart's **① UNIFIED INTERCEPTION LAYER**, receiving A2A message bytes from the transport layer and feeding either a validated `A2ARequest` into the A2A Governance node (**④**) or a capability-specific rejection.
- **USP:** Capability-based inter-agent authorization at the protocol boundary — an agent's identity alone never grants message passage; explicit capability grants are required per message type.

---

### Layer 2: Policy Compilation

#### 7. `argus/policy/compiler.py`

- **Script Note:** Built to compile governance rules — RLS policies, PII masking directives, capability grants — into a deterministic sequence of AST transformations that the AST engine can apply without re-interpreting rule semantics at query time. It sits at the first node of the Flowchart's **② VERIFIED POLICY COMPILER** layer, receiving raw governance rules from the context graph and feeding either a compiled `PolicyArtifact` into the `proof_checker` node or a `COMPILATION_ERROR` rejection back to the caller.
- **USP:** Compiles governance rules into deterministic transformation sequences with built-in conflict detection — overlapping rules are caught at compile time, not discovered at query execution.

#### 8. `argus/policy/proof_checker.py`

- **Script Note:** Built to verify that a compiled `PolicyArtifact`'s transformations preserve query semantics within the Select-Project-Join fragment — the only SQL fragment where equivalence checking is decidable without a full SMT solver. It sits at the second node of the Flowchart's **② VERIFIED POLICY COMPILER** layer, receiving a compiled `PolicyArtifact` from the compiler node and feeding either a `VERIFIED` proof result into the AST Engine (**③**) or an `OUTSIDE_VERIFIABLE_FRAGMENT` rejection that terminates the pipeline.
- **USP:** Decidable semantic-preservation verification for the SPJ fragment — refuses out-of-fragment queries honestly rather than guessing, making the "verified" claim structurally bounded.

---

### Layer 3: AST Governance

#### 9. `argus/governance/ast_engine/sql_parser.py`

- **Script Note:** Built to parse SQL strings into structured AST representations using SQLGlot, with integrated guardrails that enforce token limits and parse timeouts before any AST construction begins. It sits at the first node of the Flowchart's **③ AST ENGINE** layer, receiving validated SQL strings from the interception layer and feeding either a parsed `ASTResult` into the rewriter node or a `PARSE_REJECTED` error.
- **USP:** Guard clauses enforce token limits and parse timeouts before SQLGlot allocation begins — a pathological query never reaches the parser's memory allocator at all.

#### 10. `argus/governance/ast_engine/rewriter.py`

- **Script Note:** Built to apply compiled policy transformations to parsed SQL ASTs — injecting RLS predicates, wrapping PII columns in masking functions, dropping restricted columns, and enforcing aggregate-only constraints. It sits at the second node of the Flowchart's **③ AST ENGINE** layer, receiving a parsed `ASTResult` from the `sql_parser` node and a compiled `PolicyArtifact` from the policy layer, and feeding either a rewritten `ASTResult` into the equivalence prover node or a `REWRITE_FAILED` error.
- **USP:** Applies compiled transformations in strict compiler-defined order without re-interpreting rule semantics — the rewriter executes policy, it never decides policy.

#### 11. `argus/governance/ast_engine/equivalence.py`

- **Script Note:** Built to verify that a rewritten SQL query preserves the semantic properties of the original within the Select-Project-Join fragment — checking projection set preservation, join graph preservation, and row-set containment properties that each transformation type must uphold. It sits at the third node of the Flowchart's **③ AST ENGINE** layer, receiving the original and rewritten AST metadata from the rewriter node and feeding either an `EQUIVALENT` proof result into the audit layer or a `NON_EQUIVALENT` rejection that terminates the pipeline before execution.
- **USP:** Checks structural equivalence via projection containment, join-graph isomorphism, and row-set inclusion — bounded to the SPJ fragment where these checks are decidable without full SMT.

---

### Layer 4: A2A Governance

#### 12. `argus/governance/a2a_governance/capability.py`

- **Script Note:** Built to enforce capability-based authorization for inter-agent messages — verifying that a source agent holds an active, unexpired capability grant from the target agent before any A2A message is admitted through the interception layer. It sits at the first node of the Flowchart's **④ A2A MESSAGE GOVERNANCE** layer, receiving validated A2A requests from the `a2a_gateway` node and feeding either a `CAPABILITY_VERIFIED` result into the content governance node or a `CAPABILITY_DENIED` rejection that terminates the pipeline.
- **USP:** Capability grants are cryptographically signed and time-bounded — an agent's identity alone never grants message passage; explicit signed grants are required per message type.

#### 13. `argus/governance/a2a_governance/content.py`

- **Script Note:** Built to enforce content-level governance on A2A message payloads — scanning for sensitive data patterns, restricted content types, and policy-violating structures before any inter-agent message passes through the governance plane. It sits at the second node of the Flowchart's **④ A2A MESSAGE GOVERNANCE** layer, receiving capability-verified A2A requests from the capability governor node and feeding either a `CONTENT_VERIFIED` result into the audit layer or a `CONTENT_VIOLATION` rejection that terminates the pipeline before any message content reaches downstream agents.
- **USP:** Pattern-based content scanning with configurable classification rules — detects PII, credentials, and restricted structures in A2A payloads without requiring full message decryption.

---

### Layer 5: Audit & Observability

#### 14. `argus/audit/decision_log.py`

- **Script Note:** Built to record every governance decision made by Argus in an append-only, cryptographically-verifiable log — each entry captures the full decision context including the source agent, target agent, capability checked, content classification, and the final verdict. It sits at the first node of the Flowchart's **⑤ SELF-AUDITING EXECUTION** layer, receiving governance decisions from all upstream nodes and feeding either a signed `DecisionRecord` into the `crypto_signer` node or a `LOG_WRITE_ERROR` rejection.
- **USP:** Append-only decision log with hash-chained integrity — every governance decision is recorded before it's executed, making retroactive audit structurally possible rather than optional.

#### 15. `argus/audit/crypto_signer.py`

- **Script Note:** Built to cryptographically sign every governance decision recorded in the decision log, creating an unforgeable audit trail that any external party can independently verify — each entry's signature incorporates the previous entry's signature, forming a hash chain where tampering with any single entry breaks the entire chain's verifiability. It sits at the second node of the Flowchart's **⑤ SELF-AUDITING EXECUTION** layer, receiving unsigned `DecisionRecords` from the `decision_log` node and feeding either a signed `SignedRecord` into the verifier node or a `SIGNING_ERROR` rejection.
- **USP:** HMAC-SHA256 chain signing with previous-entry incorporation — tampering with any single audit entry breaks the entire chain's verification, making retroactive manipulation detectable.

#### 16. `argus/audit/verifier.py`

- **Script Note:** Built to independently verify the integrity of the signed audit chain produced by the `crypto_signer` — checking that every entry's signature is valid, that the chain linkage is unbroken from genesis to head, and that no entry has been tampered with since signing. It sits at the third and final node of the Flowchart's **⑤ SELF-AUDITING EXECUTION** layer, receiving the signed chain from the `crypto_signer` node and feeding either a `CHAIN_VERIFIED` result back to the calling agent or a `CHAIN_TAMPERED` rejection that terminates the session.
- **USP:** Independent chain verification with per-entry signature re-computation — tampering with any single entry breaks the entire chain's verification, making retroactive manipulation structurally detectable.

#### 17. `argus/observability/observability.py`

- **Script Note:** Built as the consolidated observability layer for Argus — merging metrics and tracing modules into a single component. It sits cross-cutting across all six Flowchart layers, receiving instrumentation calls from every governance decision node and feeding either structured metrics into the audit layer's decision log or OTel spans into external tracing infrastructure. By the time a governance decision completes, this module has already recorded its latency, verdict, and source.
- **USP:** Consolidated metrics and tracing in one module with zero-allocation hot-path counters — observability never blocks the governance pipeline it instruments.

---

### Layer 6: Return-Path Security

#### 18. `argus/return_path/sanitizer.py`

- **Script Note:** Built to strip instruction-like syntax and potentially malicious content from database results before they are returned to the calling agent — preventing indirect prompt injection attacks where hidden instructions in text columns could manipulate the agent's subsequent behavior. It sits at the first node of the Flowchart's **⑥ RETURN-PATH SECURITY** layer, receiving raw result sets from the execution layer and feeding either sanitized results into the canary injector node or a `SANITIZATION_ERROR` rejection.
- **USP:** Pattern-based instruction stripping with configurable sensitivity levels — removes prompt-injection payloads from result text without requiring full semantic analysis of the content.

#### 19. `argus/return_path/canary.py`

- **Script Note:** Built to inject cryptographic canary tokens into result sets and verify their absence in subsequent agent tool calls — detecting indirect prompt injection attacks where a malicious payload hidden in database results causes the agent to exfiltrate data or execute unauthorized actions. It sits at the second and final node of the Flowchart's **⑥ RETURN-PATH SECURITY** layer, receiving sanitized results from the sanitizer node and feeding either canary-injected results back to the calling agent or a `CANARY_TRIGGERED` session termination.
- **USP:** Session-scoped cryptographic canaries with HMAC verification — a canary appearing in a subsequent tool call proves indirect injection occurred, triggering immediate session termination.

---

### Orchestration & Simulation

#### 20. `argus/main.py`

- **Script Note:** Built as the single entry point that orchestrates Argus's entire governance pipeline — initializing all six layers in dependency order, loading tool schemas into the boot-time hash lock, and exposing a CLI interface for both standalone operation and integration testing. It sits outside the Flowchart's numbered layers as the composition root, receiving configuration from the command line or environment and feeding initialized component instances into the interception layer's gateways. By the time this module completes initialization, every downstream component is ready to process requests.
- **USP:** Single composition root that initializes all six governance layers in strict dependency order — no component can be used before its prerequisites are ready.

#### 21. `simulation/agent_simulator.py`

- **Script Note:** Built as the MCP/A2A client that drives Argus for testing and demonstration — simulating agent tool calls, inter-agent messages, and attack scenarios against the governance plane. It sits outside Argus's own Flowchart as an external actor, receiving scenario definitions from JSON files and feeding raw JSON-RPC payloads into the interception layer's gateways. By the time a scenario completes, this simulator has recorded whether each payload was admitted or rejected, at which stage, and with what verdict.
- **USP:** Scenario-driven simulation with ground-truth recording — every payload's admission or rejection is captured for the security test suite to validate against.

#### 22. `simulation/demo.py`

- **Script Note:** Built as the end-to-end demonstration runner that drives the entire Argus governance pipeline — loading scenario definitions from JSON files, initializing all six governance layers via the composition root, and feeding each scenario's payload through the appropriate gateway while recording admission and rejection verdicts at every stage. It sits outside the Flowchart's numbered layers as the external driver, receiving scenario definitions from the `scenarios/` directory and feeding raw payloads into the interception layer's gateways.
- **USP:** Scenario-driven pipeline exercise with per-stage verdict recording — every payload's path through all six layers is captured for the security test suite to validate against.
