# Argus

I built Argus as a zero-trust governance plane for Model Context Protocol (MCP) and Agent-to-Agent (A2A) tool calls. It sits between AI agents and the tools they invoke, enforcing strict security, schema, and policy boundaries before any request reaches the execution layer.

## The Security Model: Whitelist with Graduated Response

I chose to reject the traditional "blacklist" approach to API security (detecting known attack patterns) because enumeration is inherently incomplete. Instead, I built a **whitelist-with-graduated-response** model:

1. **Default-Deny:** Every SQL query and tool invocation is rejected unless it exactly matches a boot-time approved allowlist.
2. **Graduated Response:** If an authenticated, verified agent makes a minor structural mistake (e.g., a typo in a column name), Argus doesn't hard-reject them. Instead, it returns **masked data** — PII is obfuscated via deterministic hashing and row counts are bounded. The agent gets structurally valid data without ever touching raw sensitive values.
3. **Zero-Trust Perimeter:** Unauthenticated agents, unregistered identities, and unapproved capabilities are dropped at the raw-byte or envelope-parsing stage, long before they reach the governance engine.

## Architecture

Argus processes requests through a six-layer pipeline:

1. **Interception:** Raw byte size limits, JSON-RPC envelope validation, replay detection, and schema-lock (rug-pull detection).
2. **Policy Compilation:** Governance rules (RLS, PII masking, column drops) are compiled into a deterministic, conflict-checked transformation artifact.
3. **AST Governance:** SQL is parsed, and the structural equivalence checker verifies that policy rewrites preserve the query's structural intent within the SPJ (Select-Project-Join) fragment.
4. **A2A Governance:** Capability grants (with TTLs and revocation) and content scanning (PII/credential detection) for inter-agent messages.
5. **Audit:** Every decision is cryptographically signed (HMAC-SHA256) and chained, creating a tamper-evident audit trail under symmetric key assumptions.
6. **Return-Path Security:** Result sanitization strips indirect injection patterns, and canary tokens are injected to detect data exfiltration.

## Quick Start

```bash
# Install in editable mode with dev dependencies
pip install -e ".[dev]"

# Run the full test suite (122 tests)
pytest tests/ -v

# Run the end-to-end demonstration scenarios (60 steps)
argus-demo

# Run the CLI gateways directly
echo '{"jsonrpc":"2.0","method":"ping","id":"1","params":{}}' | python -m argus.interception.mcp_gateway
```
