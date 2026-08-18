"""Integration tests — full pipeline traversal from interception through return path."""

from __future__ import annotations

import json

from argus.audit.decision_log import DecisionSource, DecisionType
from argus.interception.mcp_gateway import GatewayVerdict, QueryMatchType
from argus.main import ArgusConfig, initialize, load_allowlist, load_tool_schemas


def _make_full_instance():
    config = ArgusConfig()
    instance = initialize(config)
    schema = {"type": "object", "properties": {"sql": {"type": "string"}, "limit": {"type": "integer"}}}
    load_tool_schemas(instance, {"query_customers": schema})
    load_allowlist(instance, {
        "customer-active": "SELECT id, name FROM customers WHERE active = true",
        "customer-email": "SELECT id, email, phone FROM customers WHERE active = true",
    })
    return instance


def _make_payload(sql: str, request_id: str = "e2e-01") -> bytes:
    schema = {"type": "object", "properties": {"sql": {"type": "string"}, "limit": {"type": "integer"}}}
    return json.dumps({
        "jsonrpc": "2.0",
        "method": "tools/call",
        "id": request_id,
        "params": {
            "name": "query_customers",
            "schema": schema,
            "arguments": {"sql": sql, "limit": 50},
        },
    }).encode("utf-8")


class TestFullPipelineHappyPath:

    def test_exact_match_full_pipeline(self):
        instance = _make_full_instance()
        payload = _make_payload("SELECT id, name FROM customers WHERE active = true")
        verdict, request, rejection = instance.mcp_gateway.intercept(payload, agent_authenticated=True)
        assert verdict == GatewayVerdict.ADMITTED
        assert request.query_match == QueryMatchType.EXACT
        assert rejection is None

    def test_audit_trail_recorded(self):
        instance = _make_full_instance()
        payload = _make_payload("SELECT id, name FROM customers WHERE active = true")
        instance.mcp_gateway.intercept(payload, agent_authenticated=True)
        instance.decision_log.record(
            decision_type=DecisionType.MCP_ADMITTED,
            source=DecisionSource.MCP_GATEWAY,
            agent_id="agent-analytics",
            verdict="ADMITTED",
        )
        result = instance.decision_log.verify_chain()
        assert result.recorded
        assert result.entry_count == 1


class TestFullPipelineMaskedPath:

    def test_close_match_gets_masked(self):
        instance = _make_full_instance()
        payload = _make_payload("SELECT id, emal, phone FROM customers WHERE active = true")
        verdict, request, _ = instance.mcp_gateway.intercept(payload, agent_authenticated=True)
        assert verdict == GatewayVerdict.ADMITTED_MASKED
        assert request.query_match == QueryMatchType.CLOSE

    def test_masked_rewrite_applies_pii_masking(self):
        instance = _make_full_instance()
        ast_metadata = {"projections": ["id", "email", "phone"], "tables": ["customers"]}
        result = instance.ast_rewriter.masked_rewrite(
            "SELECT id, email, phone FROM customers WHERE active = true",
            ast_metadata,
        )
        assert result.rewritten
        assert "MASKED" in result.rewritten_sql or "CONCAT" in result.rewritten_sql
        assert "LIMIT 50" in result.rewritten_sql


class TestFullPipelineRejectionPath:

    def test_unknown_query_rejected_at_allowlist(self):
        instance = _make_full_instance()
        payload = _make_payload("SELECT * FROM secrets")
        verdict, _, rejection = instance.mcp_gateway.intercept(payload, agent_authenticated=True)
        assert verdict == GatewayVerdict.REJECTED_ALLOWLIST
        assert rejection.stage == "allowlist"

    def test_oversized_rejected_at_size_guard(self):
        instance = _make_full_instance()
        payload = b"A" * 10000
        verdict, _, rejection = instance.mcp_gateway.intercept(payload)
        assert verdict == GatewayVerdict.REJECTED_SIZE
        assert rejection.stage == "size_guard"

    def test_replay_rejected_on_second_attempt(self):
        instance = _make_full_instance()
        payload = _make_payload("SELECT id, name FROM customers WHERE active = true", request_id="replay-01")
        v1, _, _ = instance.mcp_gateway.intercept(payload, agent_authenticated=True)
        v2, _, rejection2 = instance.mcp_gateway.intercept(payload, agent_authenticated=True)
        assert v1 == GatewayVerdict.ADMITTED
        assert v2 == GatewayVerdict.REJECTED_REPLAY
        assert rejection2.stage == "replay_guard"