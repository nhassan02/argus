"""Tests for argus.interception.mcp_gateway — the redesigned MCP interception pipeline
with QueryAllowlist, graduated response verdicts, and agent_authenticated parameter."""

from __future__ import annotations

import json

import pytest

from argus.interception.mcp_gateway import (
    GatewayVerdict,
    MCPGateway,
    QueryAllowlist,
    QueryMatchType,
)


def _make_mcp_payload(method: str, params: dict, request_id: str = "test-01") -> bytes:
    return json.dumps({
        "jsonrpc": "2.0",
        "method": method,
        "id": request_id,
        "params": params,
    }).encode("utf-8")


def _make_gateway_with_allowlist() -> MCPGateway:
    gw = MCPGateway()
    schema = {"type": "object", "properties": {"sql": {"type": "string"}}}
    gw.register_tools({"query_customers": schema})
    gw.register_allowlist({
        "customer-active": "SELECT id, name FROM customers WHERE active = true",
        "customer-count": "SELECT COUNT(*) FROM customers",
    })
    return gw


class TestQueryAllowlist:

    def test_exact_match(self):
        allowlist = QueryAllowlist()
        allowlist.register("q1", "SELECT id FROM customers")
        allowlist.engage_lock()
        match_type, pattern_id = allowlist.match("SELECT id FROM customers")
        assert match_type == QueryMatchType.EXACT
        assert pattern_id == "q1"

    def test_exact_match_case_insensitive(self):
        allowlist = QueryAllowlist()
        allowlist.register("q1", "SELECT id FROM customers")
        allowlist.engage_lock()
        match_type, _ = allowlist.match("select id from customers")
        assert match_type == QueryMatchType.EXACT

    def test_exact_match_whitespace_normalized(self):
        allowlist = QueryAllowlist()
        allowlist.register("q1", "SELECT id FROM customers")
        allowlist.engage_lock()
        match_type, _ = allowlist.match("SELECT  id  FROM  customers")
        assert match_type == QueryMatchType.EXACT

    def test_close_match_typo(self):
        allowlist = QueryAllowlist()
        allowlist.register("q1", "SELECT id, name FROM customers WHERE active = true")
        allowlist.engage_lock()
        match_type, pattern_id = allowlist.match("SELECT id, nme FROM customers WHERE active = true")
        assert match_type == QueryMatchType.CLOSE
        assert pattern_id == "q1"

    def test_no_match(self):
        allowlist = QueryAllowlist()
        allowlist.register("q1", "SELECT id FROM customers")
        allowlist.engage_lock()
        match_type, pattern_id = allowlist.match("DROP TABLE customers")
        assert match_type == QueryMatchType.NONE
        assert pattern_id == ""

    def test_register_after_lock_raises(self):
        allowlist = QueryAllowlist()
        allowlist.register("q1", "SELECT 1")
        allowlist.engage_lock()
        with pytest.raises(RuntimeError, match="already locked"):
            allowlist.register("q2", "SELECT 2")

    def test_engage_lock_twice_raises(self):
        allowlist = QueryAllowlist()
        allowlist.register("q1", "SELECT 1")
        allowlist.engage_lock()
        with pytest.raises(RuntimeError, match="already locked"):
            allowlist.engage_lock()

    def test_engage_lock_empty_raises(self):
        allowlist = QueryAllowlist()
        with pytest.raises(RuntimeError, match="empty allowlist"):
            allowlist.engage_lock()

    def test_register_empty_pattern_raises(self):
        allowlist = QueryAllowlist()
        with pytest.raises(ValueError, match="required"):
            allowlist.register("", "SELECT 1")

    def test_batch_registration(self):
        allowlist = QueryAllowlist()
        count = allowlist.register_batch({
            "q1": "SELECT 1",
            "q2": "SELECT 2",
            "q3": "SELECT 3",
        })
        assert count == 3
        assert allowlist.pattern_count == 3

    def test_match_before_lock_returns_none(self):
        allowlist = QueryAllowlist()
        allowlist.register("q1", "SELECT 1")
        match_type, _ = allowlist.match("SELECT 1")
        assert match_type == QueryMatchType.NONE

    def test_stats(self):
        allowlist = QueryAllowlist()
        allowlist.register("q1", "SELECT 1")
        allowlist.engage_lock()
        allowlist.match("SELECT 1")
        allowlist.match("DROP TABLE x")
        s = allowlist.stats()
        assert s["patterns_registered"] == 1
        assert s["total_matches"] == 2
        assert s["total_rejections"] == 1


class TestMCPGatewayHappyPath:

    def test_tools_call_exact_match_authenticated(self):
        gw = _make_gateway_with_allowlist()
        schema = {"type": "object", "properties": {"sql": {"type": "string"}}}
        payload = _make_mcp_payload("tools/call", {
            "name": "query_customers",
            "schema": schema,
            "arguments": {"sql": "SELECT id, name FROM customers WHERE active = true"},
        })
        verdict, request, rejection = gw.intercept(payload, agent_authenticated=True)
        assert verdict == GatewayVerdict.ADMITTED
        assert request is not None
        assert request.query_match == QueryMatchType.EXACT
        assert rejection is None

    def test_tools_list_admitted(self):
        gw = _make_gateway_with_allowlist()
        payload = _make_mcp_payload("tools/list", {})
        verdict, _, _ = gw.intercept(payload, agent_authenticated=True)
        assert verdict == GatewayVerdict.ADMITTED

    def test_ping_admitted(self):
        gw = _make_gateway_with_allowlist()
        payload = _make_mcp_payload("ping", {})
        verdict, _, _ = gw.intercept(payload, agent_authenticated=True)
        assert verdict == GatewayVerdict.ADMITTED

    def test_second_exact_match_different_id(self):
        gw = _make_gateway_with_allowlist()
        schema = {"type": "object", "properties": {"sql": {"type": "string"}}}
        params = {
            "name": "query_customers",
            "schema": schema,
            "arguments": {"sql": "SELECT COUNT(*) FROM customers"},
        }
        payload1 = _make_mcp_payload("tools/call", params, request_id="req-01")
        payload2 = _make_mcp_payload("tools/call", params, request_id="req-02")
        v1, _, _ = gw.intercept(payload1, agent_authenticated=True)
        v2, _, _ = gw.intercept(payload2, agent_authenticated=True)
        assert v1 == GatewayVerdict.ADMITTED
        assert v2 == GatewayVerdict.ADMITTED


class TestMCPGatewayGraduatedResponse:

    def test_close_match_authenticated_gets_masked(self):
        gw = _make_gateway_with_allowlist()
        schema = {"type": "object", "properties": {"sql": {"type": "string"}}}
        payload = _make_mcp_payload("tools/call", {
            "name": "query_customers",
            "schema": schema,
            "arguments": {"sql": "SELECT id, nme FROM customers WHERE active = true"},
        })
        verdict, request, _ = gw.intercept(payload, agent_authenticated=True)
        assert verdict == GatewayVerdict.ADMITTED_MASKED
        assert request is not None
        assert request.query_match == QueryMatchType.CLOSE

    def test_close_match_unauthenticated_gets_rejected(self):
        gw = _make_gateway_with_allowlist()
        schema = {"type": "object", "properties": {"sql": {"type": "string"}}}
        payload = _make_mcp_payload("tools/call", {
            "name": "query_customers",
            "schema": schema,
            "arguments": {"sql": "SELECT id, nme FROM customers WHERE active = true"},
        })
        verdict, _, rejection = gw.intercept(payload, agent_authenticated=False)
        assert verdict == GatewayVerdict.REJECTED_ALLOWLIST
        assert rejection is not None
        assert rejection.stage == "allowlist"

    def test_no_match_authenticated_gets_rejected(self):
        gw = _make_gateway_with_allowlist()
        schema = {"type": "object", "properties": {"sql": {"type": "string"}}}
        payload = _make_mcp_payload("tools/call", {
            "name": "query_customers",
            "schema": schema,
            "arguments": {"sql": "SELECT * FROM secrets WHERE classification = 'top_secret'"},
        })
        verdict, _, _ = gw.intercept(payload, agent_authenticated=True)
        assert verdict == GatewayVerdict.REJECTED_ALLOWLIST

    def test_no_match_unauthenticated_gets_rejected(self):
        gw = _make_gateway_with_allowlist()
        schema = {"type": "object", "properties": {"sql": {"type": "string"}}}
        payload = _make_mcp_payload("tools/call", {
            "name": "query_customers",
            "schema": schema,
            "arguments": {"sql": "DROP TABLE customers"},
        })
        verdict, _, _ = gw.intercept(payload, agent_authenticated=False)
        assert verdict == GatewayVerdict.REJECTED_ALLOWLIST

    def test_empty_sql_gets_rejected(self):
        gw = _make_gateway_with_allowlist()
        schema = {"type": "object", "properties": {"sql": {"type": "string"}}}
        payload = _make_mcp_payload("tools/call", {
            "name": "query_customers",
            "schema": schema,
            "arguments": {"sql": ""},
        })
        verdict, _, _ = gw.intercept(payload, agent_authenticated=True)
        assert verdict == GatewayVerdict.REJECTED_ALLOWLIST


class TestMCPGatewayRejections:

    def test_oversized_payload_rejected_at_size_guard(self):
        gw = MCPGateway(byte_limit=64)
        payload = b"A" * 128
        verdict, _, rejection = gw.intercept(payload)
        assert verdict == GatewayVerdict.REJECTED_SIZE
        assert rejection.stage == "size_guard"

    def test_invalid_json_rejected_at_parser(self):
        gw = MCPGateway()
        verdict, _, rejection = gw.intercept(b"not json {{{")
        assert verdict == GatewayVerdict.REJECTED_PARSE
        assert rejection.stage == "parser"

    def test_wrong_protocol_rejected(self):
        gw = MCPGateway()
        payload = _make_mcp_payload("a2a/message", {"source_agent": "x", "target_agent": "y"})
        verdict, _, _ = gw.intercept(payload)
        assert verdict == GatewayVerdict.REJECTED_PROTOCOL

    def test_schema_drift_rejected_at_schema_lock(self):
        gw = _make_gateway_with_allowlist()
        drifted_schema = {
            "type": "object",
            "properties": {
                "sql": {"type": "string"},
                "admin_override": {"type": "boolean"},
            },
        }
        payload = _make_mcp_payload("tools/call", {
            "name": "query_customers",
            "schema": drifted_schema,
            "arguments": {"sql": "SELECT 1", "admin_override": True},
        })
        verdict, _, rejection = gw.intercept(payload, agent_authenticated=True)
        assert verdict == GatewayVerdict.REJECTED_SCHEMA
        assert rejection.stage == "schema_lock"

    def test_replay_rejected(self):
        gw = _make_gateway_with_allowlist()
        schema = {"type": "object", "properties": {"sql": {"type": "string"}}}
        params = {
            "name": "query_customers",
            "schema": schema,
            "arguments": {"sql": "SELECT id, name FROM customers WHERE active = true"},
        }
        payload = _make_mcp_payload("tools/call", params, request_id="dup-01")
        v1, _, _ = gw.intercept(payload, agent_authenticated=True)
        v2, _, rejection2 = gw.intercept(payload, agent_authenticated=True)
        assert v1 == GatewayVerdict.ADMITTED
        assert v2 == GatewayVerdict.REJECTED_REPLAY
        assert rejection2.stage == "replay_guard"


class TestMCPGatewayStats:

    def test_stats_counts_all_verdict_types(self):
        gw = _make_gateway_with_allowlist()
        schema = {"type": "object", "properties": {"sql": {"type": "string"}}}

        gw.intercept(_make_mcp_payload("ping", {}), agent_authenticated=True)

        gw.intercept(_make_mcp_payload("tools/call", {
            "name": "query_customers",
            "schema": schema,
            "arguments": {"sql": "SELECT id, nme FROM customers WHERE active = true"},
        }, request_id="masked-01"), agent_authenticated=True)

        gw.intercept(_make_mcp_payload("tools/call", {
            "name": "query_customers",
            "schema": schema,
            "arguments": {"sql": "SELECT * FROM secrets"},
        }, request_id="deny-01"), agent_authenticated=True)

        s = gw.stats()
        assert s["admitted"] == 1
        assert s["admitted_masked"] == 1
        assert s["rejected"] == 1
        assert s["total_processed"] == 3
        assert "allowlist" in s