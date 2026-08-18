"""Tests for argus.interception.a2a_gateway — A2A message interception with
capability-based authorization and content governance."""

from __future__ import annotations

import json
import time

import pytest

from argus.governance.a2a_governance.capability import CapabilityGovernor, CapabilityScope
from argus.interception.a2a_gateway import A2AGateway, A2AVerdict


def _make_a2a_payload(method: str, params: dict, request_id: str = "a2a-01") -> bytes:
    return json.dumps({
        "jsonrpc": "2.0",
        "method": method,
        "id": request_id,
        "params": params,
    }).encode("utf-8")


def _make_configured_gateway() -> A2AGateway:
    gw = A2AGateway()
    gw.register_agent("agent-alpha", "alpha-key-000000000000000000")
    gw.register_agent("agent-beta", "beta-key-0000000000000000000")
    gw.grant_capability("agent-beta", "agent-alpha", "read_metrics")
    return gw


class TestA2AGatewayHappyPath:

    def test_valid_message_with_grant(self):
        gw = _make_configured_gateway()
        payload = _make_a2a_payload("a2a/message", {
            "source_agent": "agent-alpha",
            "target_agent": "agent-beta",
            "capability": "read_metrics",
            "message": "SELECT latency FROM metrics",
        })
        verdict, request, rejection = gw.intercept(payload)
        assert verdict == A2AVerdict.ADMITTED
        assert request is not None

    def test_multiple_valid_messages(self):
        gw = _make_configured_gateway()
        for i in range(3):
            payload = _make_a2a_payload("a2a/message", {
                "source_agent": "agent-alpha",
                "target_agent": "agent-beta",
                "capability": "read_metrics",
                "message": f"SELECT col{i} FROM metrics",
            }, request_id=f"msg-{i}")
            verdict, _, _ = gw.intercept(payload)
            assert verdict == A2AVerdict.ADMITTED

    def test_message_without_capability_field_admitted(self):
        """A2A messages without a capability field pass capability check (no cap required)."""
        gw = _make_configured_gateway()
        # FIX 10: Changed from "a2a/ping" to "a2a/message" to pass strict protocol parsing
        payload = _make_a2a_payload("a2a/message", {
            "source_agent": "agent-alpha",
            "target_agent": "agent-beta",
        })
        verdict, _, _ = gw.intercept(payload)
        assert verdict == A2AVerdict.ADMITTED


class TestA2AGatewayCapabilityRejections:

    def test_no_grant_rejected(self):
        gw = _make_configured_gateway()
        payload = _make_a2a_payload("a2a/message", {
            "source_agent": "agent-alpha",
            "target_agent": "agent-beta",
            "capability": "admin_purge",
            "message": "DELETE FROM audit_log",
        })
        verdict, _, rejection = gw.intercept(payload)
        assert verdict == A2AVerdict.REJECTED_CAPABILITY
        assert rejection.stage == "capability"

    def test_expired_grant_rejected(self):
        gw = A2AGateway()
        gw.register_agent("agent-alpha", "alpha-key-000000000000000000")
        gw.register_agent("agent-beta", "beta-key-0000000000000000000")
        gw.grant_capability(
            "agent-beta", "agent-alpha", "read_metrics",
            CapabilityScope.READ, ttl_seconds=0.001,
        )
        time.sleep(0.01)
        payload = _make_a2a_payload("a2a/message", {
            "source_agent": "agent-alpha",
            "target_agent": "agent-beta",
            "capability": "read_metrics",
            "message": "SELECT 1",
        })
        verdict, _, rejection = gw.intercept(payload)
        assert verdict == A2AVerdict.REJECTED_CAPABILITY

    def test_revoked_grant_rejected(self):
        gov = CapabilityGovernor()
        gov.register_agent("agent-alpha", "alpha-key")
        gov.register_agent("agent-beta", "beta-key")
        grant = gov.grant_capability(
            "agent-beta", "agent-alpha", "read_metrics", CapabilityScope.READ
        )
        assert gov.revoke_grant(grant.grant_id) is True
        result = gov.check_capability("agent-alpha", "agent-beta", "read_metrics")
        assert result.verdict.name == "DENIED_REVOKED"


class TestA2AGatewayIdentityRejections:

    def test_unregistered_source_rejected(self):
        gw = _make_configured_gateway()
        payload = _make_a2a_payload("a2a/message", {
            "source_agent": "agent-phantom",
            "target_agent": "agent-beta",
            "capability": "read_metrics",
            "message": "SELECT 1",
        })
        verdict, _, rejection = gw.intercept(payload)
        assert verdict == A2AVerdict.REJECTED_IDENTITY
        assert rejection.stage == "identity"

    def test_unregistered_target_rejected(self):
        gw = _make_configured_gateway()
        payload = _make_a2a_payload("a2a/message", {
            "source_agent": "agent-alpha",
            "target_agent": "agent-phantom",
            "capability": "read_metrics",
            "message": "SELECT 1",
        })
        verdict, _, rejection = gw.intercept(payload)
        assert verdict == A2AVerdict.REJECTED_IDENTITY


class TestA2AGatewayContentRejections:

    @pytest.mark.parametrize("payload_data,expected_pattern", [
        ("Contact john.doe@example.com for details", "pii"),
        ("Customer SSN: 123-45-6789", "pii"),
        ("api_key=mock_key_aBcDeFgHiJkLmNoPqRsTuVwXyZ12345", "cred"),
        ("password=SuperSecretP@ssw0rd123", "cred"),
    ])
    def test_sensitive_content_rejected(self, payload_data: str, expected_pattern: str):
        gw = _make_configured_gateway()
        gw.grant_capability("agent-beta", "agent-alpha", "send_data")
        payload = _make_a2a_payload("a2a/message", {
            "source_agent": "agent-alpha",
            "target_agent": "agent-beta",
            "capability": "send_data",
            "data": payload_data,
        })
        verdict, _, rejection = gw.intercept(payload)
        assert verdict == A2AVerdict.REJECTED_CONTENT
        assert rejection.stage == "content"

    def test_clean_content_admitted(self):
        gw = _make_configured_gateway()
        gw.grant_capability("agent-beta", "agent-alpha", "send_data")
        payload = _make_a2a_payload("a2a/message", {
            "source_agent": "agent-alpha",
            "target_agent": "agent-beta",
            "capability": "send_data",
            "data": "Aggregate count: 142 records processed successfully",
        })
        verdict, _, _ = gw.intercept(payload)
        assert verdict == A2AVerdict.ADMITTED


class TestA2AGatewayProtocolRejection:

    def test_mcp_method_rejected_by_a2a_gateway(self):
        gw = _make_configured_gateway()
        payload = _make_a2a_payload("tools/call", {
            "source_agent": "agent-alpha",
            "target_agent": "agent-beta",
            "name": "query_db",
        })
        verdict, _, rejection = gw.intercept(payload)
        assert verdict == A2AVerdict.REJECTED_PROTOCOL
        assert rejection.stage == "protocol_check"


class TestA2AGatewaySizeRejection:

    def test_oversized_payload_rejected(self):
        gw = A2AGateway(byte_limit=64)
        payload = b"A" * 128
        verdict, _, rejection = gw.intercept(payload)
        assert verdict == A2AVerdict.REJECTED_SIZE
        assert rejection.stage == "size_guard"


class TestA2AGatewayReplay:

    def test_duplicate_request_id_rejected(self):
        gw = _make_configured_gateway()
        payload = _make_a2a_payload("a2a/message", {
            "source_agent": "agent-alpha",
            "target_agent": "agent-beta",
            "capability": "read_metrics",
            "message": "SELECT 1",
        }, request_id="dup-a2a-01")
        v1, _, _ = gw.intercept(payload)
        v2, _, rejection2 = gw.intercept(payload)
        assert v1 == A2AVerdict.ADMITTED
        assert v2 == A2AVerdict.REJECTED_REPLAY
        assert rejection2.stage == "replay_guard"


class TestA2AGatewayStats:

    def test_stats_counts(self):
        gw = _make_configured_gateway()
        gw.intercept(_make_a2a_payload("a2a/message", {
            "source_agent": "agent-alpha",
            "target_agent": "agent-beta",
            "capability": "read_metrics",
            "message": "SELECT 1",
        }))
        gw.intercept(_make_a2a_payload("a2a/message", {
            "source_agent": "agent-phantom",
            "target_agent": "agent-beta",
            "capability": "read_metrics",
            "message": "SELECT 1",
        }, request_id="a2a-02"))
        s = gw.stats()
        assert s["admitted"] == 1
        assert s["rejected"] == 1

    def test_stats_include_subcomponent_stats(self):
        gw = _make_configured_gateway()
        s = gw.stats()
        assert "size_guard" in s
        assert "parser" in s
        assert "replay_guard" in s
        assert "capability_governor" in s
        assert "content_governor" in s