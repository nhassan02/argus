"""Tests for argus.audit — decision log, crypto signer, and verifier."""

from __future__ import annotations

import pytest

from argus.audit.crypto_signer import CryptoSigner
from argus.audit.decision_log import DecisionLog, DecisionSource, DecisionType
from argus.audit.verifier import AuditVerifier


class TestDecisionLog:

    def test_record_decision(self):
        log = DecisionLog()
        result = log.record(
            decision_type=DecisionType.MCP_ADMITTED,
            source=DecisionSource.MCP_GATEWAY,
            agent_id="agent-analytics",
            verdict="ADMITTED",
        )
        assert result.recorded
        assert result.entry is not None
        assert result.entry_count == 1

    def test_record_masked_decision(self):
        log = DecisionLog()
        result = log.record(
            decision_type=DecisionType.MCP_ADMITTED_MASKED,
            source=DecisionSource.MCP_GATEWAY,
            agent_id="agent-analytics",
            verdict="ADMITTED_MASKED",
        )
        assert result.recorded

    def test_record_allowlist_rejection(self):
        log = DecisionLog()
        result = log.record(
            decision_type=DecisionType.MCP_REJECTED_ALLOWLIST,
            source=DecisionSource.MCP_GATEWAY,
            agent_id="agent-unknown",
            verdict="REJECTED_ALLOWLIST",
        )
        assert result.recorded

    def test_chain_integrity(self):
        log = DecisionLog()
        for i in range(5):
            log.record(
                decision_type=DecisionType.MCP_ADMITTED,
                source=DecisionSource.MCP_GATEWAY,
                agent_id=f"agent-{i}",
                verdict="ADMITTED",
            )
        result = log.verify_chain()
        assert result.recorded
        assert result.entry_count == 5

    def test_query_by_decision_type(self):
        log = DecisionLog()
        log.record(decision_type=DecisionType.MCP_ADMITTED, source=DecisionSource.MCP_GATEWAY, verdict="ADMITTED")
        log.record(decision_type=DecisionType.MCP_ADMITTED_MASKED, source=DecisionSource.MCP_GATEWAY, verdict="ADMITTED_MASKED")
        results = log.query(decision_type=DecisionType.MCP_ADMITTED)
        assert len(results) == 1

    def test_export(self):
        log = DecisionLog()
        log.record(decision_type=DecisionType.MCP_ADMITTED, source=DecisionSource.MCP_GATEWAY, verdict="ADMITTED")
        exported = log.export()
        assert len(exported) == 1
        assert exported[0]["decision_type"] == "MCP_ADMITTED"


class TestCryptoSigner:

    def test_sign_entry(self):
        signer = CryptoSigner()
        result = signer.sign({
            "entry_id": "e1",
            "timestamp": 1000.0,
            "decision_type": "MCP_ADMITTED",
            "source": "MCP_GATEWAY",
            "verdict": "ADMITTED",
        })
        assert result.signed
        assert result.record is not None
        assert result.record.signature != ""

    def test_chain_linkage(self):
        signer = CryptoSigner()
        r1 = signer.sign({"entry_id": "e1", "timestamp": 1.0, "decision_type": "A", "source": "S", "verdict": "V"})
        r2 = signer.sign({"entry_id": "e2", "timestamp": 2.0, "decision_type": "B", "source": "S", "verdict": "V"})
        assert r2.record.prev_signature == r1.record.signature

    def test_verify_chain(self):
        signer = CryptoSigner()
        signer.sign({"entry_id": "e1", "timestamp": 1.0, "decision_type": "A", "source": "S", "verdict": "V"})
        signer.sign({"entry_id": "e2", "timestamp": 2.0, "decision_type": "B", "source": "S", "verdict": "V"})
        result = signer.verify_chain()
        assert result.signed

    def test_short_key_raises(self):
        with pytest.raises(ValueError, match="at least 16"):
            CryptoSigner(secret_key="short")


class TestAuditVerifier:

    def test_verify_valid_chain(self):
        signer = CryptoSigner(secret_key="test-key-000000000000")
        signer.sign({"entry_id": "e1", "timestamp": 1.0, "decision_type": "A", "source": "S", "verdict": "V"})
        signer.sign({"entry_id": "e2", "timestamp": 2.0, "decision_type": "B", "source": "S", "verdict": "V"})
        chain = signer.export_chain()

        verifier = AuditVerifier(secret_key="test-key-000000000000")
        result = verifier.verify_chain(chain)
        assert result.verified
        assert result.entries_checked == 2

    def test_tampered_chain_detected(self):
        signer = CryptoSigner(secret_key="test-key-000000000000")
        signer.sign({"entry_id": "e1", "timestamp": 1.0, "decision_type": "A", "source": "S", "verdict": "V"})
        signer.sign({"entry_id": "e2", "timestamp": 2.0, "decision_type": "B", "source": "S", "verdict": "V"})
        chain = signer.export_chain()
        chain[0]["verdict"] = "TAMPERED"

        verifier = AuditVerifier(secret_key="test-key-000000000000")
        result = verifier.verify_chain(chain)
        assert not result.verified

    def test_empty_chain_valid(self):
        verifier = AuditVerifier()
        result = verifier.verify_chain([])
        assert result.verified
        assert result.entries_checked == 0