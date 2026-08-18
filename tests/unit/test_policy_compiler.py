"""Tests for argus.policy.compiler — governance rule compilation with conflict detection."""

from __future__ import annotations

import pytest

from argus.policy.compiler import CompileVerdict, PolicyCompiler


class TestPolicyCompilerHappyPath:

    def test_single_rule_compiles(self):
        compiler = PolicyCompiler()
        compiler.add_rule({
            "rule_id": "rls-tenant",
            "action": "RLS_INJECT",
            "target_table": "customers",
            "target_columns": [],
            "condition": "tenant_id = 'analytics'",
            "priority": 1,
        })
        result = compiler.compile()
        assert result.compiled
        assert result.artifact is not None
        assert result.artifact.rule_count == 1

    def test_multiple_rules_compile_in_priority_order(self):
        compiler = PolicyCompiler()
        compiler.add_rules_batch([
            {"rule_id": "r1", "action": "PII_MASK", "target_table": "customers", "target_columns": ["email"], "priority": 1},
            {"rule_id": "r2", "action": "RLS_INJECT", "target_table": "customers", "target_columns": [], "condition": "active = true", "priority": 2},
        ])
        result = compiler.compile()
        assert result.compiled
        assert result.artifact.rule_count == 2
        # FIX 12: Priority 1 is higher (executed first) than Priority 2, so r1 is at index 0
        assert result.artifact.transformations[0].source_rule_id == "r1"

    def test_artifact_hash_deterministic(self):
        compiler1 = PolicyCompiler()
        compiler1.add_rule({"rule_id": "r1", "action": "PII_MASK", "target_table": "t", "target_columns": ["c"], "priority": 1})
        result1 = compiler1.compile()

        compiler2 = PolicyCompiler()
        compiler2.add_rule({"rule_id": "r1", "action": "PII_MASK", "target_table": "t", "target_columns": ["c"], "priority": 1})
        result2 = compiler2.compile()

        assert result1.artifact.artifact_hash == result2.artifact.artifact_hash


class TestPolicyCompilerConflicts:

    def test_contradictory_rules_detected(self):
        compiler = PolicyCompiler()
        compiler.add_rules_batch([
            {"rule_id": "mask-email", "action": "PII_MASK", "target_table": "customers", "target_columns": ["email"], "priority": 1},
            {"rule_id": "drop-email", "action": "COLUMN_DROP", "target_table": "customers", "target_columns": ["email"], "priority": 2},
        ])
        result = compiler.compile()
        assert result.verdict == CompileVerdict.CONFLICT_DETECTED
        assert len(result.conflicts) > 0

    def test_empty_ruleset_rejected(self):
        compiler = PolicyCompiler()
        result = compiler.compile()
        assert result.verdict == CompileVerdict.EMPTY_RULESET


class TestPolicyCompilerBoundary:

    def test_add_rule_after_compile_raises(self):
        compiler = PolicyCompiler()
        compiler.add_rule({"rule_id": "r1", "action": "PII_MASK", "target_table": "t", "target_columns": ["c"], "priority": 1})
        compiler.compile()
        with pytest.raises(RuntimeError, match="already compiled"):
            compiler.add_rule({"rule_id": "r2", "action": "RLS_INJECT", "target_table": "t", "target_columns": [], "priority": 1})

    def test_export_artifact(self):
        compiler = PolicyCompiler()
        compiler.add_rule({"rule_id": "r1", "action": "PII_MASK", "target_table": "t", "target_columns": ["c"], "priority": 1})
        compiler.compile()
        exported = compiler.export_artifact()
        assert "hash" in exported
        assert "transformations" in exported
        assert len(exported["transformations"]) == 1