"""Tests for argus.interception.schema_lock — boot-time hash table for rug-pull detection."""

from __future__ import annotations

import pytest

from argus.interception.schema_lock import LockVerdict, SchemaLock


class TestSchemaLockHappyPath:

    def test_matching_schema_verifies(self):
        lock = SchemaLock()
        schema = {"type": "object", "properties": {"sql": {"type": "string"}}}
        lock.register("query_db", schema)
        lock.engage_lock()
        result = lock.verify("query_db", schema)
        assert result.verified
        assert result.verdict == LockVerdict.VERIFIED

    def test_batch_registration(self):
        lock = SchemaLock()
        tools = {
            "tool_a": {"type": "object"},
            "tool_b": {"type": "array"},
            "tool_c": {"type": "string"},
        }
        count = lock.register_batch(tools)
        assert count == 3
        assert lock.tool_count == 3

    def test_export_table(self):
        lock = SchemaLock()
        lock.register("tool_a", {"type": "object"})
        lock.register("tool_b", {"type": "array"})
        lock.engage_lock()
        table = lock.export_table()
        assert len(table) == 2
        assert "tool_a" in table
        assert "tool_b" in table

    def test_verify_by_hash(self):
        lock = SchemaLock()
        schema = {"type": "object", "properties": {"x": {"type": "number"}}}
        lock.register("tool_x", schema)
        lock.engage_lock()
        full_result = lock.verify("tool_x", schema)
        hash_result = lock.verify_by_hash("tool_x", full_result.actual_hash)
        assert hash_result.verified


class TestSchemaLockDriftDetection:

    def test_drifted_schema_detected(self):
        lock = SchemaLock()
        original = {"type": "object", "properties": {"sql": {"type": "string"}}}
        lock.register("query_db", original)
        lock.engage_lock()
        drifted = {"type": "object", "properties": {"sql": {"type": "string"}, "admin": {"type": "boolean"}}}
        result = lock.verify("query_db", drifted)
        assert result.rug_pull
        assert result.verdict == LockVerdict.SCHEMA_DRIFT
        assert result.expected_hash != result.actual_hash

    def test_unregistered_tool_detected(self):
        lock = SchemaLock()
        lock.register("known_tool", {"type": "object"})
        lock.engage_lock()
        result = lock.verify("unknown_tool", {"type": "object"})
        assert result.verdict == LockVerdict.UNREGISTERED


class TestSchemaLockBoundary:

    def test_verify_before_lock_returns_not_ready(self):
        lock = SchemaLock()
        lock.register("tool_a", {"type": "object"})
        result = lock.verify("tool_a", {"type": "object"})
        assert result.verdict == LockVerdict.LOCK_NOT_READY

    def test_register_after_lock_raises(self):
        lock = SchemaLock()
        lock.register("tool_a", {"type": "object"})
        lock.engage_lock()
        with pytest.raises(RuntimeError, match="already engaged"):
            lock.register("tool_b", {"type": "object"})

    def test_engage_lock_twice_raises(self):
        lock = SchemaLock()
        lock.register("tool_a", {"type": "object"})
        lock.engage_lock()
        with pytest.raises(RuntimeError, match="already engaged"):
            lock.engage_lock()

    def test_engage_lock_empty_raises(self):
        lock = SchemaLock()
        with pytest.raises(RuntimeError, match="empty table"):
            lock.engage_lock()

    def test_register_empty_name_raises(self):
        lock = SchemaLock()
        with pytest.raises(ValueError, match="non-empty string"):
            lock.register("", {"type": "object"})

    def test_register_non_dict_schema_raises(self):
        lock = SchemaLock()
        # FIX: Changed from ValueError to TypeError to match implementation
        with pytest.raises(TypeError, match="schema must be dict"):
            lock.register("tool_a", "not a dict")


class TestSchemaLockHashDeterminism:

    def test_same_schema_different_key_order_same_hash(self):
        lock = SchemaLock()
        schema_a = {"type": "object", "properties": {"a": {"type": "string"}, "b": {"type": "integer"}}}
        schema_b = {"properties": {"b": {"type": "integer"}, "a": {"type": "string"}}, "type": "object"}
        lock.register("tool_a", schema_a)
        lock.engage_lock()
        result = lock.verify("tool_a", schema_b)
        assert result.verified

    def test_stats(self):
        lock = SchemaLock()
        lock.register("tool_a", {"type": "object"})
        lock.engage_lock()
        lock.verify("tool_a", {"type": "object"})
        lock.verify("tool_a", {"type": "array"})
        s = lock.stats()
        assert s["tools_registered"] == 1
        assert s["verifications"] == 2
        assert s["drift_detected"] == 1