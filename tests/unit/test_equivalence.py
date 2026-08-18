"""Tests for argus.governance.ast_engine.equivalence — bounded structural equivalence prover."""

from __future__ import annotations

from argus.governance.ast_engine.equivalence import EquivalenceProver, EquivalenceVerdict


def _make_ast(projections=None, joins=None, where="", has_agg=False, tables=None):
    return {
        "projections": projections or [],
        "joins": joins or [],
        "where_clause": where,
        "has_aggregation": has_agg,
        "has_negation": False,
        "has_recursion": False,
        "tables": tables or [],
    }


class TestEquivalenceProverHappyPath:

    def test_identical_asts_equivalent(self):
        prover = EquivalenceProver()
        ast = _make_ast(projections=["id", "name"], tables=["customers"])
        result = prover.check(ast, ast, ["RLS_INJECT"])
        assert result.equivalent

    def test_rls_inject_preserves_projection(self):
        prover = EquivalenceProver()
        original = _make_ast(projections=["id", "name"], tables=["customers"], where="")
        rewritten = _make_ast(projections=["id", "name"], tables=["customers"], where="tenant_id = 'x'")
        result = prover.check(original, rewritten, ["RLS_INJECT"])
        assert result.equivalent

    def test_column_drop_is_subset(self):
        prover = EquivalenceProver()
        original = _make_ast(projections=["id", "name", "email"], tables=["customers"])
        rewritten = _make_ast(projections=["id", "name"], tables=["customers"])
        result = prover.check(original, rewritten, ["COLUMN_DROP"])
        assert result.equivalent


class TestEquivalenceProverRefutations:

    def test_projection_change_refuted(self):
        prover = EquivalenceProver()
        original = _make_ast(projections=["id", "name"], tables=["customers"])
        rewritten = _make_ast(projections=["id", "email"], tables=["customers"])
        result = prover.check(original, rewritten, ["RLS_INJECT"])
        assert result.verdict == EquivalenceVerdict.NON_EQUIVALENT

    def test_join_graph_change_refuted(self):
        prover = EquivalenceProver()
        original = _make_ast(projections=["id"], joins=[("a", "b")], tables=["a", "b"])
        rewritten = _make_ast(projections=["id"], joins=[("a", "c")], tables=["a", "c"])
        result = prover.check(original, rewritten, ["RLS_INJECT"])
        assert result.verdict == EquivalenceVerdict.NON_EQUIVALENT

    def test_column_drop_adding_columns_refuted(self):
        prover = EquivalenceProver()
        original = _make_ast(projections=["id"], tables=["customers"])
        rewritten = _make_ast(projections=["id", "email"], tables=["customers"])
        result = prover.check(original, rewritten, ["COLUMN_DROP"])
        assert result.verdict == EquivalenceVerdict.NON_EQUIVALENT


class TestEquivalenceProverFragment:

    def test_aggregation_outside_fragment(self):
        prover = EquivalenceProver()
        original = _make_ast(projections=["dept"], has_agg=True, tables=["emp"])
        rewritten = _make_ast(projections=["dept"], has_agg=True, tables=["emp"])
        result = prover.check(original, rewritten, ["RLS_INJECT"])
        assert result.verdict == EquivalenceVerdict.OUTSIDE_FRAGMENT

    def test_no_transformations_trivially_equivalent(self):
        prover = EquivalenceProver()
        ast = _make_ast(projections=["id"], tables=["t"])
        result = prover.check(ast, ast, [])
        assert result.equivalent