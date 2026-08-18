"""Tests for argus.governance.ast_engine.sql_parser — SQL parsing with integrated guardrails."""

from __future__ import annotations

from argus.governance.ast_engine.sql_parser import ASTParser, ParseVerdict, QueryType


class TestASTParserHappyPath:

    def test_simple_select(self):
        parser = ASTParser()
        result = parser.parse("SELECT id, name FROM customers WHERE active = true")
        assert result.parsed
        assert result.ast is not None
        assert result.ast.query_type == QueryType.SELECT
        assert "customers" in result.ast.tables

    def test_select_with_join(self):
        parser = ASTParser()
        result = parser.parse("SELECT c.id, o.total FROM customers c JOIN orders o ON c.id = o.customer_id")
        assert result.parsed
        assert result.ast.query_type == QueryType.SELECT
        assert len(result.ast.tables) >= 2

    def test_select_with_aggregation(self):
        parser = ASTParser()
        result = parser.parse("SELECT department, COUNT(*) FROM employees GROUP BY department")
        assert result.parsed
        assert result.ast.has_aggregation


class TestASTParserGuardrails:

    def test_empty_query_rejected(self):
        parser = ASTParser()
        result = parser.parse("")
        assert not result.parsed
        assert result.verdict == ParseVerdict.EMPTY_QUERY

    def test_oversized_query_rejected(self):
        parser = ASTParser(max_chars=100)
        result = parser.parse("SELECT " + "x" * 200)
        assert not result.parsed
        assert result.verdict == ParseVerdict.TOKEN_LIMIT_EXCEEDED

    def test_too_many_tokens_rejected(self):
        parser = ASTParser(max_tokens=10)
        result = parser.parse("SELECT a, b, c, d, e, f, g, h, i, j, k, l FROM t")
        assert not result.parsed

    def test_syntax_error_rejected(self):
        parser = ASTParser()
        result = parser.parse("SELEC id FRM customers")
        assert not result.parsed
        assert result.verdict == ParseVerdict.SYNTAX_ERROR

    def test_stats(self):
        parser = ASTParser()
        parser.parse("SELECT 1")
        parser.parse("")
        s = parser.stats()
        assert s["total_parses"] == 2
        assert s["rejections"] == 1