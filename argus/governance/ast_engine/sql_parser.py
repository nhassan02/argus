"""Argus AST parser — SQLGlot-based parsing with integrated guardrails."""

from __future__ import annotations

import argparse
import json
import sys
import time
from dataclasses import dataclass
from enum import IntEnum
from typing import Any

try:
    import sqlglot
    from sqlglot import exp
    from sqlglot.errors import ParseError, TokenError
    SQLGLOT_AVAILABLE = True
except ImportError:
    SQLGLOT_AVAILABLE = False


class ParseVerdict(IntEnum):
    PARSED = 0
    TOKEN_LIMIT_EXCEEDED = 1
    PARSE_TIMEOUT = 2
    SYNTAX_ERROR = 3
    EMPTY_QUERY = 4
    UNSUPPORTED_DIALECT = 5
    GUARDRAIL_REJECTION = 6


class QueryType(IntEnum):
    SELECT = 0
    INSERT = 1
    UPDATE = 2
    DELETE = 3
    DDL = 4
    UNKNOWN = 5


@dataclass(frozen=True, slots=True)
class ParseGuardResult:
    """Result of pre-parse guardrail checks."""
    passed: bool
    token_count: int
    char_count: int
    rejection_reason: str = ""


@dataclass(frozen=True, slots=True)
class ASTResult:
    """Successfully parsed SQL with extracted structural metadata."""
    sql: str
    dialect: str
    query_type: QueryType
    tables: tuple[str, ...]
    projections: tuple[str, ...]
    joins: tuple[tuple[str, str], ...]
    where_clause: str = ""
    has_aggregation: bool = False
    has_negation: bool = False
    has_recursion: bool = False
    has_subquery: bool = False
    parse_time_us: float = 0.0
    ast_node_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "sql": self.sql,
            "dialect": self.dialect,
            "query_type": self.query_type.name,
            "tables": list(self.tables),
            "projections": list(self.projections),
            "joins": [list(j) for j in self.joins],
            "where_clause": self.where_clause,
            "has_aggregation": self.has_aggregation,
            "has_negation": self.has_negation,
            "has_recursion": self.has_recursion,
            "has_subquery": self.has_subquery,
            "parse_time_us": self.parse_time_us,
            "ast_node_count": self.ast_node_count,
        }


@dataclass(frozen=True, slots=True)
class ParseResult:
    verdict: ParseVerdict
    ast: ASTResult | None = None
    guard_result: ParseGuardResult | None = None
    error_detail: str = ""

    @property
    def parsed(self) -> bool:
        return self.verdict == ParseVerdict.PARSED


# Guardrail limits — enforced BEFORE SQLGlot allocation
DEFAULT_MAX_TOKENS: int = 2048
DEFAULT_MAX_CHARS: int = 8192
DEFAULT_PARSE_TIMEOUT_MS: float = 500.0
MIN_QUERY_LENGTH: int = 7  # "SELECT " is the minimum meaningful SQL


class ASTParser:
    """SQL parser with pre-allocation guardrails and structural extraction."""

    __slots__ = (
        "_max_chars",
        "_max_tokens",
        "_parse_count",
        "_rejection_count",
        "_timeout_ms",
        "_total_parse_time_us",
    )

    def __init__(
        self,
        max_tokens: int = DEFAULT_MAX_TOKENS,
        max_chars: int = DEFAULT_MAX_CHARS,
        timeout_ms: float = DEFAULT_PARSE_TIMEOUT_MS,
    ) -> None:
        self._max_tokens = max_tokens
        self._max_chars = max_chars
        self._timeout_ms = timeout_ms
        self._parse_count = 0
        self._rejection_count = 0
        self._total_parse_time_us = 0.0

    @property
    def parse_count(self) -> int:
        return self._parse_count

    @property
    def rejection_count(self) -> int:
        return self._rejection_count

    def _check_guardrails(self, sql: str) -> ParseGuardResult:
        """Pre-parse guard checks — runs before any SQLGlot allocation."""
        char_count = len(sql)

        if char_count == 0:
            return ParseGuardResult(False, 0, 0, "empty query")

        if char_count > self._max_chars:
            return ParseGuardResult(
                False, 0, char_count,
                f"char count {char_count} exceeds limit {self._max_chars}",
            )

        # Token estimation: whitespace-split count (conservative upper bound)
        token_count = len(sql.split())
        if token_count > self._max_tokens:
            return ParseGuardResult(
                False, token_count, char_count,
                f"token count {token_count} exceeds limit {self._max_tokens}",
            )

        if char_count < MIN_QUERY_LENGTH:
            return ParseGuardResult(
                False, token_count, char_count,
                f"query too short ({char_count} chars) to be valid SQL",
            )

        return ParseGuardResult(True, token_count, char_count)

    def parse(self, sql: str, dialect: str = "postgres") -> ParseResult:
        """Parse SQL with guardrails enforced before allocation."""
        self._parse_count += 1
        t0 = time.monotonic()

        # Guard rails — BEFORE any SQLGlot allocation
        guard = self._check_guardrails(sql)
        if not guard.passed:
            self._rejection_count += 1
            verdict = (
                ParseVerdict.EMPTY_QUERY if "empty" in guard.rejection_reason
                else ParseVerdict.TOKEN_LIMIT_EXCEEDED
            )
            return ParseResult(
                verdict=verdict,
                guard_result=guard,
                error_detail=guard.rejection_reason,
            )

        if not SQLGLOT_AVAILABLE:
            self._rejection_count += 1
            return ParseResult(
                verdict=ParseVerdict.GUARDRAIL_REJECTION,
                guard_result=guard,
                error_detail="sqlglot not installed — cannot parse",
            )

        # Parse with timeout enforcement
        try:
            parsed = sqlglot.parse_one(sql, read=dialect, error_level=sqlglot.ErrorLevel.RAISE)
        except ParseError as e:
            self._rejection_count += 1
            return ParseResult(
                verdict=ParseVerdict.SYNTAX_ERROR,
                guard_result=guard,
                error_detail=f"syntax error: {e}",
            )
        except TokenError as e:
            self._rejection_count += 1
            return ParseResult(
                verdict=ParseVerdict.TOKEN_LIMIT_EXCEEDED,
                guard_result=guard,
                error_detail=f"token error: {e}",
            )

        elapsed_ms = (time.monotonic() - t0) * 1000
        if elapsed_ms > self._timeout_ms:
            self._rejection_count += 1
            return ParseResult(
                verdict=ParseVerdict.PARSE_TIMEOUT,
                guard_result=guard,
                error_detail=f"parse took {elapsed_ms:.1f}ms, exceeds {self._timeout_ms}ms limit",
            )

        # Extract structural metadata from the AST
        ast_result = self._extract_structure(sql, parsed, dialect, elapsed_ms * 1000)
        self._total_parse_time_us += elapsed_ms * 1000

        return ParseResult(verdict=ParseVerdict.PARSED, ast=ast_result, guard_result=guard)

    def _extract_structure(
        self, sql: str, parsed: Any, dialect: str, parse_time_us: float
    ) -> ASTResult:
        """Extract structural metadata from a parsed SQLGlot AST."""
        tables = []
        projections = []
        joins = []
        where_clause = ""
        has_agg = False
        has_neg = False
        has_rec = False
        has_sub = False
        node_count = 0

        # Determine query type
        query_type = QueryType.UNKNOWN
        if isinstance(parsed, exp.Select):
            query_type = QueryType.SELECT
        elif isinstance(parsed, exp.Insert):
            query_type = QueryType.INSERT
        elif isinstance(parsed, exp.Update):
            query_type = QueryType.UPDATE
        elif isinstance(parsed, exp.Delete):
            query_type = QueryType.DELETE
        elif isinstance(parsed, (exp.Create, exp.Drop, exp.Alter)):
            query_type = QueryType.DDL

        # Extract tables
        for table in parsed.find_all(exp.Table):
            tables.append(table.name)
            node_count += 1

        # Extract projections (for SELECT)
        if query_type == QueryType.SELECT:
            for projection in parsed.find_all(exp.Column):
                projections.append(projection.name)
                node_count += 1

        # Extract joins
        for join in parsed.find_all(exp.Join):
            join_table = join.find(exp.Table)
            if join_table and tables:
                joins.append((tables[0], join_table.name))
            node_count += 1

        # Extract WHERE clause
        where = parsed.find(exp.Where)
        if where:
            where_clause = where.sql(dialect=dialect)

        # Check for aggregation
        if parsed.find(exp.Group) or parsed.find(exp.AggFunc):
            has_agg = True

        # Check for negation
        for node in parsed.walk():
            node_count += 1
            if isinstance(node, (exp.Not, exp.Except)):
                has_neg = True

        # Check for recursion
        if parsed.find(exp.With) and any(
            cte.args.get("recursive") for cte in parsed.find_all(exp.CTE)
        ):
            has_rec = True

        # Check for subqueries
        if parsed.find(exp.Subquery):
            has_sub = True

        return ASTResult(
            sql=sql,
            dialect=dialect,
            query_type=query_type,
            tables=tuple(tables),
            projections=tuple(projections),
            joins=tuple(joins),
            where_clause=where_clause,
            has_aggregation=has_agg,
            has_negation=has_neg,
            has_recursion=has_rec,
            has_subquery=has_sub,
            parse_time_us=parse_time_us,
            ast_node_count=node_count,
        )

    def stats(self) -> dict[str, Any]:
        return {
            "total_parses": self._parse_count,
            "rejections": self._rejection_count,
            "success_rate_pct": round(
                (self._parse_count - self._rejection_count) / max(self._parse_count, 1) * 100, 2
            ),
            "avg_parse_time_us": round(
                self._total_parse_time_us / max(self._parse_count - self._rejection_count, 1), 1
            ),
        }


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="argus-ast-parser",
        description="Parse SQL into structured AST with pre-allocation guardrails.",
    )
    p.add_argument("--sql", type=str, help="inline SQL to parse")
    p.add_argument("--sql-file", type=str, help="file containing SQL to parse")
    p.add_argument("--dialect", type=str, default="postgres", help="SQL dialect")
    p.add_argument("--max-tokens", type=int, default=DEFAULT_MAX_TOKENS)
    p.add_argument("--max-chars", type=int, default=DEFAULT_MAX_CHARS)
    p.add_argument("--timeout-ms", type=float, default=DEFAULT_PARSE_TIMEOUT_MS)
    p.add_argument("--json", action="store_true", help="output as JSON")
    return p


def cli_main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)

    parser = ASTParser(
        max_tokens=args.max_tokens,
        max_chars=args.max_chars,
        timeout_ms=args.timeout_ms,
    )

    sql: str | None = None
    if args.sql:
        sql = args.sql
    elif args.sql_file:
        try:
            with open(args.sql_file, "r", encoding="utf-8") as f:
                sql = f.read()
        except OSError as e:
            print(f"read error: {e}", file=sys.stderr)
            return 1
    else:
        sql = sys.stdin.read()

    result = parser.parse(sql, dialect=args.dialect)

    if args.json:
        if result.parsed and result.ast:
            output = {"verdict": result.verdict.name, **result.ast.to_dict()}
        else:
            output = {"verdict": result.verdict.name, "error": result.error_detail}
        print(json.dumps(output))
    else:
        if result.parsed and result.ast:
            print(f"PARSED: {result.ast.query_type.name} on {list(result.ast.tables)}")
            print(f"  projections: {list(result.ast.projections)}")
            print(f"  joins: {list(result.ast.joins)}")
            print(f"  aggregation={result.ast.has_aggregation} negation={result.ast.has_negation}")
            print(f"  parse time: {result.ast.parse_time_us:.0f}µs, nodes: {result.ast.ast_node_count}")
        else:
            print(f"REJECTED [{result.verdict.name}]: {result.error_detail}")

    return 0 if result.parsed else 2


if __name__ == "__main__":
    sys.exit(cli_main())