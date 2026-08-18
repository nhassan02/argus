"""Argus AST rewriter — applies compiled policy transformations to parsed SQL ASTs.

Redesigned to support masked-data mode: when the MCP gateway returns ADMITTED_MASKED
for an authenticated agent with a close-match query, this module wraps PII columns
in masking functions and enforces bounded row counts, so the agent gets structurally
valid data without raw sensitive values.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any


class RewriteVerdict(IntEnum):
    REWRITTEN = 0
    NO_CHANGE = 1
    REWRITE_FAILED = 2
    UNSUPPORTED_ACTION = 3
    COLUMN_NOT_FOUND = 4


class TransformationAction(IntEnum):
    RLS_INJECT = 0
    PII_MASK = 1
    COLUMN_DROP = 2
    ROW_FILTER = 3
    AGGREGATE_ONLY = 4


@dataclass(frozen=True, slots=True)
class RewriteStep:
    """A single transformation step to apply."""
    step_index: int
    action: TransformationAction
    target_table: str
    target_columns: tuple[str, ...]
    condition: str = ""
    source_rule_id: str = ""
    parameters: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class RewriteResult:
    """Result of applying transformations to a SQL AST."""
    verdict: RewriteVerdict
    original_sql: str = ""
    rewritten_sql: str = ""
    steps_applied: int = 0
    steps_skipped: int = 0
    transformations_log: tuple[str, ...] = ()
    error_detail: str = ""
    detail: str = ""  # FIX: added to support masked_rewrite's detail field

    @property
    def rewritten(self) -> bool:
        return self.verdict == RewriteVerdict.REWRITTEN

    @property
    def changed(self) -> bool:
        return self.rewritten and self.rewritten_sql != self.original_sql


# Masking function templates per data classification
MASK_TEMPLATES: dict[str, str] = {
    "email": "CONCAT(LEFT({col}, 2), '***@***')",
    "phone": "CONCAT(LEFT({col}, 3), '-****')",
    "ssn": "CONCAT('***-**-', RIGHT({col}, 4))",
    "name": "CONCAT(LEFT({col}, 1), '***')",
    "default": "'[MASKED]'",
}


class ASTRewriter:
    """Applies compiled policy transformations deterministically to SQL ASTs."""

    __slots__ = ("_fail_count", "_rewrite_count", "_total_steps_applied")

    def __init__(self) -> None:
        self._rewrite_count = 0
        self._fail_count = 0
        self._total_steps_applied = 0

    @property
    def rewrite_count(self) -> int:
        return self._rewrite_count

    def rewrite(
        self,
        sql: str,
        ast_metadata: dict[str, Any],
        transformations: list[dict[str, Any]],
    ) -> RewriteResult:
        """Apply all transformations in compiler-defined order."""
        self._rewrite_count += 1

        if not transformations:
            return RewriteResult(
                verdict=RewriteVerdict.NO_CHANGE,
                original_sql=sql,
                rewritten_sql=sql,
            )

        # Sort by step_index to enforce compiler-defined order
        sorted_transforms = sorted(transformations, key=lambda t: t.get("step_index", 0))

        current_sql = sql
        log: list[str] = []
        applied = 0
        skipped = 0

        for t in sorted_transforms:
            action_name = t.get("action", "")
            try:
                action = TransformationAction[action_name]
            except KeyError:
                return RewriteResult(
                    verdict=RewriteVerdict.UNSUPPORTED_ACTION,
                    original_sql=sql,
                    error_detail=f"unknown action: {action_name}",
                )

            step = RewriteStep(
                step_index=t.get("step_index", 0),
                action=action,
                target_table=t.get("table", ""),
                target_columns=tuple(t.get("columns", [])),
                condition=t.get("condition", ""),
                source_rule_id=t.get("source_rule_id", ""),
                parameters=t.get("parameters", {}),
            )

            result = self._apply_step(current_sql, ast_metadata, step)

            if result is None:
                skipped += 1
                log.append(f"step {step.step_index} [{action_name}]: skipped (no matching columns)")
                continue

            current_sql = result
            applied += 1
            self._total_steps_applied += 1
            log.append(f"step {step.step_index} [{action_name}]: applied rule {step.source_rule_id}")

        if applied == 0:
            return RewriteResult(
                verdict=RewriteVerdict.NO_CHANGE,
                original_sql=sql,
                rewritten_sql=sql,
                steps_applied=0,
                steps_skipped=skipped,
                transformations_log=tuple(log),
            )

        return RewriteResult(
            verdict=RewriteVerdict.REWRITTEN,
            original_sql=sql,
            rewritten_sql=current_sql,
            steps_applied=applied,
            steps_skipped=skipped,
            transformations_log=tuple(log),
        )

    def masked_rewrite(
        self,
        sql: str,
        ast_metadata: dict[str, Any],
        mask_columns: tuple[str, ...] = ("email", "phone", "ssn", "name", "address"),
    ) -> RewriteResult:
        """Apply masked-data mode for authenticated agents with close-match queries.

        Instead of full governance transformation, this wraps every projected
        column that matches a known PII pattern in a masking function, and
        restricts the result set to a bounded row count. The agent gets
        structurally valid data without raw sensitive values.
        """
        self._rewrite_count += 1

        if not sql:
            return RewriteResult(
                verdict=RewriteVerdict.REWRITE_FAILED,
                original_sql=sql,
                error_detail="empty SQL — cannot apply masked rewrite",
            )

        projections = set(ast_metadata.get("projections", []))
        masked_sql = sql
        log: list[str] = []
        applied = 0

        # Mask any projected column that matches a known PII pattern
        for col in projections:
            col_lower = col.lower()
            if any(pii in col_lower for pii in mask_columns):
                mask_type = self._classify_pii(col_lower)
                template = MASK_TEMPLATES.get(mask_type, MASK_TEMPLATES["default"])
                masked_expr = template.format(col=col)
                masked_sql = masked_sql.replace(col, f"{masked_expr} AS {col}")
                applied += 1
                log.append(f"masked column '{col}' as {mask_type}")

        # Enforce a bounded row count to limit exposure surface
        upper_sql = masked_sql.upper()
        if " LIMIT " not in upper_sql:
            masked_sql += " LIMIT 50"
            applied += 1
            log.append("enforced LIMIT 50 for masked-data mode")

        if applied == 0:
            return RewriteResult(
                verdict=RewriteVerdict.NO_CHANGE,
                original_sql=sql,
                rewritten_sql=sql,
                detail="no PII columns detected — returned unmodified",
            )

        return RewriteResult(
            verdict=RewriteVerdict.REWRITTEN,
            original_sql=sql,
            rewritten_sql=masked_sql,
            steps_applied=applied,
            steps_skipped=0,
            transformations_log=tuple(log),
            detail=f"masked-data mode: {applied} masking operations applied",
        )

    def _classify_pii(self, column_name: str) -> str:
        """Classify a column name into a PII category for mask template selection."""
        if "email" in column_name or "mail" in column_name:
            return "email"
        if "phone" in column_name or "tel" in column_name or "mobile" in column_name:
            return "phone"
        if "ssn" in column_name or "social" in column_name:
            return "ssn"
        if "name" in column_name or "first" in column_name or "last" in column_name:
            return "name"
        return "default"

    def _apply_step(
        self, sql: str, ast_metadata: dict[str, Any], step: RewriteStep
    ) -> str | None:
        """Apply a single transformation step. Returns None if step doesn't apply."""
        projections = set(ast_metadata.get("projections", []))
        tables = set(ast_metadata.get("tables", []))

        # Skip if target table not in this query
        if step.target_table and step.target_table not in tables:
            return None

        if step.action == TransformationAction.RLS_INJECT:
            return self._inject_rls(sql, step)

        elif step.action == TransformationAction.PII_MASK:
            return self._mask_pii(sql, step, projections)

        elif step.action == TransformationAction.COLUMN_DROP:
            return self._drop_columns(sql, step, projections)

        elif step.action == TransformationAction.ROW_FILTER:
            return self._inject_row_filter(sql, step)

        elif step.action == TransformationAction.AGGREGATE_ONLY:
            return self._enforce_aggregate(sql, step, ast_metadata)

        return None

    def _inject_rls(self, sql: str, step: RewriteStep) -> str | None:
        """Inject RLS predicate into WHERE clause."""
        if not step.condition:
            return None

        rls_predicate = step.condition

        upper_sql = sql.upper()
        if " WHERE " in upper_sql:
            idx = upper_sql.find(" WHERE ") + 7
            rewritten = sql[:idx] + f"({rls_predicate}) AND " + sql[idx:]
        elif " GROUP BY" in upper_sql:
            idx = upper_sql.find(" GROUP BY")
            rewritten = sql[:idx] + f" WHERE {rls_predicate}" + sql[idx:]
        elif " ORDER BY" in upper_sql:
            idx = upper_sql.find(" ORDER BY")
            rewritten = sql[:idx] + f" WHERE {rls_predicate}" + sql[idx:]
        elif " LIMIT" in upper_sql:
            idx = upper_sql.find(" LIMIT")
            rewritten = sql[:idx] + f" WHERE {rls_predicate}" + sql[idx:]
        else:
            rewritten = sql + f" WHERE {rls_predicate}"

        return rewritten

    def _mask_pii(self, sql: str, step: RewriteStep, projections: set[str]) -> str | None:
        """Wrap PII columns in masking functions."""
        if not step.target_columns:
            return None

        mask_type = step.parameters.get("classification", "default")
        template = MASK_TEMPLATES.get(mask_type, MASK_TEMPLATES["default"])
        modified = False

        for col in step.target_columns:
            if col in projections:
                masked_expr = template.format(col=col)
                sql = sql.replace(col, f"{masked_expr} AS {col}")
                modified = True

        return sql if modified else None

    def _drop_columns(self, sql: str, step: RewriteStep, projections: set[str]) -> str | None:
        """Remove restricted columns from SELECT projection."""
        if not step.target_columns:
            return None

        cols_to_drop = set(step.target_columns) & projections
        if not cols_to_drop:
            return None

        for col in cols_to_drop:
            sql = sql.replace(f", {col}", "")
            sql = sql.replace(f"{col}, ", "")
            sql = sql.replace(f"{col}", "")

        return sql

    def _inject_row_filter(self, sql: str, step: RewriteStep) -> str | None:
        """Inject row-level filter predicate."""
        return self._inject_rls(sql, step)

    def _enforce_aggregate(
        self, sql: str, step: RewriteStep, ast_metadata: dict[str, Any]
    ) -> str | None:
        """Enforce aggregate-only access — wrap query if not already aggregating."""
        if ast_metadata.get("has_aggregation", False):
            return None

        wrapped = f"SELECT COUNT(*) AS row_count FROM ({sql}) AS _enforced"
        return wrapped

    def stats(self) -> dict[str, Any]:
        return {
            "total_rewrites": self._rewrite_count,
            "failures": self._fail_count,
            "total_steps_applied": self._total_steps_applied,
        }


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="argus-ast-rewriter",
        description="Apply compiled policy transformations to SQL.",
    )
    p.add_argument("--sql", type=str, help="inline SQL to rewrite")
    p.add_argument("--sql-file", type=str, help="file containing SQL")
    p.add_argument("--ast-file", type=str, required=True, help="AST metadata JSON")
    p.add_argument("--policy-file", type=str, required=True, help="compiled PolicyArtifact JSON")
    p.add_argument("--json", action="store_true", help="output as JSON")
    return p


def cli_main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    rewriter = ASTRewriter()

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

    try:
        with open(args.ast_file, "r", encoding="utf-8") as f:
            ast_metadata = json.load(f)
        with open(args.policy_file, "r", encoding="utf-8") as f:
            policy = json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        print(f"input error: {e}", file=sys.stderr)
        return 1

    transformations = policy.get("transformations", [])
    result = rewriter.rewrite(sql, ast_metadata, transformations)

    if args.json:
        print(json.dumps({
            "verdict": result.verdict.name,
            "rewritten_sql": result.rewritten_sql,
            "steps_applied": result.steps_applied,
            "steps_skipped": result.steps_skipped,
            "log": list(result.transformations_log),
        }))
    else:
        if result.rewritten:
            print(f"REWRITTEN: {result.steps_applied} steps applied, {result.steps_skipped} skipped")
            print(f"  SQL: {result.rewritten_sql[:200]}...")
        elif result.verdict == RewriteVerdict.NO_CHANGE:
            print("NO_CHANGE: no transformations applicable to this query")
        else:
            print(f"FAILED [{result.verdict.name}]: {result.error_detail}")

    return 0 if result.rewritten or result.verdict == RewriteVerdict.NO_CHANGE else 2


if __name__ == "__main__":
    sys.exit(cli_main())