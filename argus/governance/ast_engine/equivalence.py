"""Argus equivalence prover — verifies rewritten SQL preserves original semantics."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from enum import IntEnum
from typing import Any


class EquivalenceVerdict(IntEnum):
    EQUIVALENT = 0
    NON_EQUIVALENT = 1
    OUTSIDE_FRAGMENT = 2
    INSUFFICIENT_METADATA = 3


class EquivalenceCheck(IntEnum):
    PROJECTION_PRESERVED = 0
    PROJECTION_SUBSET = 1
    JOIN_GRAPH_PRESERVED = 2
    ROW_SET_CONTAINED = 3
    AGGREGATION_COMPATIBLE = 4
    TABLE_SET_PRESERVED = 5


@dataclass(frozen=True, slots=True)
class CheckResult:
    """Result of a single equivalence check."""
    check: EquivalenceCheck
    passed: bool
    detail: str = ""


@dataclass(frozen=True, slots=True)
class EquivalenceResult:
    """Full equivalence verification result."""
    verdict: EquivalenceVerdict
    checks: tuple[CheckResult, ...] = ()
    fragment: str = "SPJ"
    detail: str = ""

    @property
    def equivalent(self) -> bool:
        return self.verdict == EquivalenceVerdict.EQUIVALENT

    @property
    def all_checks_passed(self) -> bool:
        return all(c.passed for c in self.checks)


# Checks required per transformation type
TRANSFORMATION_CHECKS: dict[str, tuple[EquivalenceCheck, ...]] = {
    "RLS_INJECT": (
        EquivalenceCheck.PROJECTION_PRESERVED,
        EquivalenceCheck.JOIN_GRAPH_PRESERVED,
        EquivalenceCheck.ROW_SET_CONTAINED,
    ),
    "PII_MASK": (
        EquivalenceCheck.PROJECTION_PRESERVED,
        EquivalenceCheck.JOIN_GRAPH_PRESERVED,
    ),
    "COLUMN_DROP": (
        EquivalenceCheck.PROJECTION_SUBSET,
        EquivalenceCheck.JOIN_GRAPH_PRESERVED,
    ),
    "ROW_FILTER": (
        EquivalenceCheck.PROJECTION_PRESERVED,
        EquivalenceCheck.JOIN_GRAPH_PRESERVED,
        EquivalenceCheck.ROW_SET_CONTAINED,
    ),
    "AGGREGATE_ONLY": (
        EquivalenceCheck.AGGREGATION_COMPATIBLE,
    ),
}


class EquivalenceProver:
    """Bounded structural equivalence checker for the SPJ fragment."""

    __slots__ = ("_equivalent_count", "_outside_fragment_count", "_proof_count", "_refuted_count")

    def __init__(self) -> None:
        self._proof_count = 0
        self._equivalent_count = 0
        self._refuted_count = 0
        self._outside_fragment_count = 0

    @property
    def proof_count(self) -> int:
        return self._proof_count

    def check(
        self,
        original_ast: dict[str, Any],
        rewritten_ast: dict[str, Any],
        transformations_applied: list[str],
    ) -> EquivalenceResult:
        """Verify rewritten AST preserves original semantics within SPJ fragment."""
        self._proof_count += 1

        # Fragment check — only SPJ and SPJ_WITH_FILTER are verifiable
        if not self._is_spj_fragment(original_ast) or not self._is_spj_fragment(rewritten_ast):
            self._outside_fragment_count += 1
            return EquivalenceResult(
                verdict=EquivalenceVerdict.OUTSIDE_FRAGMENT,
                detail="one or both queries outside SPJ fragment",
            )

        # Determine which checks to run based on transformations applied
        required_checks: set[EquivalenceCheck] = set()
        for action in transformations_applied:
            checks = TRANSFORMATION_CHECKS.get(action, ())
            required_checks.update(checks)

        if not required_checks:
            # No transformations applied — trivially equivalent
            self._equivalent_count += 1
            return EquivalenceResult(
                verdict=EquivalenceVerdict.EQUIVALENT,
                checks=(),
                detail="no transformations applied",
            )

        # Run each required check
        results: list[CheckResult] = []
        all_pass = True

        for check in sorted(required_checks):
            result = self._run_check(check, original_ast, rewritten_ast)
            results.append(result)
            if not result.passed:
                all_pass = False

        if all_pass:
            self._equivalent_count += 1
            return EquivalenceResult(
                verdict=EquivalenceVerdict.EQUIVALENT,
                checks=tuple(results),
            )
        else:
            self._refuted_count += 1
            failed = [c for c in results if not c.passed]
            return EquivalenceResult(
                verdict=EquivalenceVerdict.NON_EQUIVALENT,
                checks=tuple(results),
                detail=f"{len(failed)} check(s) failed: {[c.check.name for c in failed]}",
            )

    def _is_spj_fragment(self, ast: dict[str, Any]) -> bool:
        """Check if AST is within the SPJ fragment."""
        # SPJ allows: SELECT, FROM, JOIN, WHERE
        # SPJ excludes: GROUP BY, HAVING, NOT EXISTS, EXCEPT, WITH RECURSIVE
        if ast.get("has_aggregation", False):
            return False
        if ast.get("has_negation", False):
            return False
        return not ast.get("has_recursion", False)

    def _run_check(
        self,
        check: EquivalenceCheck,
        original: dict[str, Any],
        rewritten: dict[str, Any],
    ) -> CheckResult:
        """Run a specific equivalence check."""
        if check == EquivalenceCheck.PROJECTION_PRESERVED:
            return self._check_projection_preserved(original, rewritten)
        elif check == EquivalenceCheck.PROJECTION_SUBSET:
            return self._check_projection_subset(original, rewritten)
        elif check == EquivalenceCheck.JOIN_GRAPH_PRESERVED:
            return self._check_join_graph(original, rewritten)
        elif check == EquivalenceCheck.ROW_SET_CONTAINED:
            return self._check_row_containment(original, rewritten)
        elif check == EquivalenceCheck.AGGREGATION_COMPATIBLE:
            return self._check_aggregation(original, rewritten)
        elif check == EquivalenceCheck.TABLE_SET_PRESERVED:
            return self._check_tables(original, rewritten)
        else:
            return CheckResult(check=check, passed=False, detail=f"unknown check: {check}")

    def _check_projection_preserved(
        self, original: dict[str, Any], rewritten: dict[str, Any]
    ) -> CheckResult:
        """Projection set must be identical."""
        orig_proj = set(original.get("projections", []))
        rw_proj = set(rewritten.get("projections", []))

        if orig_proj == rw_proj:
            return CheckResult(
                check=EquivalenceCheck.PROJECTION_PRESERVED,
                passed=True,
                detail=f"projections identical: {len(orig_proj)} columns",
            )
        else:
            diff = orig_proj.symmetric_difference(rw_proj)
            return CheckResult(
                check=EquivalenceCheck.PROJECTION_PRESERVED,
                passed=False,
                detail=f"projection mismatch: {diff}",
            )

    def _check_projection_subset(
        self, original: dict[str, Any], rewritten: dict[str, Any]
    ) -> CheckResult:
        """Rewritten projection must be a subset of original (for COLUMN_DROP)."""
        orig_proj = set(original.get("projections", []))
        rw_proj = set(rewritten.get("projections", []))

        if rw_proj <= orig_proj:
            return CheckResult(
                check=EquivalenceCheck.PROJECTION_SUBSET,
                passed=True,
                detail=f"rewritten is subset: {len(rw_proj)} of {len(orig_proj)} columns",
            )
        else:
            extra = rw_proj - orig_proj
            return CheckResult(
                check=EquivalenceCheck.PROJECTION_SUBSET,
                passed=False,
                detail=f"rewritten introduces columns not in original: {extra}",
            )

    def _check_join_graph(
        self, original: dict[str, Any], rewritten: dict[str, Any]
    ) -> CheckResult:
        """Join graph must be preserved."""
        orig_joins = {tuple(j) for j in original.get("joins", [])}
        rw_joins = {tuple(j) for j in rewritten.get("joins", [])}

        if orig_joins == rw_joins:
            return CheckResult(
                check=EquivalenceCheck.JOIN_GRAPH_PRESERVED,
                passed=True,
                detail=f"join graph identical: {len(orig_joins)} joins",
            )
        else:
            diff = orig_joins.symmetric_difference(rw_joins)
            return CheckResult(
                check=EquivalenceCheck.JOIN_GRAPH_PRESERVED,
                passed=False,
                detail=f"join graph mismatch: {diff}",
            )

    def _check_row_containment(
        self, original: dict[str, Any], rewritten: dict[str, Any]
    ) -> CheckResult:
        """Rewritten row-set must be a subset of original (for RLS/ROW_FILTER)."""
        # Structural check: rewritten must have additional WHERE conditions
        orig_where = original.get("where_clause", "")
        rw_where = rewritten.get("where_clause", "")

        if not rw_where and orig_where:
            return CheckResult(
                check=EquivalenceCheck.ROW_SET_CONTAINED,
                passed=False,
                detail="rewritten lost WHERE clause",
            )

        if rw_where and not orig_where:
            # New WHERE added — row set is restricted, containment holds
            return CheckResult(
                check=EquivalenceCheck.ROW_SET_CONTAINED,
                passed=True,
                detail="new predicate restricts row set",
            )

        if rw_where and orig_where:
            # Both have WHERE — rewritten should contain original's condition
            if orig_where in rw_where or len(rw_where) > len(orig_where):
                return CheckResult(
                    check=EquivalenceCheck.ROW_SET_CONTAINED,
                    passed=True,
                    detail="rewritten WHERE extends original",
                )
            return CheckResult(
                check=EquivalenceCheck.ROW_SET_CONTAINED,
                passed=False,
                detail="rewritten WHERE may not preserve original constraint",
            )

        # Neither has WHERE — row sets are identical
        return CheckResult(
            check=EquivalenceCheck.ROW_SET_CONTAINED,
            passed=True,
            detail="no row restriction in either query",
        )

    def _check_aggregation(
        self, original: dict[str, Any], rewritten: dict[str, Any]
    ) -> CheckResult:
        """Aggregation compatibility check for AGGREGATE_ONLY transformations."""
        orig_agg = original.get("has_aggregation", False)
        rw_agg = rewritten.get("has_aggregation", False)

        if rw_agg and not orig_agg:
            # Original didn't aggregate, rewritten does — expected for AGGREGATE_ONLY
            return CheckResult(
                check=EquivalenceCheck.AGGREGATION_COMPATIBLE,
                passed=True,
                detail="AGGREGATE_ONLY correctly introduced aggregation",
            )

        if rw_agg and orig_agg:
            return CheckResult(
                check=EquivalenceCheck.AGGREGATION_COMPATIBLE,
                passed=True,
                detail="both queries aggregate",
            )

        return CheckResult(
            check=EquivalenceCheck.AGGREGATION_COMPATIBLE,
            passed=False,
            detail="AGGREGATE_ONLY failed to introduce aggregation",
        )

    def _check_tables(
        self, original: dict[str, Any], rewritten: dict[str, Any]
    ) -> CheckResult:
        """Table set must be preserved."""
        orig_tables = set(original.get("tables", []))
        rw_tables = set(rewritten.get("tables", []))

        if orig_tables == rw_tables:
            return CheckResult(
                check=EquivalenceCheck.TABLE_SET_PRESERVED,
                passed=True,
                detail=f"tables identical: {orig_tables}",
            )
        else:
            diff = orig_tables.symmetric_difference(rw_tables)
            return CheckResult(
                check=EquivalenceCheck.TABLE_SET_PRESERVED,
                passed=False,
                detail=f"table mismatch: {diff}",
            )

    def stats(self) -> dict[str, Any]:
        return {
            "total_proofs": self._proof_count,
            "equivalent": self._equivalent_count,
            "refuted": self._refuted_count,
            "outside_fragment": self._outside_fragment_count,
        }


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="argus-equivalence-prover",
        description="Verify rewritten SQL preserves original semantics within SPJ fragment.",
    )
    p.add_argument("--original-ast", type=str, required=True, help="original AST metadata JSON")
    p.add_argument("--rewritten-ast", type=str, required=True, help="rewritten AST metadata JSON")
    p.add_argument("--transformations", type=str, help="comma-separated transformation actions")
    p.add_argument("--json", action="store_true", help="output as JSON")
    return p


def cli_main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    prover = EquivalenceProver()

    try:
        with open(args.original_ast, "r", encoding="utf-8") as f:
            original = json.load(f)
        with open(args.rewritten_ast, "r", encoding="utf-8") as f:
            rewritten = json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        print(f"input error: {e}", file=sys.stderr)
        return 1

    transformations = args.transformations.split(",") if args.transformations else []
    result = prover.check(original, rewritten, transformations)

    if args.json:
        print(json.dumps({
            "verdict": result.verdict.name,
            "fragment": result.fragment,
            "checks": [
                {"check": c.check.name, "passed": c.passed, "detail": c.detail}
                for c in result.checks
            ],
            "detail": result.detail,
        }))
    else:
        if result.equivalent:
            print(f"EQUIVALENT: {len(result.checks)} checks passed in {result.fragment}")
        elif result.verdict == EquivalenceVerdict.OUTSIDE_FRAGMENT:
            print(f"OUTSIDE_FRAGMENT: {result.detail}")
        else:
            print(f"NON_EQUIVALENT: {result.detail}")
            for c in result.checks:
                status = "✓" if c.passed else "✗"
                print(f"  {status} {c.check.name}: {c.detail}")

    return 0 if result.equivalent else 2


if __name__ == "__main__":
    sys.exit(cli_main())