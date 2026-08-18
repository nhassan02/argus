"""Argus policy compiler — compiles governance rules into an ordered transformation artifact."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any


class CompileVerdict(IntEnum):
    COMPILED = 0
    CONFLICT_DETECTED = 1
    EMPTY_RULESET = 2


class RuleAction(IntEnum):
    RLS_INJECT = 0
    PII_MASK = 1
    COLUMN_DROP = 2
    ROW_FILTER = 3
    AGGREGATE_ONLY = 4


class RuleSeverity(IntEnum):
    BLOCK = 0
    WARN = 1
    LOG = 2


class ConflictType(IntEnum):
    CONTRADICTORY = 0
    REDUNDANT = 1


@dataclass(frozen=True, slots=True)
class GovernanceRule:
    rule_id: str
    action: RuleAction
    target_table: str
    target_columns: tuple[str, ...]
    condition: str = ""
    priority: int = 0
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class Transformation:
    step_index: int
    action: RuleAction
    target_table: str
    target_columns: tuple[str, ...]
    condition: str = ""
    source_rule_id: str = ""
    parameters: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class PolicyArtifact:
    artifact_hash: str
    transformations: tuple[Transformation, ...]
    source_rules: tuple[GovernanceRule, ...]
    rule_count: int
    conflict_count: int = 0


@dataclass(frozen=True, slots=True)
class RuleConflict:
    rule_a_id: str
    rule_b_id: str
    conflict_type: ConflictType
    detail: str = ""


@dataclass(frozen=True, slots=True)
class CompileResult:
    verdict: CompileVerdict
    artifact: PolicyArtifact | None = None
    conflicts: tuple[RuleConflict, ...] = ()
    error_detail: str = ""

    @property
    def compiled(self) -> bool:
        return self.verdict == CompileVerdict.COMPILED


# Pairs of actions that cannot be applied to the same columns
MUTUALLY_EXCLUSIVE_ACTIONS = {
    frozenset({RuleAction.PII_MASK, RuleAction.COLUMN_DROP}),
}


class PolicyCompiler:
    """Compiles a set of governance rules into a deterministic transformation artifact."""

    __slots__ = ("_compile_count", "_compiled", "_rules")

    def __init__(self) -> None:
        self._rules: list[GovernanceRule] = []
        self._compiled: PolicyArtifact | None = None
        self._compile_count = 0

    @property
    def rule_count(self) -> int:
        return len(self._rules)

    @property
    def is_compiled(self) -> bool:
        return self._compiled is not None

    def add_rule(self, rule: GovernanceRule | dict[str, Any]) -> None:
        if self._compiled is not None:
            raise RuntimeError("policy already compiled — cannot add rules post-compilation")
        
        # FIX 1: Accept dicts and convert to GovernanceRule
        if isinstance(rule, dict):
            action = RuleAction[rule["action"]] if isinstance(rule["action"], str) else RuleAction(rule["action"])
            rule = GovernanceRule(
                rule_id=rule["rule_id"],
                action=action,
                target_table=rule["target_table"],
                target_columns=tuple(rule.get("target_columns", [])),
                condition=rule.get("condition", ""),
                priority=rule.get("priority", 0),
                metadata=rule.get("metadata", {}),
            )

        if not rule.rule_id or not rule.target_table:
            raise ValueError("rule_id and target_table are required")
        
        # FIX 2: Only require target_columns for column-specific actions
        if rule.action in (RuleAction.PII_MASK, RuleAction.COLUMN_DROP) and not rule.target_columns:
            raise ValueError(f"target_columns cannot be empty for {rule.action.name}")
            
        self._rules.append(rule)

    def add_rules_batch(self, rules: list[dict[str, Any] | GovernanceRule]) -> int:
        count = 0
        for r in rules:
            self.add_rule(r)
            count += 1
        return count

    def compile(self) -> CompileResult:
        self._compile_count += 1

        if not self._rules:
            return CompileResult(
                verdict=CompileVerdict.EMPTY_RULESET,
                error_detail="no rules provided",
            )

        conflicts = self._detect_conflicts()
        if conflicts:
            return CompileResult(
                verdict=CompileVerdict.CONFLICT_DETECTED,
                conflicts=tuple(conflicts),
                error_detail=f"{len(conflicts)} conflict(s) detected",
            )

        # Sort by priority (lower number = higher priority = executed first)
        sorted_rules = sorted(self._rules, key=lambda r: r.priority)

        transformations = []
        for i, rule in enumerate(sorted_rules):
            transformations.append(Transformation(
                step_index=i,
                action=rule.action,
                target_table=rule.target_table,
                target_columns=rule.target_columns,
                condition=rule.condition,
                source_rule_id=rule.rule_id,
                parameters=rule.metadata,
            ))

        artifact_hash = self._compute_hash(transformations)

        artifact = PolicyArtifact(
            artifact_hash=artifact_hash,
            transformations=tuple(transformations),
            source_rules=tuple(sorted_rules),
            rule_count=len(sorted_rules),
        )

        self._compiled = artifact
        return CompileResult(
            verdict=CompileVerdict.COMPILED,
            artifact=artifact,
        )

    def _detect_conflicts(self) -> list[RuleConflict]:
        conflicts = []
        rules = self._rules

        for i, a in enumerate(rules):
            for j, b in enumerate(rules):
                if i >= j:
                    continue
                if a.target_table != b.target_table:
                    continue
                
                overlap = set(a.target_columns) & set(b.target_columns)
                if not overlap:
                    continue

                # FIX 3: Use frozenset to check both orderings of the action pair
                if frozenset({a.action, b.action}) in MUTUALLY_EXCLUSIVE_ACTIONS:
                    conflicts.append(RuleConflict(
                        rule_a_id=a.rule_id,
                        rule_b_id=b.rule_id,
                        conflict_type=ConflictType.CONTRADICTORY,
                        detail=f"{a.action.name} and {b.action.name} are mutually exclusive on {overlap}",
                    ))
                    continue

                if a.action == b.action and overlap:
                    conflicts.append(RuleConflict(
                        rule_a_id=a.rule_id,
                        rule_b_id=b.rule_id,
                        conflict_type=ConflictType.REDUNDANT,
                        detail=f"redundant {a.action.name} on {overlap}",
                    ))

        return conflicts

    def _compute_hash(self, transformations: list[Transformation]) -> str:
        canonical = json.dumps([
            {
                "step": t.step_index,
                "action": t.action.name,
                "table": t.target_table,
                "columns": list(t.target_columns),
                "condition": t.condition,
                "rule": t.source_rule_id,
            }
            for t in transformations
        ], sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def export_artifact(self) -> dict[str, Any]:
        if not self._compiled:
            raise RuntimeError("policy not compiled yet")
        return {
            "hash": self._compiled.artifact_hash,
            "rule_count": self._compiled.rule_count,
            "transformations": [
                {
                    "step_index": t.step_index,
                    "action": t.action.name,
                    "table": t.target_table,
                    "columns": list(t.target_columns),
                    "condition": t.condition,
                    "source_rule_id": t.source_rule_id,
                }
                for t in self._compiled.transformations
            ],
        }

    def stats(self) -> dict[str, Any]:
        return {
            "rules_loaded": len(self._rules),
            "compiled": self._compiled is not None,
            "compile_attempts": self._compile_count,
        }


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="argus-policy-compiler",
        description="Compile governance rules into a transformation artifact.",
    )
    p.add_argument("--rules-file", type=str, required=True, help="JSON file of rules")
    p.add_argument("--json", action="store_true", help="output as JSON")
    return p


def cli_main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    compiler = PolicyCompiler()

    try:
        with open(args.rules_file, "r", encoding="utf-8") as f:
            rules = json.load(f)
        compiler.add_rules_batch(rules)
    except (OSError, json.JSONDecodeError, ValueError) as e:
        print(f"rules loading error: {e}", file=sys.stderr)
        return 1

    result = compiler.compile()

    if args.json:
        if result.compiled:
            print(json.dumps(compiler.export_artifact(), indent=2))
        else:
            print(json.dumps({
                "verdict": result.verdict.name,
                "conflicts": [
                    {"a": c.rule_a_id, "b": c.rule_b_id, "type": c.conflict_type.name, "detail": c.detail}
                    for c in result.conflicts
                ],
                "error": result.error_detail,
            }))
    else:
        if result.compiled:
            print(f"COMPILED: {result.artifact.rule_count} rules, hash={result.artifact.artifact_hash[:16]}...")
        else:
            print(f"{result.verdict.name}: {result.error_detail}")
            for c in result.conflicts:
                print(f"  conflict: {c.rule_a_id} vs {c.rule_b_id} — {c.detail}")

    return 0 if result.compiled else 2


if __name__ == "__main__":
    sys.exit(cli_main())