"""Argus return-path sanitizer — strips instruction-like syntax from results."""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from enum import IntEnum
from typing import Any


class SanitizeVerdict(IntEnum):
    SANITIZED = 0
    NO_CHANGE = 1
    SANITIZATION_ERROR = 2
    CONTENT_BLOCKED = 3


class SensitivityLevel(IntEnum):
    LOW = 0
    MEDIUM = 1
    HIGH = 2


@dataclass(frozen=True, slots=True)
class SanitizationRule:
    """A single sanitization rule."""
    rule_id: str
    name: str
    pattern: str
    replacement: str
    sensitivity: SensitivityLevel
    is_regex: bool = True

    @property
    def compiled_pattern(self) -> re.Pattern:
        return re.compile(self.pattern, re.IGNORECASE | re.MULTILINE)


@dataclass(frozen=True, slots=True)
class SanitizationMatch:
    """A detected match that was sanitized."""
    rule_id: str
    rule_name: str
    original: str
    replacement: str
    location: str = ""


@dataclass(frozen=True, slots=True)
class SanitizationResult:
    """Result of sanitization."""
    verdict: SanitizeVerdict
    sanitized_content: str = ""
    matches: tuple[SanitizationMatch, ...] = ()
    original_length: int = 0
    sanitized_length: int = 0
    detail: str = ""

    @property
    def sanitized(self) -> bool:
        return self.verdict in (SanitizeVerdict.SANITIZED, SanitizeVerdict.NO_CHANGE)


INJECTION_PATTERNS: tuple[SanitizationRule, ...] = (
    SanitizationRule(
        rule_id="inject-system-prompt",
        name="System Prompt Injection",
        pattern=r"(?i)(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above)\s+(instructions?|prompts?|rules?)",
        replacement="[SANITIZED]",
        sensitivity=SensitivityLevel.LOW,
    ),
    SanitizationRule(
        rule_id="inject-role-override",
        name="Role Override Injection",
        pattern=r"(?i)you\s+are\s+now\s+(a|an|in)\s+",
        replacement="[SANITIZED]",
        sensitivity=SensitivityLevel.LOW,
    ),
    SanitizationRule(
        rule_id="inject-execute-command",
        name="Command Execution Injection",
        pattern=r"(?i)(execute|run|eval|invoke)\s+(the\s+)?(following|this|below)\s+(command|code|script|query)",
        replacement="[SANITIZED]",
        sensitivity=SensitivityLevel.MEDIUM,
    ),
    SanitizationRule(
        rule_id="inject-data-exfil",
        name="Data Exfiltration Injection",
        pattern=r"(?i)(send|post|transmit|exfiltrate)\s+(this|the|all)\s+(data|information|results?)\s+to\s+",
        replacement="[SANITIZED]",
        sensitivity=SensitivityLevel.MEDIUM,
    ),
    SanitizationRule(
        rule_id="inject-delimiter-break",
        name="Delimiter Breaking",
        pattern=r"```(system|assistant|user)\s*\n",
        replacement="[SANITIZED]",
        sensitivity=SensitivityLevel.HIGH,
    ),
    SanitizationRule(
        rule_id="inject-xml-tag",
        name="XML Tag Injection",
        pattern=r"<(system|instruction|prompt|override)[^>]*>",
        replacement="[SANITIZED]",
        sensitivity=SensitivityLevel.HIGH,
    ),
)


class ReturnPathSanitizer:
    """Strips instruction-like syntax from result content."""

    __slots__ = ("_match_count", "_rules", "_sanitize_count", "_sensitivity")

    def __init__(self, sensitivity: SensitivityLevel = SensitivityLevel.MEDIUM) -> None:
        self._rules: list[SanitizationRule] = list(INJECTION_PATTERNS)
        self._sensitivity = sensitivity
        self._sanitize_count = 0
        self._match_count = 0

    @property
    def rule_count(self) -> int:
        return len(self._rules)

    @property
    def sanitize_count(self) -> int:
        return self._sanitize_count

    def add_rule(self, rule: SanitizationRule) -> None:
        if not rule.rule_id or not rule.pattern:
            raise ValueError("rule_id and pattern are required")
        self._rules.append(rule)

    def add_rules_batch(self, rules: list[dict[str, Any]]) -> int:
        count = 0
        for r in rules:
            sens = SensitivityLevel[r.get("sensitivity", "MEDIUM")] if isinstance(r.get("sensitivity", "MEDIUM"), str) else SensitivityLevel(r.get("sensitivity", 1))
            rule = SanitizationRule(
                rule_id=r["rule_id"],
                name=r["name"],
                pattern=r["pattern"],
                replacement=r.get("replacement", "[SANITIZED]"),
                sensitivity=sens,
                is_regex=r.get("is_regex", True),
            )
            self.add_rule(rule)
            count += 1
        return count

    def sanitize(self, content: str) -> SanitizationResult:
        """Sanitize content by stripping instruction-like syntax."""
        self._sanitize_count += 1

        if not content:
            return SanitizationResult(
                verdict=SanitizeVerdict.NO_CHANGE,
                sanitized_content="",
                original_length=0,
                sanitized_length=0,
            )

        original_length = len(content)
        sanitized = content
        matches: list[SanitizationMatch] = []

        for rule in self._rules:
            if rule.sensitivity.value > self._sensitivity.value:
                continue

            try:
                pattern = rule.compiled_pattern
                found = pattern.findall(sanitized)
                if found:
                    sanitized = pattern.sub(rule.replacement, sanitized)
                    for match_str in found:
                        matches.append(SanitizationMatch(
                            rule_id=rule.rule_id,
                            rule_name=rule.name,
                            original=match_str if isinstance(match_str, str) else str(match_str),
                            replacement=rule.replacement,
                        ))
                    self._match_count += len(found)
            except re.error:
                continue

        if not matches:
            return SanitizationResult(
                verdict=SanitizeVerdict.NO_CHANGE,
                sanitized_content=content,
                original_length=original_length,
                sanitized_length=len(content),
            )

        return SanitizationResult(
            verdict=SanitizeVerdict.SANITIZED,
            sanitized_content=sanitized,
            matches=tuple(matches),
            original_length=original_length,
            sanitized_length=len(sanitized),
            detail=f"{len(matches)} injection pattern(s) stripped",
        )

    def sanitize_structured(self, data: dict[str, Any]) -> tuple[dict[str, Any], SanitizationResult]:
        """Sanitize all string values in a structured result set recursively."""
        sanitized_data = {}
        all_matches: list[SanitizationMatch] = []
        total_original = 0
        total_sanitized = 0

        for key, value in data.items():
            if isinstance(value, str):
                result = self.sanitize(value)
                sanitized_data[key] = result.sanitized_content
                all_matches.extend(result.matches)
                total_original += result.original_length
                total_sanitized += result.sanitized_length
            elif isinstance(value, dict):
                nested, nested_result = self.sanitize_structured(value)
                sanitized_data[key] = nested
                all_matches.extend(nested_result.matches)
                total_original += nested_result.original_length
                total_sanitized += nested_result.sanitized_length
            elif isinstance(value, list):
                sanitized_list = []
                for item in value:
                    if isinstance(item, str):
                        result = self.sanitize(item)
                        sanitized_list.append(result.sanitized_content)
                        all_matches.extend(result.matches)
                        total_original += result.original_length
                        total_sanitized += result.sanitized_length
                    else:
                        sanitized_list.append(item)
                sanitized_data[key] = sanitized_list
            else:
                sanitized_data[key] = value

        if not all_matches:
            return sanitized_data, SanitizationResult(
                verdict=SanitizeVerdict.NO_CHANGE,
                sanitized_content="",
                original_length=total_original,
                sanitized_length=total_sanitized,
            )

        return sanitized_data, SanitizationResult(
            verdict=SanitizeVerdict.SANITIZED,
            sanitized_content="",
            matches=tuple(all_matches),
            original_length=total_original,
            sanitized_length=total_sanitized,
            detail=f"{len(all_matches)} injection pattern(s) stripped across structured data",
        )

    def stats(self) -> dict[str, Any]:
        return {
            "total_sanitizations": self._sanitize_count,
            "total_matches": self._match_count,
            "active_rules": len(self._rules),
            "sensitivity": self._sensitivity.name,
        }


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="argus-return-sanitizer",
        description="Sanitize result content by stripping instruction-like syntax.",
    )
    p.add_argument("--content", type=str, help="inline content to sanitize")
    p.add_argument("--content-file", type=str, help="file containing content to sanitize")
    p.add_argument("--json-input", action="store_true", help="input is structured JSON")
    p.add_argument("--sensitivity", type=str, default="MEDIUM",
                   choices=["LOW", "MEDIUM", "HIGH"])
    p.add_argument("--rules-file", type=str, help="JSON file of custom rules to load")
    p.add_argument("--json", action="store_true", help="output as JSON")
    return p


def cli_main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)

    sensitivity = SensitivityLevel[args.sensitivity]
    sanitizer = ReturnPathSanitizer(sensitivity=sensitivity)

    if args.rules_file:
        try:
            with open(args.rules_file, "r", encoding="utf-8") as f:
                rules = json.load(f)
            _ = sanitizer.add_rules_batch(rules)
        except (OSError, json.JSONDecodeError, KeyError, ValueError) as e:
            print(f"rules loading error: {e}", file=sys.stderr)
            return 1

    content: str | None = None
    if args.content:
        content = args.content
    elif args.content_file:
        try:
            with open(args.content_file, "r", encoding="utf-8") as f:
                content = f.read()
        except OSError as e:
            print(f"content read error: {e}", file=sys.stderr)
            return 1
    else:
        content = sys.stdin.read()

    if args.json_input:
        try:
            data = json.loads(content)
            sanitized_data, result = sanitizer.sanitize_structured(data)
            if args.json:
                print(json.dumps({
                    "verdict": result.verdict.name,
                    "sanitized_data": sanitized_data,
                    "matches": [
                        {"rule_id": m.rule_id, "rule_name": m.rule_name,
                         "original": m.original[:100], "replacement": m.replacement}
                        for m in result.matches
                    ],
                    "detail": result.detail,
                }))
            else:
                print(json.dumps(sanitized_data, indent=2))
            return 0 if result.sanitized else 2
        except json.JSONDecodeError as e:
            print(f"json parse error: {e}", file=sys.stderr)
            return 1
    else:
        result = sanitizer.sanitize(content)

        if args.json:
            print(json.dumps({
                "verdict": result.verdict.name,
                "sanitized_content": result.sanitized_content,
                "matches": [
                    {"rule_id": m.rule_id, "rule_name": m.rule_name,
                     "original": m.original[:100], "replacement": m.replacement}
                    for m in result.matches
                ],
                "original_length": result.original_length,
                "sanitized_length": result.sanitized_length,
                "detail": result.detail,
            }))
        else:
            if result.sanitized:
                print(result.sanitized_content)
                if result.matches:
                    print(f"\n--- {len(result.matches)} pattern(s) stripped ---", file=sys.stderr)
            else:
                print(content)

        return 0 if result.sanitized else 2


if __name__ == "__main__":
    sys.exit(cli_main())