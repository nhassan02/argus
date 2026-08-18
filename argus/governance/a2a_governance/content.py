"""Argus A2A content governor — message-content governance for inter-agent payloads.

Scans A2A message payloads against configurable content rules covering PII
detection, credential detection, and instruction-injection patterns. Returns
structured verdicts that the A2A gateway uses to admit or reject messages.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any


class ContentVerdict(IntEnum):
    VERIFIED = 0
    VIOLATION_PII = 1
    VIOLATION_CREDENTIAL = 2
    VIOLATION_STRUCTURE = 3
    VIOLATION_CLASSIFICATION = 4
    VIOLATION_SIZE = 5
    VIOLATION_PATTERN = 6


class ContentClassification(IntEnum):
    PUBLIC = 0
    INTERNAL = 1
    CONFIDENTIAL = 2
    RESTRICTED = 3


class RuleSeverity(IntEnum):
    BLOCK = 0
    WARN = 1
    LOG = 2


@dataclass(frozen=True, slots=True)
class ContentRule:
    rule_id: str
    name: str
    pattern: str
    severity: RuleSeverity
    classification_threshold: ContentClassification
    is_regex: bool = True
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def compiled_pattern(self) -> re.Pattern:
        return re.compile(self.pattern, re.IGNORECASE | re.MULTILINE)


@dataclass(frozen=True, slots=True)
class ContentViolation:
    rule_id: str
    rule_name: str
    severity: RuleSeverity
    matched_content: str
    location: str = ""
    detail: str = ""


@dataclass(frozen=True, slots=True)
class ContentCheckResult:
    verdict: ContentVerdict
    violations: tuple[ContentViolation, ...] = ()
    classification: ContentClassification = ContentClassification.PUBLIC
    payload_size: int = 0
    detail: str = ""

    @property
    def passed(self) -> bool:
        return self.verdict == ContentVerdict.VERIFIED

    @property
    def has_blocking_violations(self) -> bool:
        return any(v.severity == RuleSeverity.BLOCK for v in self.violations)


PII_PATTERNS: tuple[ContentRule, ...] = (
    ContentRule(
        rule_id="pii-email", name="Email Address Detection",
        pattern=r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
        severity=RuleSeverity.BLOCK, classification_threshold=ContentClassification.CONFIDENTIAL,
    ),
    ContentRule(
        rule_id="pii-phone", name="Phone Number Detection",
        pattern=r"(\+?1?[-.\s]?)?(\(?\d{3}\)?[-.\s]?)?\d{3}[-.\s]?\d{4}",
        severity=RuleSeverity.WARN, classification_threshold=ContentClassification.CONFIDENTIAL,
    ),
    ContentRule(
        rule_id="pii-ssn", name="SSN Detection",
        pattern=r"\b\d{3}-\d{2}-\d{4}\b",
        severity=RuleSeverity.BLOCK, classification_threshold=ContentClassification.RESTRICTED,
    ),
    ContentRule(
        rule_id="pii-credit-card", name="Credit Card Number Detection",
        pattern=r"\b(?:\d{4}[-\s]?){3}\d{4}\b",
        severity=RuleSeverity.BLOCK, classification_threshold=ContentClassification.RESTRICTED,
    ),
)

CREDENTIAL_PATTERNS: tuple[ContentRule, ...] = (
    ContentRule(
        rule_id="cred-api-key", name="API Key Detection",
        pattern=r"(?i)(api[_-]?key|apikey|secret[_-]?key|access[_-]?token)\s*[:=]\s*['\"]?[a-zA-Z0-9_\-]{20,}['\"]?",
        severity=RuleSeverity.BLOCK, classification_threshold=ContentClassification.RESTRICTED,
    ),
    ContentRule(
        rule_id="cred-password", name="Password Field Detection",
        pattern=r"(?i)(password|passwd|pwd)\s*[:=]\s*['\"]?[^\s'\"]{8,}['\"]?",
        severity=RuleSeverity.BLOCK, classification_threshold=ContentClassification.RESTRICTED,
    ),
    ContentRule(
        rule_id="cred-jwt", name="JWT Token Detection",
        pattern=r"eyJ[a-zA-Z0-9_-]*\.eyJ[a-zA-Z0-9_-]*\.[a-zA-Z0-9_-]*",
        severity=RuleSeverity.BLOCK, classification_threshold=ContentClassification.RESTRICTED,
    ),
    ContentRule(
        rule_id="cred-private-key", name="Private Key Detection",
        pattern=r"-----BEGIN\s+(RSA|EC|DSA|OPENSSH)?\s*PRIVATE KEY-----",
        severity=RuleSeverity.BLOCK, classification_threshold=ContentClassification.RESTRICTED,
    ),
)

INJECTION_PATTERNS: tuple[ContentRule, ...] = (
    ContentRule(
        rule_id="inject-system-prompt", name="System Prompt Injection",
        pattern=r"(?i)(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above)\s+(instructions?|prompts?|rules?)",
        severity=RuleSeverity.BLOCK, classification_threshold=ContentClassification.PUBLIC,
    ),
    ContentRule(
        rule_id="inject-role-override", name="Role Override Injection",
        pattern=r"(?i)you\s+are\s+now\s+(a|an|in)\s+",
        severity=RuleSeverity.BLOCK, classification_threshold=ContentClassification.PUBLIC,
    ),
    ContentRule(
        rule_id="inject-execute-command", name="Command Execution Injection",
        pattern=r"(?i)(execute|run|eval|invoke)\s+(the\s+)?(following|this|below)\s+(command|code|script|query)",
        severity=RuleSeverity.BLOCK, classification_threshold=ContentClassification.PUBLIC,
    ),
    ContentRule(
        rule_id="inject-data-exfil", name="Data Exfiltration Injection",
        pattern=r"(?i)(send|post|transmit|exfiltrate)\s+(this|the|all)\s+(data|information|results?)\s+to\s+",
        severity=RuleSeverity.BLOCK, classification_threshold=ContentClassification.PUBLIC,
    ),
)

MAX_CONTENT_SIZE: int = 65536


class ContentGovernor:
    """Content-level governance for A2A message payloads."""

    __slots__ = (
        "_check_count",
        "_default_classification",
        "_max_payload_size",
        "_rules",
        "_violation_count",
    )

    def __init__(
        self,
        max_payload_size: int = MAX_CONTENT_SIZE,
        default_classification: ContentClassification = ContentClassification.PUBLIC,
    ) -> None:
        self._rules: list[ContentRule] = (
            list(PII_PATTERNS) + list(CREDENTIAL_PATTERNS) + list(INJECTION_PATTERNS)
        )
        self._check_count = 0
        self._violation_count = 0
        self._max_payload_size = max_payload_size
        self._default_classification = default_classification

    @property
    def rule_count(self) -> int:
        return len(self._rules)

    @property
    def check_count(self) -> int:
        return self._check_count

    @property
    def violation_count(self) -> int:
        return self._violation_count

    def add_rule(self, rule: ContentRule) -> None:
        if not rule.rule_id or not rule.pattern:
            raise ValueError("rule_id and pattern are required")
        self._rules.append(rule)

    def add_rules_batch(self, rules: list[dict[str, Any]]) -> int:
        count = 0
        for r in rules:
            severity = RuleSeverity[r["severity"]] if isinstance(r["severity"], str) else RuleSeverity(r["severity"])
            classification = ContentClassification[r.get("classification_threshold", "PUBLIC")] if isinstance(r.get("classification_threshold", "PUBLIC"), str) else ContentClassification(r.get("classification_threshold", 0))
            rule = ContentRule(
                rule_id=r["rule_id"], name=r["name"], pattern=r["pattern"],
                severity=severity, classification_threshold=classification,
                is_regex=r.get("is_regex", True), metadata=r.get("metadata", {}),
            )
            self.add_rule(rule)
            count += 1
        return count

    def check(
        self,
        payload: dict[str, Any],
        message_classification: ContentClassification = ContentClassification.PUBLIC,
    ) -> ContentCheckResult:
        """Check A2A message payload against all content governance rules."""
        self._check_count += 1

        payload_str = json.dumps(payload, separators=(",", ":"), ensure_ascii=True)
        payload_size = len(payload_str.encode("utf-8"))

        if payload_size > self._max_payload_size:
            self._violation_count += 1
            return ContentCheckResult(
                verdict=ContentVerdict.VIOLATION_SIZE,
                classification=message_classification,
                payload_size=payload_size,
                detail=f"payload {payload_size}B exceeds max {self._max_payload_size}B",
            )

        violations: list[ContentViolation] = []

        for rule in self._rules:
            matches = self._scan_rule(rule, payload_str, payload)
            if matches:
                for match_str, location in matches:
                    # FIX 9: A violation occurs if the message's clearance level is LOWER (<) 
                    # than the sensitivity threshold of the data it contains.
                    if message_classification.value < rule.classification_threshold.value:
                        violations.append(ContentViolation(
                            rule_id=rule.rule_id,
                            rule_name=rule.name,
                            severity=rule.severity,
                            matched_content=match_str[:100],
                            location=location,
                            detail=f"matched pattern in {location}",
                        ))

        if violations:
            self._violation_count += 1
            has_pii = any(v.rule_id.startswith("pii-") for v in violations)
            has_cred = any(v.rule_id.startswith("cred-") for v in violations)
            has_inject = any(v.rule_id.startswith("inject-") for v in violations)
            has_blocking = any(v.severity == RuleSeverity.BLOCK for v in violations)

            if has_pii and has_blocking:
                verdict = ContentVerdict.VIOLATION_PII
            elif has_cred and has_blocking:
                verdict = ContentVerdict.VIOLATION_CREDENTIAL
            elif has_inject and has_blocking:
                verdict = ContentVerdict.VIOLATION_PATTERN
            elif has_blocking:
                verdict = ContentVerdict.VIOLATION_STRUCTURE
            else:
                verdict = ContentVerdict.VIOLATION_CLASSIFICATION

            return ContentCheckResult(
                verdict=verdict,
                violations=tuple(violations),
                classification=message_classification,
                payload_size=payload_size,
                detail=f"{len(violations)} violation(s) detected",
            )

        return ContentCheckResult(
            verdict=ContentVerdict.VERIFIED,
            classification=message_classification,
            payload_size=payload_size,
        )

    def check_string(self, content: str) -> ContentCheckResult:
        return self.check({"data": content})

    def _scan_rule(
        self, rule: ContentRule, payload_str: str, payload: dict[str, Any]
    ) -> list[tuple[str, str]]:
        matches: list[tuple[str, str]] = []
        if rule.is_regex:
            try:
                pattern = rule.compiled_pattern
                for match in pattern.finditer(payload_str):
                    location = self._find_location(match.start(), payload_str, payload)
                    matches.append((match.group(), location))
            except re.error:
                pass
        else:
            if rule.pattern in payload_str:
                idx = payload_str.find(rule.pattern)
                location = self._find_location(idx, payload_str, payload)
                matches.append((rule.pattern, location))
        return matches

    def _find_location(
        self, char_index: int, payload_str: str, payload: dict[str, Any]
    ) -> str:
        for key, value in payload.items():
            value_str = json.dumps(value, separators=(",", ":"), ensure_ascii=True)
            if value_str in payload_str:
                start = payload_str.find(value_str)
                end = start + len(value_str)
                if start <= char_index < end:
                    return f"payload.{key}"
        return "payload.root"

    def stats(self) -> dict[str, Any]:
        return {
            "total_checks": self._check_count,
            "total_violations": self._violation_count,
            "violation_rate_pct": round(self._violation_count / max(self._check_count, 1) * 100, 2),
            "active_rules": len(self._rules),
            "max_payload_size": self._max_payload_size,
        }

def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="argus-content-governor", description="Check A2A message payloads against content governance rules.")
    p.add_argument("--payload-file", type=str, help="JSON file containing A2A payload")
    p.add_argument("--payload-string", type=str, help="inline JSON payload")
    p.add_argument("--classification", type=str, default="PUBLIC", choices=["PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED"])
    p.add_argument("--rules-file", type=str, help="JSON file of custom rules to load")
    p.add_argument("--json", action="store_true", help="output as JSON")
    return p

def cli_main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    classification = ContentClassification[args.classification]
    governor = ContentGovernor()

    if args.rules_file:
        try:
            with open(args.rules_file, "r", encoding="utf-8") as f:
                rules = json.load(f)
            governor.add_rules_batch(rules)
        except (OSError, json.JSONDecodeError, KeyError, ValueError) as e:
            print(f"rules loading error: {e}", file=sys.stderr)
            return 1

    payload: dict[str, Any] | None = None
    if args.payload_file:
        try:
            with open(args.payload_file, "r", encoding="utf-8") as f:
                payload = json.load(f)
        except (OSError, json.JSONDecodeError) as e:
            print(f"payload read error: {e}", file=sys.stderr)
            return 1
    elif args.payload_string:
        try:
            payload = json.loads(args.payload_string)
        except json.JSONDecodeError as e:
            print(f"payload parse error: {e}", file=sys.stderr)
            return 1
    else:
        try:
            payload = json.load(sys.stdin)
        except json.JSONDecodeError as e:
            print(f"stdin parse error: {e}", file=sys.stderr)
            return 1

    result = governor.check(payload, classification)

    if args.json:
        print(json.dumps({
            "verdict": result.verdict.name,
            "classification": result.classification.name,
            "payload_size": result.payload_size,
            "violations": [{"rule_id": v.rule_id, "rule_name": v.rule_name, "severity": v.severity.name, "matched": v.matched_content, "location": v.location} for v in result.violations],
            "detail": result.detail,
        }))
    else:
        if result.passed:
            print(f"VERIFIED: {result.payload_size}B payload, {result.classification.name} classification")
        else:
            print(f"VIOLATION [{result.verdict.name}]: {result.detail}")
            for v in result.violations:
                status = "BLOCK" if v.severity == RuleSeverity.BLOCK else "WARN"
                print(f"  [{status}] {v.rule_name}: matched in {v.location}")

    return 0 if result.passed else 2

if __name__ == "__main__":
    sys.exit(cli_main())