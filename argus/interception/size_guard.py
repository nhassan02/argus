"""Argus size guard — raw-byte payload cap enforced before allocation."""

from __future__ import annotations

import argparse
import sys
from dataclasses import dataclass, field
from enum import IntEnum


class GuardVerdict(IntEnum):
    PASS = 0
    REJECT_SIZE = 1
    REJECT_EMPTY = 2
    REJECT_TYPE = 3


@dataclass(frozen=True, slots=True)
class GuardResult:
    verdict: GuardVerdict
    payload_size: int
    limit_applied: int
    reason: str = field(default="", compare=False)

    @property
    def passed(self) -> bool:
        return self.verdict == GuardVerdict.PASS


# Default cap derived from Step 4's Hardware Constraints — 4KB prevents
# AST-bomb allocation without blocking legitimate MCP/A2A payloads.
DEFAULT_BYTE_LIMIT: int = 4096
MINIMUM_PAYLOAD: int = 2  # JSON-RPC minimum: {}
ABSOLUTE_HARD_CEILING: int = 65536  # Never configurable above 64KB


class SizeGuard:
    """Stateless payload-size enforcer operating on raw bytes."""

    __slots__ = ("_limit", "_minimum", "_reject_count")

    def __init__(self, byte_limit: int = DEFAULT_BYTE_LIMIT) -> None:
        if byte_limit < MINIMUM_PAYLOAD:
            raise ValueError(f"limit {byte_limit} below minimum {MINIMUM_PAYLOAD}")
        if byte_limit > ABSOLUTE_HARD_CEILING:
            raise ValueError(f"limit {byte_limit} exceeds hard ceiling {ABSOLUTE_HARD_CEILING}")
        self._limit = byte_limit
        self._minimum = MINIMUM_PAYLOAD
        self._reject_count = 0

    @property
    def limit(self) -> int:
        return self._limit

    @property
    def reject_count(self) -> int:
        return self._reject_count

    def check(self, raw: bytes) -> GuardResult:
        """Evaluate raw payload bytes against size constraints."""
        if not isinstance(raw, (bytes, bytearray, memoryview)):
            self._reject_count += 1
            return GuardResult(
                verdict=GuardVerdict.REJECT_TYPE,
                payload_size=-1,
                limit_applied=self._limit,
                reason=f"expected bytes, got {type(raw).__name__}",
            )

        size = len(raw)

        if size == 0:
            self._reject_count += 1
            return GuardResult(
                verdict=GuardVerdict.REJECT_EMPTY,
                payload_size=0,
                limit_applied=self._limit,
                reason="empty payload",
            )

        if size < self._minimum:
            self._reject_count += 1
            return GuardResult(
                verdict=GuardVerdict.REJECT_SIZE,
                payload_size=size,
                limit_applied=self._limit,
                reason=f"payload {size}B below minimum {self._minimum}B",
            )

        if size > self._limit:
            self._reject_count += 1
            return GuardResult(
                verdict=GuardVerdict.REJECT_SIZE,
                payload_size=size,
                limit_applied=self._limit,
                reason=f"payload {size}B exceeds cap {self._limit}B",
            )

        return GuardResult(
            verdict=GuardVerdict.PASS,
            payload_size=size,
            limit_applied=self._limit,
        )

    def check_and_extract(self, raw: bytes) -> tuple[GuardResult, bytes | None]:
        """Combined check + extraction — returns None payload on rejection."""
        result = self.check(raw)
        if not result.passed:
            return result, None
        return result, bytes(raw)

    def batch_check(self, payloads: list[bytes]) -> list[GuardResult]:
        """Evaluate multiple payloads, useful for replay-attack batch analysis."""
        return [self.check(p) for p in payloads]

    def stats(self) -> dict[str, int]:
        return {
            "limit": self._limit,
            "total_rejections": self._reject_count,
        }


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="argus-size-guard",
        description="Check raw payload bytes against Argus size constraints.",
    )
    p.add_argument("--limit", type=int, default=DEFAULT_BYTE_LIMIT, help="byte cap")
    p.add_argument("--payload-file", type=str, help="path to binary payload file")
    p.add_argument("--payload-string", type=str, help="inline string to check")
    p.add_argument("--json", action="store_true", help="output as JSON")
    return p


def cli_main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)

    try:
        guard = SizeGuard(byte_limit=args.limit)
    except ValueError as e:
        print(f"configuration error: {e}", file=sys.stderr)
        return 1

    raw: bytes | None = None
    if args.payload_file:
        try:
            with open(args.payload_file, "rb") as f:
                raw = f.read()
        except OSError as e:
            print(f"read error: {e}", file=sys.stderr)
            return 1
    elif args.payload_string:
        raw = args.payload_string.encode("utf-8")
    else:
        # Read from stdin if no explicit source given
        raw = sys.stdin.buffer.read()

    result = guard.check(raw)

    if args.json:
        import json
        print(json.dumps({
            "verdict": result.verdict.name,
            "payload_size": result.payload_size,
            "limit": result.limit_applied,
            "reason": result.reason,
            "passed": result.passed,
        }))
    else:
        status = "PASS" if result.passed else "REJECT"
        detail = f" — {result.reason}" if result.reason else ""
        print(f"{status}: {result.payload_size}B / {result.limit_applied}B cap{detail}")

    return 0 if result.passed else 2


if __name__ == "__main__":
    sys.exit(cli_main())