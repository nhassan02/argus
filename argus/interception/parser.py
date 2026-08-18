"""Argus protocol parser — validates JSON-RPC 2.0 envelopes and routes to protocol families."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any


class ProtocolFamily(IntEnum):
    MCP = 0
    A2A = 1
    UNKNOWN = 2


class ParseVerdict(IntEnum):
    VALID = 0
    INVALID_ENVELOPE = 1
    INVALID_VERSION = 2
    MISSING_METHOD = 3
    INVALID_PARAMS = 4


@dataclass(frozen=True, slots=True)
class ParseResult:
    valid: bool
    verdict: ParseVerdict
    protocol: ProtocolFamily = ProtocolFamily.UNKNOWN
    request_id: str | int | None = None
    method: str = ""
    params: dict[str, Any] = field(default_factory=dict)
    error_detail: str = ""


class ProtocolParser:
    """Validates JSON-RPC 2.0 envelopes and classifies them into protocol families."""

    __slots__ = ("_parse_count", "_reject_count", "_strict")

    def __init__(self, strict: bool = True) -> None:
        self._strict = strict
        self._parse_count = 0
        self._reject_count = 0

    @property
    def parse_count(self) -> int:
        return self._parse_count

    @property
    def reject_count(self) -> int:
        return self._reject_count

    def parse(self, raw: bytes) -> ParseResult:
        self._parse_count += 1

        try:
            envelope = json.loads(raw)
        except json.JSONDecodeError:
            self._reject_count += 1
            return ParseResult(
                valid=False, verdict=ParseVerdict.INVALID_ENVELOPE,
                error_detail="invalid JSON syntax"
            )

        if not isinstance(envelope, dict):
            self._reject_count += 1
            return ParseResult(
                valid=False, verdict=ParseVerdict.INVALID_ENVELOPE,
                error_detail="envelope must be a JSON object"
            )

        # STRICT CHECK: jsonrpc field must exist and be exactly "2.0"
        if "jsonrpc" not in envelope or envelope.get("jsonrpc") != "2.0":
            self._reject_count += 1
            return ParseResult(
                valid=False, verdict=ParseVerdict.INVALID_VERSION,
                error_detail="missing or invalid jsonrpc version (must be '2.0')"
            )

        method = envelope.get("method", "")
        if not isinstance(method, str) or not method:
            self._reject_count += 1
            return ParseResult(
                valid=False, verdict=ParseVerdict.MISSING_METHOD,
                error_detail="missing or empty method field"
            )

        params = envelope.get("params", {})
        if not isinstance(params, dict):
            self._reject_count += 1
            return ParseResult(
                valid=False, verdict=ParseVerdict.INVALID_PARAMS,
                error_detail="params must be a JSON object"
            )

        protocol = ProtocolFamily.UNKNOWN
        if method.startswith("tools/") or method in ("ping", "tools/list"):
            protocol = ProtocolFamily.MCP
        elif method.startswith("a2a/"):
            protocol = ProtocolFamily.A2A

        return ParseResult(
            valid=True,
            verdict=ParseVerdict.VALID,
            protocol=protocol,
            request_id=envelope.get("id"),
            method=method,
            params=params,
        )

    def stats(self) -> dict[str, Any]:
        return {
            "total_parses": self._parse_count,
            "total_rejections": self._reject_count,
            "rejection_rate_pct": round(self._reject_count / max(self._parse_count, 1) * 100, 2),
        }


def cli_main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="argus-parser", description="Parse and validate JSON-RPC envelopes.")
    p.add_argument("--payload-string", type=str, help="inline JSON payload")
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)

    parser = ProtocolParser()
    raw = args.payload_string.encode("utf-8") if args.payload_string else sys.stdin.buffer.read()
    result = parser.parse(raw)

    if args.json:
        print(json.dumps({
            "valid": result.valid, "verdict": result.verdict.name,
            "protocol": result.protocol.name, "method": result.method, "error": result.error_detail
        }))
    else:
        if result.valid:
            print(f"VALID: {result.protocol.name} / {result.method}")
        else:
            print(f"REJECTED [{result.verdict.name}]: {result.error_detail}")

    return 0 if result.valid else 2

if __name__ == "__main__":
    sys.exit(cli_main())