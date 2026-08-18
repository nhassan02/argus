"""Argus MCP Gateway — orchestrates the full interception pipeline for MCP tools/call.

Redesigned per the whitelist-with-graduated-response model: default-deny
everything not on the boot-time query allowlist, return masked data for
authenticated agents with minor structural mistakes, block everything else.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any

from argus.interception.parser import ProtocolFamily, ProtocolParser
from argus.interception.replay import ReplayGuard
from argus.interception.schema_lock import SchemaLock
from argus.interception.size_guard import SizeGuard


class GatewayVerdict(IntEnum):
    ADMITTED = 0
    ADMITTED_MASKED = 1
    REJECTED_SIZE = 2
    REJECTED_PARSE = 3
    REJECTED_REPLAY = 4
    REJECTED_SCHEMA = 5
    REJECTED_PROTOCOL = 6
    REJECTED_UNGOVERNED = 7
    REJECTED_ALLOWLIST = 8


class QueryMatchType(IntEnum):
    EXACT = 0
    CLOSE = 1
    NONE = 2


@dataclass(frozen=True, slots=True)
class GovernedRequest:
    """Fully validated request cleared for governance evaluation."""
    request_id: str | int | None
    method: str
    params: dict[str, Any]
    protocol: ProtocolFamily
    tool_name: str
    tool_schema_hash: str
    query_match: QueryMatchType = QueryMatchType.EXACT
    ingress_timestamp: float = field(default_factory=time.monotonic)
    validation_latency_us: float = 0.0


@dataclass(frozen=True, slots=True)
class GatewayRejection:
    """Terminal rejection with enough detail for audit logging."""
    verdict: GatewayVerdict
    error_code: int
    message: str
    stage: str
    raw_size: int = 0

    def to_jsonrpc_error(self, request_id: str | int | None = None) -> dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "error": {"code": self.error_code, "message": self.message},
            "id": request_id,
        }


class QueryAllowlist:
    """Boot-time allowlist of approved query patterns."""

    __slots__ = ("_locked", "_match_count", "_patterns", "_reject_count")

    def __init__(self) -> None:
        self._patterns: dict[str, str] = {}
        self._locked = False
        self._match_count = 0
        self._reject_count = 0

    @property
    def locked(self) -> bool:
        return self._locked

    @property
    def pattern_count(self) -> int:
        return len(self._patterns)

    def register(self, pattern_id: str, pattern: str) -> None:
        if self._locked:
            raise RuntimeError("allowlist already locked — registration closed")
        if not pattern_id or not pattern:
            raise ValueError("pattern_id and pattern are required")
        self._patterns[pattern_id] = pattern

    def register_batch(self, patterns: dict[str, str]) -> int:
        count = 0
        for pid, pat in patterns.items():
            self.register(pid, pat)
            count += 1
        return count

    def engage_lock(self) -> int:
        if self._locked:
            raise RuntimeError("allowlist already locked")
        if not self._patterns:
            raise RuntimeError("cannot engage lock with empty allowlist")
        self._locked = True
        return len(self._patterns)

    def match(self, query: str) -> tuple[QueryMatchType, str]:
        self._match_count += 1
        if not self._locked:
            return QueryMatchType.NONE, ""

        normalized = self._normalize(query)

        for pattern_id, pattern in self._patterns.items():
            if self._normalize(pattern) == normalized:
                return QueryMatchType.EXACT, pattern_id

        for pattern_id, pattern in self._patterns.items():
            if self._is_close_match(normalized, self._normalize(pattern)):
                return QueryMatchType.CLOSE, pattern_id

        self._reject_count += 1
        return QueryMatchType.NONE, ""

    def _normalize(self, sql: str) -> str:
        sql = sql.strip().rstrip(";").lower()
        sql = re.sub(r"\s+", " ", sql)
        return sql

    def _is_close_match(self, query: str, pattern: str) -> bool:
        structural_keywords = ["select", "from", "where", "join", "group by", "order by", "limit"]
        query_keywords = [kw for kw in structural_keywords if kw in query]
        pattern_keywords = [kw for kw in structural_keywords if kw in pattern]

        if query_keywords != pattern_keywords:
            return False

        query_tokens = set(query.split())
        pattern_tokens = set(pattern.split())

        if not pattern_tokens:
            return False

        overlap = len(query_tokens & pattern_tokens)
        similarity = overlap / len(pattern_tokens)
        return similarity >= 0.70

    def stats(self) -> dict[str, Any]:
        return {
            "locked": self._locked,
            "patterns_registered": len(self._patterns),
            "total_matches": self._match_count,
            "total_rejections": self._reject_count,
        }


class MCPGateway:
    """Sequential composition: size_guard → parser → replay → schema_lock → allowlist."""

    __slots__ = (
        "_admitted_count",
        "_admitted_masked_count",
        "_allowlist",
        "_parser",
        "_rejected_count",
        "_replay_guard",
        "_schema_lock",
        "_size_guard",
        "_total_latency_us",
    )

    def __init__(
        self,
        byte_limit: int = 4096,
        replay_window: float = 300.0,
        strict_protocol: bool = True,
    ) -> None:
        self._size_guard = SizeGuard(byte_limit=byte_limit)
        self._parser = ProtocolParser(strict=strict_protocol)
        self._replay_guard = ReplayGuard(window_seconds=replay_window)
        self._schema_lock = SchemaLock()
        self._allowlist = QueryAllowlist()
        self._admitted_count = 0
        self._admitted_masked_count = 0
        self._rejected_count = 0
        self._total_latency_us = 0.0

    @property
    def schema_lock(self) -> SchemaLock:
        return self._schema_lock

    @property
    def allowlist(self) -> QueryAllowlist:
        return self._allowlist

    @property
    def admitted_count(self) -> int:
        return self._admitted_count

    @property
    def admitted_masked_count(self) -> int:
        return self._admitted_masked_count

    @property
    def rejected_count(self) -> int:
        return self._rejected_count

    def register_tools(self, tools: dict[str, dict[str, Any]]) -> int:
        count = self._schema_lock.register_batch(tools)
        self._schema_lock.engage_lock()
        return count

    def register_allowlist(self, patterns: dict[str, str]) -> int:
        count = self._allowlist.register_batch(patterns)
        self._allowlist.engage_lock()
        return count

    def intercept(
        self,
        raw: bytes,
        agent_authenticated: bool = False,
    ) -> tuple[GatewayVerdict, GovernedRequest | None, GatewayRejection | None]:
        t0 = time.monotonic()

        # Stage 1: raw byte size
        guard_result = self._size_guard.check(raw)
        if not guard_result.passed:
            self._rejected_count += 1
            rej = GatewayRejection(
                verdict=GatewayVerdict.REJECTED_SIZE,
                error_code=-32000,
                message=f"payload rejected at size guard: {guard_result.reason}",
                stage="size_guard",
                raw_size=guard_result.payload_size,
            )
            return GatewayVerdict.REJECTED_SIZE, None, rej

        # Stage 2: JSON-RPC envelope validation
        parse_result = self._parser.parse(raw)
        if not parse_result.valid:
            self._rejected_count += 1
            rej = GatewayRejection(
                verdict=GatewayVerdict.REJECTED_PARSE,
                error_code=int(parse_result.verdict),
                message=f"envelope validation failed: {parse_result.error_detail}",
                stage="parser",
                raw_size=len(raw),
            )
            return GatewayVerdict.REJECTED_PARSE, None, rej

        if parse_result.protocol != ProtocolFamily.MCP:
            self._rejected_count += 1
            rej = GatewayRejection(
                verdict=GatewayVerdict.REJECTED_PROTOCOL,
                error_code=-32601,
                message=f"expected MCP protocol, got {parse_result.protocol.name}",
                stage="protocol_check",
                raw_size=len(raw),
            )
            return GatewayVerdict.REJECTED_PROTOCOL, None, rej

        # Stage 3: replay detection
        replay_result = self._replay_guard.check(
            parse_result.request_id, parse_result.method, parse_result.params
        )
        if not replay_result.is_fresh:
            self._rejected_count += 1
            rej = GatewayRejection(
                verdict=GatewayVerdict.REJECTED_REPLAY,
                error_code=-32001,
                message=f"replay detected: {replay_result.detail}",
                stage="replay_guard",
                raw_size=len(raw),
            )
            return GatewayVerdict.REJECTED_REPLAY, None, rej

        # Stage 4: schema lock verification
        tool_name = ""
        tool_hash = ""
        if parse_result.method == "tools/call":
            tool_name = parse_result.params.get("name", "")
            tool_schema = parse_result.params.get("schema", {})
            if tool_name and tool_schema:
                lock_result = self._schema_lock.verify(tool_name, tool_schema)
                if not lock_result.verified:
                    self._rejected_count += 1
                    code = -32002 if lock_result.rug_pull else -32003
                    rej = GatewayRejection(
                        verdict=GatewayVerdict.REJECTED_SCHEMA,
                        error_code=code,
                        message=f"schema lock failure: {lock_result.detail}",
                        stage="schema_lock",
                        raw_size=len(raw),
                    )
                    return GatewayVerdict.REJECTED_SCHEMA, None, rej
                tool_hash = lock_result.actual_hash

        # Stage 5: query allowlist check
        query_match = QueryMatchType.EXACT
        if parse_result.method == "tools/call":
            sql = parse_result.params.get("arguments", {}).get("sql", "")
            # FIX: Removed `if sql:` guard so empty strings are evaluated and rejected
            match_type, _pattern_id = self._allowlist.match(sql)

            if match_type == QueryMatchType.NONE:
                self._rejected_count += 1
                rej = GatewayRejection(
                    verdict=GatewayVerdict.REJECTED_ALLOWLIST,
                    error_code=-32007,
                    message="query not on allowlist — default-deny applied",
                    stage="allowlist",
                    raw_size=len(raw),
                )
                return GatewayVerdict.REJECTED_ALLOWLIST, None, rej

            if match_type == QueryMatchType.CLOSE:
                if agent_authenticated:
                    query_match = QueryMatchType.CLOSE
                else:
                    self._rejected_count += 1
                    rej = GatewayRejection(
                        verdict=GatewayVerdict.REJECTED_ALLOWLIST,
                        error_code=-32007,
                        message="close match requires authentication — default-deny applied",
                        stage="allowlist",
                        raw_size=len(raw),
                    )
                    return GatewayVerdict.REJECTED_ALLOWLIST, None, rej

        elapsed_us = (time.monotonic() - t0) * 1_000_000
        self._total_latency_us += elapsed_us

        if query_match == QueryMatchType.CLOSE:
            self._admitted_masked_count += 1
        else:
            self._admitted_count += 1

        req = GovernedRequest(
            request_id=parse_result.request_id,
            method=parse_result.method,
            params=parse_result.params,
            protocol=parse_result.protocol,
            tool_name=tool_name,
            tool_schema_hash=tool_hash,
            query_match=query_match,
            validation_latency_us=elapsed_us,
        )

        if query_match == QueryMatchType.CLOSE:
            return GatewayVerdict.ADMITTED_MASKED, req, None
        return GatewayVerdict.ADMITTED, req, None

    def stats(self) -> dict[str, object]:
        total = self._admitted_count + self._admitted_masked_count + self._rejected_count
        return {
            "admitted": self._admitted_count,
            "admitted_masked": self._admitted_masked_count,
            "rejected": self._rejected_count,
            "total_processed": total,
            "rejection_rate_pct": round(self._rejected_count / max(total, 1) * 100, 2),
            "masked_rate_pct": round(self._admitted_masked_count / max(total, 1) * 100, 2),
            "avg_validation_latency_us": round(
                self._total_latency_us / max(self._admitted_count + self._admitted_masked_count, 1), 1
            ),
            "size_guard": self._size_guard.stats(),
            "parser": self._parser.stats(),
            "replay_guard": self._replay_guard.stats(),
            "schema_lock": self._schema_lock.stats(),
            "allowlist": self._allowlist.stats(),
        }


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="argus-mcp-gateway",
        description="Intercept and validate MCP tools/call requests through the full pipeline.",
    )
    p.add_argument("--payload-file", type=str, help="binary payload file to intercept")
    p.add_argument("--payload-string", type=str, help="inline JSON-RPC payload")
    p.add_argument("--register-tools", type=str, help="JSON file of tool schemas to lock")
    p.add_argument("--register-allowlist", type=str, help="JSON file of query patterns to allowlist")
    p.add_argument("--authenticated", action="store_true", help="simulate authenticated agent")
    p.add_argument("--byte-limit", type=int, default=4096)
    p.add_argument("--json", action="store_true")
    return p


def cli_main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    gateway = MCPGateway(byte_limit=args.byte_limit)

    if args.register_tools:
        try:
            with open(args.register_tools, "r", encoding="utf-8") as f:
                tools = json.load(f)
            count = gateway.register_tools(tools)
            print(f"locked {count} tool schemas")
        except (OSError, json.JSONDecodeError, RuntimeError) as e:
            print(f"tool registration error: {e}", file=sys.stderr)
            return 1

    if args.register_allowlist:
        try:
            with open(args.register_allowlist, "r", encoding="utf-8") as f:
                patterns = json.load(f)
            count = gateway.register_allowlist(patterns)
            print(f"locked {count} allowlist patterns")
        except (OSError, json.JSONDecodeError, RuntimeError) as e:
            print(f"allowlist registration error: {e}", file=sys.stderr)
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
        raw = sys.stdin.buffer.read()

    verdict, request, rejection = gateway.intercept(raw, agent_authenticated=args.authenticated)

    if args.json:
        if request:
            print(json.dumps({
                "verdict": verdict.name,
                "request_id": request.request_id,
                "method": request.method,
                "tool_name": request.tool_name,
                "query_match": request.query_match.name,
                "latency_us": round(request.validation_latency_us, 1),
            }))
        elif rejection:
            print(json.dumps({
                "verdict": verdict.name,
                "error_code": rejection.error_code,
                "message": rejection.message,
                "stage": rejection.stage,
            }))
    else:
        if request:
            match_str = f" match={request.query_match.name}" if request.query_match != QueryMatchType.EXACT else ""
            print(f"{verdict.name}: {request.method} tool={request.tool_name}{match_str} ({request.validation_latency_us:.0f}µs)")
        elif rejection:
            print(f"REJECTED [{rejection.stage}]: {rejection.message}")

    return 0 if verdict in (GatewayVerdict.ADMITTED, GatewayVerdict.ADMITTED_MASKED) else 2


if __name__ == "__main__":
    sys.exit(cli_main())