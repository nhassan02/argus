"""Argus A2A Gateway — orchestrates the full interception pipeline for A2A messages.

Composes: size_guard → parser → replay → capability → identity → content governance.
The content governor scans the entire params dictionary for PII, credentials,
and injection patterns regardless of which key they appear under.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any

from argus.governance.a2a_governance.capability import (
    CapabilityGovernor,
    CapabilityGrant,  # <--- FIX 1: Added missing import
    CapabilityScope,
)
from argus.governance.a2a_governance.content import (
    ContentClassification,
    ContentGovernor,
)
from argus.interception.parser import ProtocolFamily, ProtocolParser
from argus.interception.replay import ReplayGuard
from argus.interception.size_guard import SizeGuard


class A2AVerdict(IntEnum):
    ADMITTED = 0
    REJECTED_SIZE = 1
    REJECTED_PARSE = 2
    REJECTED_REPLAY = 3
    REJECTED_CAPABILITY = 4
    REJECTED_IDENTITY = 5
    REJECTED_CONTENT = 6
    REJECTED_PROTOCOL = 7


@dataclass(frozen=True, slots=True)
class A2ARequest:
    """A fully validated A2A message cleared for governance evaluation."""
    request_id: str | int | None
    method: str
    params: dict[str, Any]
    source_agent: str
    target_agent: str
    capability: str
    ingress_timestamp: float = field(default_factory=time.monotonic)
    validation_latency_us: float = 0.0


@dataclass(frozen=True, slots=True)
class A2ARejection:
    """Terminal rejection with audit detail."""
    verdict: A2AVerdict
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


class A2AGateway:
    """Sequential composition: size_guard → parser → replay → capability → identity → content."""

    __slots__ = (
        "_admitted_count",
        "_agent_registry",
        "_capability_governor",
        "_content_governor",
        "_grant_registry",
        "_parser",
        "_rejected_count",
        "_replay_guard",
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
        self._capability_governor = CapabilityGovernor()
        self._content_governor = ContentGovernor()
        self._admitted_count = 0
        self._rejected_count = 0
        self._total_latency_us = 0.0
        self._agent_registry: dict[str, str] = {}
        self._grant_registry: dict[str, dict[str, float]] = {}

    @property
    def admitted_count(self) -> int:
        return self._admitted_count

    @property
    def rejected_count(self) -> int:
        return self._rejected_count

    def register_agent(self, agent_id: str, public_key: str) -> None:
        """Register an agent in the gateway's identity registry."""
        self._agent_registry[agent_id] = public_key
        self._capability_governor.register_agent(agent_id, public_key)

    def grant_capability(
        self,
        grantor_id: str,
        grantee_id: str,
        capability: str,
        scope: CapabilityScope = CapabilityScope.READ,
        ttl_seconds: float = 0.0,
    ) -> CapabilityGrant:  # <--- FIX 2: Changed return type from None to CapabilityGrant
        """Issue a capability grant between two registered agents."""
        grant = self._capability_governor.grant_capability(
            grantor_id, grantee_id, capability, scope, ttl_seconds
        )
        key = f"{grantee_id}|{grantor_id}|{capability}"
        self._grant_registry[key] = {
            "grant_id": grant.grant_id,
            "expires_at": grant.expires_at,
        }
        return grant  # <--- FIX 3: Added the missing return statement

    def revoke_grant(self, grant_id: str) -> bool:
        """Revoke a specific capability grant."""
        return self._capability_governor.revoke_grant(grant_id)

    def intercept(
        self, raw: bytes
    ) -> tuple[A2AVerdict, A2ARequest | None, A2ARejection | None]:
        """Run the full A2A interception pipeline."""
        t0 = time.monotonic()

        # Stage 1: raw byte size
        guard_result = self._size_guard.check(raw)
        if not guard_result.passed:
            self._rejected_count += 1
            rej = A2ARejection(
                verdict=A2AVerdict.REJECTED_SIZE,
                error_code=-32000,
                message=f"payload rejected at size guard: {guard_result.reason}",
                stage="size_guard",
                raw_size=guard_result.payload_size,
            )
            return A2AVerdict.REJECTED_SIZE, None, rej

        # Stage 2: JSON-RPC envelope validation
        parse_result = self._parser.parse(raw)
        if not parse_result.valid:
            self._rejected_count += 1
            rej = A2ARejection(
                verdict=A2AVerdict.REJECTED_PARSE,
                error_code=int(parse_result.verdict),
                message=f"envelope validation failed: {parse_result.error_detail}",
                stage="parser",
                raw_size=len(raw),
            )
            return A2AVerdict.REJECTED_PARSE, None, rej

        # A2A Gateway only admits A2A-family requests
        if parse_result.protocol != ProtocolFamily.A2A:
            self._rejected_count += 1
            rej = A2ARejection(
                verdict=A2AVerdict.REJECTED_PROTOCOL,
                error_code=-32601,
                message=f"expected A2A protocol, got {parse_result.protocol.name}",
                stage="protocol_check",
                raw_size=len(raw),
            )
            return A2AVerdict.REJECTED_PROTOCOL, None, rej

        # Stage 3: replay detection
        replay_result = self._replay_guard.check(
            parse_result.request_id, parse_result.method, parse_result.params
        )
        if not replay_result.is_fresh:
            self._rejected_count += 1
            rej = A2ARejection(
                verdict=A2AVerdict.REJECTED_REPLAY,
                error_code=-32001,
                message=f"replay detected: {replay_result.detail}",
                stage="replay_guard",
                raw_size=len(raw),
            )
            return A2AVerdict.REJECTED_REPLAY, None, rej

        # Extract A2A-specific fields
        source_agent = parse_result.params.get("source_agent", "")
        target_agent = parse_result.params.get("target_agent", "")
        capability = parse_result.params.get("capability", "")

        # Stage 4: identity verification
        if source_agent not in self._agent_registry:
            self._rejected_count += 1
            rej = A2ARejection(
                verdict=A2AVerdict.REJECTED_IDENTITY,
                error_code=-32004,
                message=f"source agent '{source_agent}' not registered",
                stage="identity",
                raw_size=len(raw),
            )
            return A2AVerdict.REJECTED_IDENTITY, None, rej

        if target_agent not in self._agent_registry:
            self._rejected_count += 1
            rej = A2ARejection(
                verdict=A2AVerdict.REJECTED_IDENTITY,
                error_code=-32004,
                message=f"target agent '{target_agent}' not registered",
                stage="identity",
                raw_size=len(raw),
            )
            return A2AVerdict.REJECTED_IDENTITY, None, rej

        # Stage 5: capability verification
        if capability:
            cap_result = self._capability_governor.check_capability(
                source_agent, target_agent, capability
            )
            if not cap_result.verified:
                self._rejected_count += 1
                rej = A2ARejection(
                    verdict=A2AVerdict.REJECTED_CAPABILITY,
                    error_code=-32005,
                    message=f"capability check failed: {cap_result.detail}",
                    stage="capability",
                    raw_size=len(raw),
                )
                return A2AVerdict.REJECTED_CAPABILITY, None, rej

        # Stage 6: content governance — scan the ENTIRE params dict
        content_result = self._content_governor.check(
            parse_result.params, ContentClassification.PUBLIC
        )
        if not content_result.passed:
            self._rejected_count += 1
            rej = A2ARejection(
                verdict=A2AVerdict.REJECTED_CONTENT,
                error_code=-32006,
                message=f"content violation: {content_result.detail}",
                stage="content",
                raw_size=len(raw),
            )
            return A2AVerdict.REJECTED_CONTENT, None, rej

        elapsed_us = (time.monotonic() - t0) * 1_000_000
        self._total_latency_us += elapsed_us
        self._admitted_count += 1

        req = A2ARequest(
            request_id=parse_result.request_id,
            method=parse_result.method,
            params=parse_result.params,
            source_agent=source_agent,
            target_agent=target_agent,
            capability=capability,
            validation_latency_us=elapsed_us,
        )

        return A2AVerdict.ADMITTED, req, None

    def _parse_scope(self, scope_str: str) -> CapabilityScope:
        """Parse a scope string into a CapabilityScope enum."""
        return CapabilityScope[scope_str.upper()]

    def stats(self) -> dict[str, object]:
        total = self._admitted_count + self._rejected_count
        return {
            "admitted": self._admitted_count,
            "rejected": self._rejected_count,
            "total_processed": total,
            "rejection_rate_pct": round(self._rejected_count / max(total, 1) * 100, 2),
            "avg_validation_latency_us": round(
                self._total_latency_us / max(self._admitted_count, 1), 1
            ),
            "registered_agents": len(self._agent_registry),
            "active_grants": len(self._grant_registry),
            "size_guard": self._size_guard.stats(),
            "parser": self._parser.stats(),
            "replay_guard": self._replay_guard.stats(),
            "capability_governor": self._capability_governor.stats(),
            "content_governor": self._content_governor.stats(),
        }


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="argus-a2a-gateway",
        description="Intercept and validate A2A messages through the full pipeline.",
    )
    p.add_argument("--payload-file", type=str, help="binary payload file to intercept")
    p.add_argument("--payload-string", type=str, help="inline JSON-RPC payload")
    p.add_argument("--register-agents", type=str, help="JSON file of agent registrations")
    p.add_argument("--register-grants", type=str, help="JSON file of capability grants")
    p.add_argument("--byte-limit", type=int, default=4096)
    p.add_argument("--json", action="store_true")
    return p


def cli_main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)

    gateway = A2AGateway(byte_limit=args.byte_limit)

    if args.register_agents:
        try:
            with open(args.register_agents, "r", encoding="utf-8") as f:
                agents = json.load(f)
            for agent_id, data in agents.items():
                gateway.register_agent(agent_id, data.get("public_key", ""))
            print(f"registered {len(agents)} agents")
        except (OSError, json.JSONDecodeError) as e:
            print(f"agent registration error: {e}", file=sys.stderr)
            return 1

    if args.register_grants:
        try:
            with open(args.register_grants, "r", encoding="utf-8") as f:
                grants = json.load(f)
            for g in grants:
                scope = CapabilityScope[g.get("scope", "READ")]
                gateway.grant_capability(
                    g["grantor"], g["grantee"], g["capability"], scope,
                    ttl_seconds=g.get("ttl_seconds", 0.0),
                )
            print(f"issued {len(grants)} grants")
        except (OSError, json.JSONDecodeError, KeyError) as e:
            print(f"grant registration error: {e}", file=sys.stderr)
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

    verdict, request, rejection = gateway.intercept(raw)

    if args.json:
        if request:
            print(json.dumps({
                "verdict": verdict.name,
                "request_id": request.request_id,
                "source": request.source_agent,
                "target": request.target_agent,
                "capability": request.capability,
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
            print(f"{verdict.name}: {request.source_agent} → {request.target_agent} [{request.capability}] ({request.validation_latency_us:.0f}µs)")
        elif rejection:
            print(f"REJECTED [{rejection.stage}]: {rejection.message}")

    return 0 if verdict == A2AVerdict.ADMITTED else 2


if __name__ == "__main__":
    sys.exit(cli_main())