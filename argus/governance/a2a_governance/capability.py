"""Argus A2A capability governor — identity and capability-based authorization for inter-agent communication."""

from __future__ import annotations

import argparse
import hashlib
import json
import secrets
import sys
import time
from dataclasses import dataclass
from enum import IntEnum
from typing import Any


class CapabilityScope(IntEnum):
    READ = 0
    WRITE = 1
    EXECUTE = 2
    ADMIN = 3


class CapabilityVerdict(IntEnum):
    VERIFIED = 0
    DENIED_NO_GRANT = 1
    DENIED_REVOKED = 2
    DENIED_EXPIRED = 3
    DENIED_SCOPE = 4
    DENIED_IDENTITY = 5


@dataclass(frozen=True, slots=True)
class CapabilityGrant:
    grant_id: str
    grantor_id: str
    grantee_id: str
    capability: str
    scope: CapabilityScope
    issued_at: float
    expires_at: float
    revoked: bool = False


@dataclass(frozen=True, slots=True)
class CapabilityCheckResult:
    verdict: CapabilityVerdict
    grant_id: str = ""
    scope: CapabilityScope = CapabilityScope.READ
    detail: str = ""

    @property
    def verified(self) -> bool:
        return self.verdict == CapabilityVerdict.VERIFIED


class CapabilityGovernor:
    """Manages agent identities and capability grants for A2A governance."""

    __slots__ = (
        "_agents",
        "_check_count",
        "_deny_count",
        "_grant_count",
        "_grants",
        "_revoke_count",
        "_secret_key",
    )

    def __init__(self, secret_key: str = "argus-default-capability-key") -> None:
        if not secret_key or len(secret_key) < 16:
            raise ValueError("secret_key must be at least 16 characters")
        self._agents: dict[str, str] = {}
        self._grants: dict[str, list[CapabilityGrant]] = {}
        self._secret_key = secret_key
        self._grant_count = 0
        self._revoke_count = 0
        self._check_count = 0
        self._deny_count = 0

    @property
    def agent_count(self) -> int:
        return len(self._agents)

    @property
    def grant_count(self) -> int:
        return self._grant_count

    def register_agent(self, agent_id: str, public_key: str) -> None:
        if not agent_id or not public_key:
            raise ValueError("agent_id and public_key are required")
        self._agents[agent_id] = public_key

    def register_agents_batch(self, agents: dict[str, str]) -> int:
        count = 0
        for aid, pk in agents.items():
            self.register_agent(aid, pk)
            count += 1
        return count

    def grant_capability(
        self,
        grantor_id: str,
        grantee_id: str,
        capability: str,
        scope: CapabilityScope = CapabilityScope.READ,
        ttl_seconds: float = 0.0,
    ) -> CapabilityGrant:
        if grantor_id not in self._agents:
            raise ValueError(f"grantor '{grantor_id}' not registered")
        if grantee_id not in self._agents:
            raise ValueError(f"grantee '{grantee_id}' not registered")
        if not capability:
            raise ValueError("capability is required")

        now = time.monotonic()
        expires_at = now + ttl_seconds if ttl_seconds > 0 else 0.0

        grant_id = hashlib.sha256(
            f"{grantor_id}|{grantee_id}|{capability}|{now}|{secrets.token_hex(8)}".encode()
        ).hexdigest()[:16]

        grant = CapabilityGrant(
            grant_id=grant_id,
            grantor_id=grantor_id,
            grantee_id=grantee_id,
            capability=capability,
            scope=scope,
            issued_at=now,
            expires_at=expires_at,
        )

        if grantee_id not in self._grants:
            self._grants[grantee_id] = []
        self._grants[grantee_id].append(grant)
        self._grant_count += 1

        return grant

    def revoke_grant(self, grant_id: str) -> bool:
        self._revoke_count += 1
        for grantee_id, grants in self._grants.items():
            for i, grant in enumerate(grants):
                if grant.grant_id == grant_id:
                    revoked_grant = CapabilityGrant(
                        grant_id=grant.grant_id,
                        grantor_id=grant.grantor_id,
                        grantee_id=grant.grantee_id,
                        capability=grant.capability,
                        scope=grant.scope,
                        issued_at=grant.issued_at,
                        expires_at=grant.expires_at,
                        revoked=True,
                    )
                    self._grants[grantee_id][i] = revoked_grant
                    return True
        return False

    def check_capability(
        self,
        grantee_id: str,
        grantor_id: str,
        capability: str,
        required_scope: CapabilityScope = CapabilityScope.READ,
    ) -> CapabilityCheckResult:
        self._check_count += 1

        if grantee_id not in self._agents:
            self._deny_count += 1
            return CapabilityCheckResult(
                verdict=CapabilityVerdict.DENIED_IDENTITY,
                detail=f"grantee '{grantee_id}' not registered",
            )
        if grantor_id not in self._agents:
            self._deny_count += 1
            return CapabilityCheckResult(
                verdict=CapabilityVerdict.DENIED_IDENTITY,
                detail=f"grantor '{grantor_id}' not registered",
            )

        grants = self._grants.get(grantee_id, [])
        for grant in grants:
            if grant.grantor_id == grantor_id and grant.capability == capability:
                if grant.revoked:
                    self._deny_count += 1
                    return CapabilityCheckResult(
                        verdict=CapabilityVerdict.DENIED_REVOKED,
                        grant_id=grant.grant_id,
                        detail=f"grant {grant.grant_id} has been revoked",
                    )
                
                # FIX 11: Add expiration check
                if grant.expires_at > 0 and time.monotonic() > grant.expires_at:
                    self._deny_count += 1
                    return CapabilityCheckResult(
                        verdict=CapabilityVerdict.DENIED_EXPIRED,
                        grant_id=grant.grant_id,
                        detail=f"grant {grant.grant_id} has expired",
                    )

                if grant.scope.value < required_scope.value:
                    self._deny_count += 1
                    return CapabilityCheckResult(
                        verdict=CapabilityVerdict.DENIED_SCOPE,
                        grant_id=grant.grant_id,
                        scope=grant.scope,
                        detail=f"grant scope {grant.scope.name} insufficient for required {required_scope.name}",
                    )

                return CapabilityCheckResult(
                    verdict=CapabilityVerdict.VERIFIED,
                    grant_id=grant.grant_id,
                    scope=grant.scope,
                )

        self._deny_count += 1
        return CapabilityCheckResult(
            verdict=CapabilityVerdict.DENIED_NO_GRANT,
            detail=f"no active grant for '{grantee_id}' to '{capability}' from '{grantor_id}'",
        )

    def stats(self) -> dict[str, Any]:
        return {
            "registered_agents": len(self._agents),
            "total_grants": self._grant_count,
            "total_revocations": self._revoke_count,
            "total_checks": self._check_count,
            "total_denials": self._deny_count,
            "denial_rate_pct": round(self._deny_count / max(self._check_count, 1) * 100, 2),
        }

def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="argus-capability-governor", description="Manage agent identities and capability grants.")
    sub = p.add_subparsers(dest="command")
    
    reg = sub.add_parser("register", help="register an agent")
    reg.add_argument("--agent-id", type=str, required=True)
    reg.add_argument("--public-key", type=str, required=True)
    
    grant = sub.add_parser("grant", help="issue a capability grant")
    grant.add_argument("--grantor", type=str, required=True)
    grant.add_argument("--grantee", type=str, required=True)
    grant.add_argument("--capability", type=str, required=True)
    grant.add_argument("--scope", type=str, default="READ", choices=["READ", "WRITE", "EXECUTE", "ADMIN"])
    grant.add_argument("--ttl", type=float, default=0.0)
    
    check = sub.add_parser("check", help="check a capability")
    check.add_argument("--grantor", type=str, required=True)
    check.add_argument("--grantee", type=str, required=True)
    check.add_argument("--capability", type=str, required=True)
    
    p.add_argument("--json", action="store_true")
    return p

def cli_main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    gov = CapabilityGovernor()

    if args.command == "register":
        gov.register_agent(args.agent_id, args.public_key)
        print(f"registered {args.agent_id}")
        return 0
    elif args.command == "grant":
        gov.register_agent(args.grantor, f"{args.grantor}-key")
        gov.register_agent(args.grantee, f"{args.grantee}-key")
        scope = CapabilityScope[args.scope]
        grant = gov.grant_capability(args.grantor, args.grantee, args.capability, scope, args.ttl)
        print(f"issued grant {grant.grant_id}")
        return 0
    elif args.command == "check":
        gov.register_agent(args.grantor, f"{args.grantor}-key")
        gov.register_agent(args.grantee, f"{args.grantee}-key")
        result = gov.check_capability(args.grantee, args.grantor, args.capability)
        if args.json:
            print(json.dumps({"verdict": result.verdict.name, "detail": result.detail}))
        else:
            print(f"{result.verdict.name}: {result.detail}")
        return 0 if result.verified else 2
    else:
        print("no command given", file=sys.stderr)
        return 1

if __name__ == "__main__":
    sys.exit(cli_main())