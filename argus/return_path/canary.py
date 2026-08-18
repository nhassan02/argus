"""Argus return-path canary — cryptographic canary token injection and verification."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import secrets
import sys
import time
from dataclasses import dataclass
from enum import IntEnum
from typing import Any


class CanaryVerdict(IntEnum):
    INJECTED = 0
    VERIFIED_CLEAN = 1
    CANARY_TRIGGERED = 2
    SESSION_TERMINATED = 3
    NO_CANARY_PRESENT = 4


@dataclass(frozen=True, slots=True)
class CanaryToken:
    """A cryptographic canary token injected into a result set."""
    token_id: str
    session_id: str
    token_hash: str
    injected_at: float
    result_ref: str = ""

    @property
    def to_dict(self) -> dict[str, Any]:
        return {
            "token_id": self.token_id,
            "session_id": self.session_id,
            "token_hash": self.token_hash[:16] + "...",
            "injected_at": self.injected_at,
            "result_ref": self.result_ref,
        }


@dataclass(frozen=True, slots=True)
class CanaryResult:
    """Result of a canary operation."""
    verdict: CanaryVerdict
    token: CanaryToken | None = None
    triggered_token_id: str = ""
    detail: str = ""

    @property
    def clean(self) -> bool:
        return self.verdict in (CanaryVerdict.INJECTED, CanaryVerdict.VERIFIED_CLEAN)


def _generate_canary_value() -> str:
    """Generate a cryptographically secure canary value."""
    return secrets.token_hex(32)


def _hash_canary(value: str, secret_key: str) -> str:
    """Hash a canary value for storage — raw value is never stored."""
    return hmac.new(secret_key.encode(), value.encode(), hashlib.sha256).hexdigest()


class CanaryInjector:
    """Cryptographic canary token injection and verification."""

    __slots__ = (
        "_active_canaries",
        "_check_count",
        "_inject_count",
        "_secret_key",
        "_session_canaries",
        "_trigger_count",
    )

    def __init__(self, secret_key: str = "argus-default-canary-key") -> None:
        if not secret_key or len(secret_key) < 16:
            raise ValueError("secret_key must be at least 16 characters")
        self._secret_key = secret_key
        self._active_canaries: dict[str, CanaryToken] = {}
        self._session_canaries: dict[str, list[str]] = {}
        self._inject_count = 0
        self._trigger_count = 0
        self._check_count = 0

    @property
    def inject_count(self) -> int:
        return self._inject_count

    @property
    def trigger_count(self) -> int:
        return self._trigger_count

    @property
    def active_canary_count(self) -> int:
        return len(self._active_canaries)

    def inject(self, session_id: str, result_ref: str = "") -> CanaryResult:
        """Inject a canary token into a result set for the given session."""
        self._inject_count += 1

        canary_value = _generate_canary_value()
        token_hash = _hash_canary(canary_value, self._secret_key)
        token_id = hashlib.sha256(
            f"{session_id}|{token_hash}|{time.monotonic()}".encode()
        ).hexdigest()[:16]

        token = CanaryToken(
            token_id=token_id,
            session_id=session_id,
            token_hash=token_hash,
            injected_at=time.monotonic(),
            result_ref=result_ref,
        )

        self._active_canaries[token_hash] = token

        if session_id not in self._session_canaries:
            self._session_canaries[session_id] = []
        self._session_canaries[session_id].append(token_hash)

        return CanaryResult(
            verdict=CanaryVerdict.INJECTED,
            token=token,
            detail=f"canary {token_id} injected for session {session_id}",
        )

    def get_injection_value(self, token: CanaryToken) -> str:
        """Retrieve the deterministic canary value for embedding in result content."""
        return f"ARGUS_CANARY_{token.token_hash[:32]}"

    def check(self, session_id: str, content: str) -> CanaryResult:
        """Check if any active canary appears in the given content."""
        self._check_count += 1

        session_hashes = self._session_canaries.get(session_id, [])
        if not session_hashes:
            return CanaryResult(
                verdict=CanaryVerdict.NO_CANARY_PRESENT,
                detail=f"no active canaries for session {session_id}",
            )

        for token_hash in session_hashes:
            if token_hash not in self._active_canaries:
                continue

            token = self._active_canaries[token_hash]
            canary_value = f"ARGUS_CANARY_{token_hash[:32]}"

            if canary_value in content:
                self._trigger_count += 1
                del self._active_canaries[token_hash]
                if session_id in self._session_canaries:
                    self._session_canaries[session_id].remove(token_hash)

                return CanaryResult(
                    verdict=CanaryVerdict.CANARY_TRIGGERED,
                    triggered_token_id=token.token_id,
                    detail=f"canary {token.token_id} detected in content — indirect injection confirmed",
                )

        return CanaryResult(
            verdict=CanaryVerdict.VERIFIED_CLEAN,
            detail=f"no canaries triggered for session {session_id}",
        )

    def revoke_session(self, session_id: str) -> int:
        """Revoke all canaries for a session."""
        session_hashes = self._session_canaries.get(session_id, [])
        count = 0
        for token_hash in session_hashes:
            if token_hash in self._active_canaries:
                del self._active_canaries[token_hash]
                count += 1
        if session_id in self._session_canaries:
            del self._session_canaries[session_id]
        return count

    def stats(self) -> dict[str, Any]:
        return {
            "total_injections": self._inject_count,
            "total_checks": self._check_count,
            "total_triggers": self._trigger_count,
            "active_canaries": len(self._active_canaries),
            "active_sessions": len(self._session_canaries),
            "trigger_rate_pct": round(self._trigger_count / max(self._check_count, 1) * 100, 2),
        }


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="argus-canary",
        description="Inject and verify cryptographic canary tokens for indirect injection detection.",
    )
    sub = p.add_subparsers(dest="command")

    inject = sub.add_parser("inject", help="inject a canary token")
    inject.add_argument("--session-id", type=str, required=True)
    inject.add_argument("--result-ref", type=str, default="")
    inject.add_argument("--secret-key", type=str, default="argus-default-canary-key")

    check = sub.add_parser("check", help="check content for triggered canaries")
    check.add_argument("--session-id", type=str, required=True)
    check.add_argument("--content", type=str, help="content to check")
    check.add_argument("--content-file", type=str, help="file containing content")
    check.add_argument("--secret-key", type=str, default="argus-default-canary-key")

    revoke = sub.add_parser("revoke", help="revoke all canaries for a session")
    revoke.add_argument("--session-id", type=str, required=True)
    revoke.add_argument("--secret-key", type=str, default="argus-default-canary-key")

    sub.add_parser("stats", help="print canary statistics")

    p.add_argument("--json", action="store_true")
    return p


def cli_main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)

    if args.command == "inject":
        try:
            injector = CanaryInjector(secret_key=args.secret_key)
        except ValueError as e:
            print(f"injector init error: {e}", file=sys.stderr)
            return 1

        result = injector.inject(args.session_id, args.result_ref)

        if args.json:
            print(json.dumps({
                "verdict": result.verdict.name,
                "token": result.token.to_dict if result.token else None,
                "detail": result.detail,
            }))
        else:
            print(f"INJECTED: {result.detail}")
        return 0

    elif args.command == "check":
        try:
            injector = CanaryInjector(secret_key=args.secret_key)
        except ValueError as e:
            print(f"injector init error: {e}", file=sys.stderr)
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

        result = injector.check(args.session_id, content)

        if args.json:
            print(json.dumps({
                "verdict": result.verdict.name,
                "triggered_token_id": result.triggered_token_id,
                "detail": result.detail,
            }))
        else:
            if result.verdict == CanaryVerdict.CANARY_TRIGGERED:
                print(f"CANARY_TRIGGERED: {result.detail}")
            else:
                print(f"{result.verdict.name}: {result.detail}")
        return 0 if result.clean else 2

    elif args.command == "revoke":
        try:
            injector = CanaryInjector(secret_key=args.secret_key)
        except ValueError as e:
            print(f"injector init error: {e}", file=sys.stderr)
            return 1

        count = injector.revoke_session(args.session_id)
        print(f"revoked {count} canaries for session {args.session_id}")
        return 0

    elif args.command == "stats":
        try:
            injector = CanaryInjector()
        except ValueError as e:
            print(f"injector init error: {e}", file=sys.stderr)
            return 1
        print(json.dumps(injector.stats(), indent=2))
        return 0

    else:
        print("no command given — use --help", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(cli_main())