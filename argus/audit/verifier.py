"""Argus audit verifier — independent verification of the signed audit chain."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import sys
from dataclasses import dataclass
from enum import IntEnum
from typing import Any


class VerifyVerdict(IntEnum):
    CHAIN_VERIFIED = 0
    CHAIN_TAMPERED = 1
    CHAIN_EMPTY = 2
    SIGNATURE_INVALID = 3
    LINKAGE_BROKEN = 4


@dataclass(frozen=True, slots=True)
class VerificationResult:
    verdict: VerifyVerdict
    entries_checked: int = 0
    failure_index: int = -1
    detail: str = ""

    @property
    def verified(self) -> bool:
        # FIX: An empty chain is trivially valid
        return self.verdict in (VerifyVerdict.CHAIN_VERIFIED, VerifyVerdict.CHAIN_EMPTY)


def _recompute_signature(
    entry_id: str, timestamp: float, decision_type: str, source: str,
    agent_id: str, target_id: str, capability: str, verdict: str,
    detail: str, prev_signature: str, secret_key: str
) -> str:
    """Recompute HMAC-SHA256 signature for a decision entry."""
    message = json.dumps({
        "entry_id": entry_id,
        "timestamp": timestamp,
        "decision_type": decision_type,
        "source": source,
        "agent_id": agent_id,
        "target_id": target_id,
        "capability": capability,
        "verdict": verdict,
        "detail": detail,
        "prev_signature": prev_signature,
    }, sort_keys=True, separators=(",", ":"))
    return hmac.new(secret_key.encode(), message.encode(), hashlib.sha256).hexdigest()


class AuditVerifier:
    """Independent verification of the signed audit chain."""

    __slots__ = ("_secret_key", "_tamper_count", "_verify_count")

    def __init__(self, secret_key: str = "argus-default-signing-key") -> None:
        if not secret_key or len(secret_key) < 16:
            raise ValueError("secret_key must be at least 16 characters")
        self._secret_key = secret_key
        self._verify_count = 0
        self._tamper_count = 0

    @property
    def verify_count(self) -> int:
        return self._verify_count

    @property
    def tamper_count(self) -> int:
        return self._tamper_count

    def verify_chain(self, chain: list[dict[str, Any]]) -> VerificationResult:
        """Verify the entire signed chain's integrity entry by entry."""
        self._verify_count += 1

        if not chain:
            return VerificationResult(
                verdict=VerifyVerdict.CHAIN_EMPTY,
                entries_checked=0,
                detail="empty chain — trivially valid",
            )

        prev_sig = "0" * 64  # Genesis signature
        for i, entry in enumerate(chain):
            entry_prev_sig = entry.get("prev_signature", "")
            if entry_prev_sig != prev_sig:
                self._tamper_count += 1
                return VerificationResult(
                    verdict=VerifyVerdict.LINKAGE_BROKEN,
                    entries_checked=i,
                    failure_index=i,
                    detail=f"chain linkage broken at entry {i}: prev_signature mismatch",
                )

            expected_sig = _recompute_signature(
                entry_id=entry.get("entry_id", ""),
                timestamp=entry.get("timestamp", 0.0),
                decision_type=entry.get("decision_type", ""),
                source=entry.get("source", ""),
                agent_id=entry.get("agent_id", ""),
                target_id=entry.get("target_id", ""),
                capability=entry.get("capability", ""),
                verdict=entry.get("verdict", ""),
                detail=entry.get("detail", ""),
                prev_signature=prev_sig,
                secret_key=self._secret_key,
            )

            entry_sig = entry.get("signature", "")
            if entry_sig != expected_sig:
                self._tamper_count += 1
                return VerificationResult(
                    verdict=VerifyVerdict.SIGNATURE_INVALID,
                    entries_checked=i,
                    failure_index=i,
                    detail=f"signature invalid at entry {i}: {entry.get('entry_id', '')}",
                )

            prev_sig = entry_sig

        return VerificationResult(
            verdict=VerifyVerdict.CHAIN_VERIFIED,
            entries_checked=len(chain),
            detail=f"chain verified: {len(chain)} entries intact",
        )

    def verify_entry(self, entry: dict[str, Any], prev_signature: str) -> VerificationResult:
        """Verify a single entry's signature against a known previous signature."""
        self._verify_count += 1

        expected_sig = _recompute_signature(
            entry_id=entry.get("entry_id", ""),
            timestamp=entry.get("timestamp", 0.0),
            decision_type=entry.get("decision_type", ""),
            source=entry.get("source", ""),
            agent_id=entry.get("agent_id", ""),
            target_id=entry.get("target_id", ""),
            capability=entry.get("capability", ""),
            verdict=entry.get("verdict", ""),
            detail=entry.get("detail", ""),
            prev_signature=prev_signature,
            secret_key=self._secret_key,
        )

        if entry.get("signature", "") != expected_sig:
            self._tamper_count += 1
            return VerificationResult(
                verdict=VerifyVerdict.SIGNATURE_INVALID,
                entries_checked=1,
                failure_index=0,
                detail=f"signature invalid for entry {entry.get('entry_id', '')}",
            )

        return VerificationResult(
            verdict=VerifyVerdict.CHAIN_VERIFIED,
            entries_checked=1,
        )

    def stats(self) -> dict[str, Any]:
        return {
            "total_verifications": self._verify_count,
            "tamper_detected": self._tamper_count,
            "tamper_rate_pct": round(self._tamper_count / max(self._verify_count, 1) * 100, 2),
        }


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="argus-audit-verifier",
        description="Independently verify the signed audit chain's integrity.",
    )
    p.add_argument("--chain-file", type=str, required=True, help="JSON file of signed chain")
    p.add_argument("--secret-key", type=str, default="argus-default-signing-key")
    p.add_argument("--json", action="store_true", help="output as JSON")
    return p


def cli_main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)

    try:
        with open(args.chain_file, "r", encoding="utf-8") as f:
            chain = json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        print(f"chain read error: {e}", file=sys.stderr)
        return 1

    try:
        verifier = AuditVerifier(secret_key=args.secret_key)
    except ValueError as e:
        print(f"verifier init error: {e}", file=sys.stderr)
        return 1

    result = verifier.verify_chain(chain)

    if args.json:
        print(json.dumps({
            "verdict": result.verdict.name,
            "entries_checked": result.entries_checked,
            "failure_index": result.failure_index,
            "detail": result.detail,
        }))
    else:
        if result.verified:
            print(f"CHAIN_VERIFIED: {result.entries_checked} entries intact")
        else:
            print(f"{result.verdict.name} at entry {result.failure_index}: {result.detail}")

    return 0 if result.verified else 2


if __name__ == "__main__":
    sys.exit(cli_main())