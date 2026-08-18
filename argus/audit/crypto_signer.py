"""Argus crypto signer — cryptographic signing of audit decision entries."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import sys
import time
from dataclasses import dataclass
from enum import IntEnum
from typing import Any


class SignVerdict(IntEnum):
    SIGNED = 0
    SIGNING_ERROR = 1
    VERIFICATION_FAILED = 2
    KEY_INVALID = 3
    CHAIN_BROKEN = 4


@dataclass(frozen=True, slots=True)
class SignedRecord:
    """A cryptographically signed decision record."""
    entry_id: str
    timestamp: float
    decision_type: str
    source: str
    agent_id: str = ""
    target_id: str = ""
    capability: str = ""
    verdict: str = ""
    detail: str = ""
    signature: str = ""
    prev_signature: str = ""

    @property
    def to_dict(self) -> dict[str, Any]:
        return {
            "entry_id": self.entry_id,
            "timestamp": self.timestamp,
            "decision_type": self.decision_type,
            "source": self.source,
            "agent_id": self.agent_id,
            "target_id": self.target_id,
            "capability": self.capability,
            "verdict": self.verdict,
            "detail": self.detail,
            "signature": self.signature,
            "prev_signature": self.prev_signature,
        }


@dataclass(frozen=True, slots=True)
class SignResult:
    """Result of a signing or verification operation."""
    verdict: SignVerdict
    record: SignedRecord | None = None
    chain_length: int = 0
    detail: str = ""

    @property
    def signed(self) -> bool:
        return self.verdict == SignVerdict.SIGNED


def _compute_signature(
    entry_id: str, timestamp: float, decision_type: str, source: str,
    agent_id: str, target_id: str, capability: str, verdict: str,
    detail: str, prev_signature: str, secret_key: str
) -> str:
    """Compute HMAC-SHA256 signature for a decision entry."""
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


class CryptoSigner:
    """Cryptographic signing and verification of audit decision entries."""

    __slots__ = ("_head_signature", "_secret_key", "_sign_count", "_signed_chain")

    def __init__(self, secret_key: str = "argus-default-signing-key") -> None:
        if not secret_key or len(secret_key) < 16:
            raise ValueError("secret_key must be at least 16 characters")
        self._secret_key = secret_key
        self._signed_chain: list[SignedRecord] = []
        self._head_signature: str = "0" * 64  # Genesis signature
        self._sign_count: int = 0

    @property
    def sign_count(self) -> int:
        return self._sign_count

    @property
    def head_signature(self) -> str:
        return self._head_signature

    @property
    def chain_length(self) -> int:
        return len(self._signed_chain)

    def sign(self, entry: dict[str, Any]) -> SignResult:
        """Sign a decision entry and add it to the chain."""
        entry_id = entry.get("entry_id", "")
        if not entry_id:
            return SignResult(
                verdict=SignVerdict.SIGNING_ERROR,
                detail="entry_id is required",
            )

        timestamp = entry.get("timestamp", time.monotonic())
        decision_type = entry.get("decision_type", "")
        source = entry.get("source", "")
        agent_id = entry.get("agent_id", "")
        target_id = entry.get("target_id", "")
        capability = entry.get("capability", "")
        verdict = entry.get("verdict", "")
        detail = entry.get("detail", "")

        prev_signature = self._head_signature

        signature = _compute_signature(
            entry_id, timestamp, decision_type, source,
            agent_id, target_id, capability, verdict, detail,
            prev_signature, self._secret_key
        )

        record = SignedRecord(
            entry_id=entry_id,
            timestamp=timestamp,
            decision_type=decision_type,
            source=source,
            agent_id=agent_id,
            target_id=target_id,
            capability=capability,
            verdict=verdict,
            detail=detail,
            signature=signature,
            prev_signature=prev_signature,
        )

        self._signed_chain.append(record)
        self._head_signature = signature
        self._sign_count += 1

        return SignResult(
            verdict=SignVerdict.SIGNED,
            record=record,
            chain_length=len(self._signed_chain),
        )

    def verify_entry(self, record: SignedRecord) -> SignResult:
        """Verify a single signed record's signature."""
        expected_sig = _compute_signature(
            record.entry_id, record.timestamp, record.decision_type,
            record.source, record.agent_id, record.target_id,
            record.capability, record.verdict, record.detail,
            record.prev_signature, self._secret_key
        )

        if record.signature != expected_sig:
            return SignResult(
                verdict=SignVerdict.VERIFICATION_FAILED,
                record=record,
                detail=f"signature mismatch for entry {record.entry_id}",
            )

        return SignResult(
            verdict=SignVerdict.SIGNED,
            record=record,
        )

    def verify_chain(self) -> SignResult:
        """Verify the entire signed chain's integrity."""
        if not self._signed_chain:
            return SignResult(
                verdict=SignVerdict.SIGNED,
                chain_length=0,
                detail="empty chain — trivially valid",
            )

        prev_sig = "0" * 64
        for i, record in enumerate(self._signed_chain):
            # Check chain linkage
            if record.prev_signature != prev_sig:
                return SignResult(
                    verdict=SignVerdict.CHAIN_BROKEN,
                    chain_length=i,
                    detail=f"chain broken at entry {i}: prev_signature mismatch",
                )

            # Verify signature
            expected_sig = _compute_signature(
                record.entry_id, record.timestamp, record.decision_type,
                record.source, record.agent_id, record.target_id,
                record.capability, record.verdict, record.detail,
                prev_sig, self._secret_key
            )

            if record.signature != expected_sig:
                return SignResult(
                    verdict=SignVerdict.VERIFICATION_FAILED,
                    chain_length=i,
                    detail=f"signature invalid at entry {i}: {record.entry_id}",
                )

            prev_sig = record.signature

        return SignResult(
            verdict=SignVerdict.SIGNED,
            chain_length=len(self._signed_chain),
            detail=f"chain verified: {len(self._signed_chain)} entries intact",
        )

    def export_chain(self) -> list[dict[str, Any]]:
        """Export the entire signed chain."""
        return [record.to_dict for record in self._signed_chain]

    def stats(self) -> dict[str, Any]:
        return {
            "total_signed": self._sign_count,
            "chain_length": len(self._signed_chain),
            "head_signature": self._head_signature[:16] + "...",
            "chain_verified": self.verify_chain().verdict == SignVerdict.SIGNED,
        }


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="argus-crypto-signer",
        description="Sign and verify governance decision entries with HMAC-SHA256.",
    )
    sub = p.add_subparsers(dest="command")

    sign = sub.add_parser("sign", help="sign a decision entry")
    sign.add_argument("--entry-json", type=str, required=True, help="JSON string of entry to sign")
    sign.add_argument("--secret-key", type=str, default="argus-default-signing-key")

    verify = sub.add_parser("verify", help="verify the chain integrity")
    verify.add_argument("--chain-file", type=str, help="JSON file of signed chain")
    verify.add_argument("--secret-key", type=str, default="argus-default-signing-key")

    sub.add_parser("stats", help="print signing statistics")

    p.add_argument("--json", action="store_true")
    return p


def cli_main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)

    if args.command == "sign":
        try:
            entry = json.loads(args.entry_json)
        except json.JSONDecodeError as e:
            print(f"entry parse error: {e}", file=sys.stderr)
            return 1

        try:
            signer = CryptoSigner(secret_key=args.secret_key)
        except ValueError as e:
            print(f"signer init error: {e}", file=sys.stderr)
            return 1

        result = signer.sign(entry)

        if args.json:
            print(json.dumps({
                "verdict": result.verdict.name,
                "entry_id": result.record.entry_id if result.record else "",
                "signature": result.record.signature[:16] if result.record else "",
                "chain_length": result.chain_length,
            }))
        else:
            if result.signed:
                print(f"SIGNED: entry {result.record.entry_id} sig={result.record.signature[:16]}...")
            else:
                print(f"FAILED [{result.verdict.name}]: {result.detail}")
        return 0 if result.signed else 2

    elif args.command == "verify":
        try:
            signer = CryptoSigner(secret_key=args.secret_key)
        except ValueError as e:
            print(f"signer init error: {e}", file=sys.stderr)
            return 1

        if args.chain_file:
            try:
                with open(args.chain_file, "r", encoding="utf-8") as f:
                    chain = json.load(f)
                # Reconstruct chain for verification
                for entry in chain:
                    signer.sign(entry)
            except (OSError, json.JSONDecodeError) as e:
                print(f"chain read error: {e}", file=sys.stderr)
                return 1

        result = signer.verify_chain()

        if args.json:
            print(json.dumps({
                "verdict": result.verdict.name,
                "chain_length": result.chain_length,
                "detail": result.detail,
            }))
        else:
            print(f"{'VERIFIED' if result.signed else 'FAILED'}: {result.detail}")
        return 0 if result.signed else 2

    elif args.command == "stats":
        try:
            signer = CryptoSigner()
        except ValueError as e:
            print(f"signer init error: {e}", file=sys.stderr)
            return 1
        print(json.dumps(signer.stats(), indent=2))
        return 0

    else:
        print("no command given — use --help", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(cli_main())