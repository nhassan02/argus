"""Argus decision log — append-only, hash-chained governance decision recording.

Every governance decision made by any Argus layer is recorded here before
the result reaches the calling agent. The chain is hash-linked: each entry's
hash incorporates the previous entry's hash, so tampering with any single
entry breaks verification of the entire chain from that point forward.

Redesigned per the whitelist-with-graduated-response security model:
DecisionType covers all MCP gateway verdicts including ADMITTED_MASKED
and REJECTED_ALLOWLIST, plus the AST engine's masked-rewrite mode.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any


class LogVerdict(IntEnum):
    RECORDED = 0
    WRITE_ERROR = 1
    VERIFICATION_FAILED = 2
    ENTRY_NOT_FOUND = 3
    CHAIN_VERIFIED = 4


class DecisionType(IntEnum):
    MCP_ADMITTED = 0
    MCP_ADMITTED_MASKED = 1
    MCP_REJECTED_SIZE = 2
    MCP_REJECTED_PARSE = 3
    MCP_REJECTED_REPLAY = 4
    MCP_REJECTED_SCHEMA = 5
    MCP_REJECTED_ALLOWLIST = 6
    A2A_ADMITTED = 7
    A2A_REJECTED_CAPABILITY = 8
    A2A_REJECTED_CONTENT = 9
    A2A_REJECTED_IDENTITY = 10
    POLICY_COMPILED = 11
    POLICY_VERIFIED = 12
    POLICY_REFUTED = 13
    AST_REWRITTEN = 14
    AST_MASKED_REWRITE = 15
    AST_EQUIVALENT = 16
    AST_NON_EQUIVALENT = 17


class DecisionSource(IntEnum):
    MCP_GATEWAY = 0
    A2A_GATEWAY = 1
    POLICY_COMPILER = 2
    PROOF_CHECKER = 3
    AST_ENGINE = 4
    CAPABILITY_GOVERNOR = 5
    CONTENT_GOVERNOR = 6
    AUDIT_LAYER = 7


@dataclass(frozen=True, slots=True)
class DecisionEntry:
    """A single governance decision record."""
    entry_id: str
    timestamp: float
    decision_type: DecisionType
    source: DecisionSource
    agent_id: str = ""
    target_id: str = ""
    capability: str = ""
    verdict: str = ""
    detail: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)
    prev_hash: str = ""
    entry_hash: str = ""

    @property
    def to_dict(self) -> dict[str, Any]:
        return {
            "entry_id": self.entry_id,
            "timestamp": self.timestamp,
            "decision_type": self.decision_type.name,
            "source": self.source.name,
            "agent_id": self.agent_id,
            "target_id": self.target_id,
            "capability": self.capability,
            "verdict": self.verdict,
            "detail": self.detail,
            "metadata": self.metadata,
            "prev_hash": self.prev_hash,
            "entry_hash": self.entry_hash,
        }


@dataclass(frozen=True, slots=True)
class LogResult:
    """Result of a log operation."""
    verdict: LogVerdict
    entry: DecisionEntry | None = None
    entry_count: int = 0
    detail: str = ""

    @property
    def recorded(self) -> bool:
        return self.verdict in (LogVerdict.RECORDED, LogVerdict.CHAIN_VERIFIED)


def _compute_entry_hash(
    entry_id: str,
    timestamp: float,
    decision_type: int,
    source: int,
    agent_id: str,
    target_id: str,
    capability: str,
    verdict: str,
    detail: str,
    prev_hash: str,
    metadata: dict[str, Any] | None = None,
) -> str:
    """Compute SHA-256 hash of a decision entry for chain integrity.

    Metadata is included in the hash so that post-recording tampering
    with the metadata field breaks chain verification the same way
    tampering with any other field does.
    """
    canonical = json.dumps({
        "entry_id": entry_id,
        "timestamp": timestamp,
        "decision_type": decision_type,
        "source": source,
        "agent_id": agent_id,
        "target_id": target_id,
        "capability": capability,
        "verdict": verdict,
        "detail": detail,
        "prev_hash": prev_hash,
        "metadata": metadata or {},
    }, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class DecisionLog:
    """Append-only, hash-chained governance decision log."""

    __slots__ = ("_entries", "_entry_count", "_head_hash")

    def __init__(self) -> None:
        self._entries: list[DecisionEntry] = []
        self._head_hash: str = "0" * 64
        self._entry_count: int = 0

    @property
    def entry_count(self) -> int:
        return self._entry_count

    @property
    def head_hash(self) -> str:
        return self._head_hash

    def record(
        self,
        decision_type: DecisionType,
        source: DecisionSource,
        agent_id: str = "",
        target_id: str = "",
        capability: str = "",
        verdict: str = "",
        detail: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> LogResult:
        """Record a new governance decision."""
        if not isinstance(decision_type, DecisionType):
            return LogResult(
                verdict=LogVerdict.WRITE_ERROR,
                detail=f"invalid decision_type: expected DecisionType, got {type(decision_type).__name__}",
            )
        if not isinstance(source, DecisionSource):
            return LogResult(
                verdict=LogVerdict.WRITE_ERROR,
                detail=f"invalid source: expected DecisionSource, got {type(source).__name__}",
            )

        # Wall-clock timestamp: externally meaningful and comparable
        # across sessions, unlike time.monotonic() which is process-relative.
        timestamp = time.time()

        # Entry ID derived from the same timestamp used in the record,
        # so the ID and the recorded time are consistent.
        entry_id = hashlib.sha256(
            f"{self._entry_count}|{timestamp}|{decision_type.name}".encode()
        ).hexdigest()[:16]

        prev_hash = self._head_hash
        resolved_metadata = metadata or {}

        entry_hash = _compute_entry_hash(
            entry_id, timestamp, int(decision_type), int(source),
            agent_id, target_id, capability, verdict, detail,
            prev_hash, resolved_metadata,
        )

        entry = DecisionEntry(
            entry_id=entry_id,
            timestamp=timestamp,
            decision_type=decision_type,
            source=source,
            agent_id=agent_id,
            target_id=target_id,
            capability=capability,
            verdict=verdict,
            detail=detail,
            metadata=resolved_metadata,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )

        self._entries.append(entry)
        self._head_hash = entry_hash
        self._entry_count += 1

        return LogResult(
            verdict=LogVerdict.RECORDED,
            entry=entry,
            entry_count=self._entry_count,
        )

    def verify_chain(self) -> LogResult:
        """Verify the integrity of the entire decision log chain."""
        if not self._entries:
            return LogResult(
                verdict=LogVerdict.CHAIN_VERIFIED,
                entry_count=0,
                detail="empty log — trivially valid",
            )

        prev_hash = "0" * 64
        for i, entry in enumerate(self._entries):
            expected_hash = _compute_entry_hash(
                entry.entry_id, entry.timestamp, int(entry.decision_type),
                int(entry.source), entry.agent_id, entry.target_id,
                entry.capability, entry.verdict, entry.detail,
                prev_hash, entry.metadata,
            )

            if entry.prev_hash != prev_hash:
                return LogResult(
                    verdict=LogVerdict.VERIFICATION_FAILED,
                    entry_count=i,
                    detail=f"chain broken at entry {i}: prev_hash mismatch",
                )

            if entry.entry_hash != expected_hash:
                return LogResult(
                    verdict=LogVerdict.VERIFICATION_FAILED,
                    entry_count=i,
                    detail=f"chain broken at entry {i}: entry_hash mismatch",
                )

            prev_hash = entry.entry_hash

        return LogResult(
            verdict=LogVerdict.CHAIN_VERIFIED,
            entry_count=len(self._entries),
            detail=f"chain verified: {len(self._entries)} entries intact",
        )

    def query(
        self,
        decision_type: DecisionType | None = None,
        source: DecisionSource | None = None,
        agent_id: str | None = None,
    ) -> list[DecisionEntry]:
        """Query the log with optional filters."""
        results = []
        for entry in self._entries:
            if decision_type is not None and entry.decision_type != decision_type:
                continue
            if source is not None and entry.source != source:
                continue
            if agent_id is not None and entry.agent_id != agent_id:
                continue
            results.append(entry)
        return results

    def get_entry(self, entry_id: str) -> DecisionEntry | None:
        """Retrieve a specific entry by ID."""
        for entry in self._entries:
            if entry.entry_id == entry_id:
                return entry
        return None

    def export(self) -> list[dict[str, Any]]:
        """Export the entire log as a list of dicts."""
        return [entry.to_dict for entry in self._entries]

    def stats(self) -> dict[str, Any]:
        return {
            "total_entries": self._entry_count,
            "head_hash": self._head_hash[:16] + "...",
            "chain_verified": self.verify_chain().verdict == LogVerdict.CHAIN_VERIFIED,
        }


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="argus-decision-log",
        description="Record and verify governance decisions in an append-only log.",
    )
    sub = p.add_subparsers(dest="command")

    record = sub.add_parser("record", help="record a new decision")
    record.add_argument("--decision-type", type=str, required=True)
    record.add_argument("--source", type=str, required=True)
    record.add_argument("--agent-id", type=str, default="")
    record.add_argument("--target-id", type=str, default="")
    record.add_argument("--capability", type=str, default="")
    record.add_argument("--verdict", type=str, default="")
    record.add_argument("--detail", type=str, default="")

    sub.add_parser("verify", help="verify the log chain integrity")
    sub.add_parser("export", help="export the log as JSON")
    sub.add_parser("stats", help="print log statistics")

    query = sub.add_parser("query", help="query the log")
    query.add_argument("--decision-type", type=str)
    query.add_argument("--source", type=str)
    query.add_argument("--agent-id", type=str)

    p.add_argument("--json", action="store_true")
    return p


def cli_main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    log = DecisionLog()

    if args.command == "record":
        try:
            decision_type = DecisionType[args.decision_type]
            source = DecisionSource[args.source]
        except KeyError as e:
            print(f"invalid enum value: {e}", file=sys.stderr)
            return 1

        result = log.record(
            decision_type=decision_type,
            source=source,
            agent_id=args.agent_id,
            target_id=args.target_id,
            capability=args.capability,
            verdict=args.verdict,
            detail=args.detail,
        )

        if args.json:
            print(json.dumps({
                "verdict": result.verdict.name,
                "entry_id": result.entry.entry_id if result.entry else "",
                "entry_hash": result.entry.entry_hash[:16] if result.entry else "",
                "entry_count": result.entry_count,
            }))
        else:
            if result.recorded:
                print(f"RECORDED: entry {result.entry.entry_id} (count: {result.entry_count})")
            else:
                print(f"WRITE_ERROR: {result.detail}", file=sys.stderr)
        return 0 if result.recorded else 2

    elif args.command == "verify":
        result = log.verify_chain()
        if args.json:
            print(json.dumps({
                "verdict": result.verdict.name,
                "entry_count": result.entry_count,
                "detail": result.detail,
            }))
        else:
            status = "VERIFIED" if result.verdict == LogVerdict.CHAIN_VERIFIED else "FAILED"
            print(f"{status}: {result.detail}")
        return 0 if result.verdict == LogVerdict.CHAIN_VERIFIED else 2

    elif args.command == "export":
        print(json.dumps(log.export(), indent=2))
        return 0

    elif args.command == "stats":
        print(json.dumps(log.stats(), indent=2))
        return 0

    elif args.command == "query":
        try:
            decision_type = DecisionType[args.decision_type] if args.decision_type else None
            source = DecisionSource[args.source] if args.source else None
        except KeyError as e:
            print(f"invalid enum value: {e}", file=sys.stderr)
            return 1

        results = log.query(decision_type=decision_type, source=source, agent_id=args.agent_id)

        if args.json:
            print(json.dumps([e.to_dict for e in results], indent=2))
        else:
            print(f"found {len(results)} entries")
            for e in results[:10]:
                print(f"  {e.entry_id}: {e.decision_type.name} by {e.source.name}")
        return 0

    else:
        print("no command given — use --help", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(cli_main())