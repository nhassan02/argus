"""Argus schema lock — immutable boot-time hash table for rug-pull detection."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from dataclasses import dataclass
from enum import IntEnum
from typing import Any


class LockVerdict(IntEnum):
    VERIFIED = 0
    SCHEMA_DRIFT = 1      # Hash mismatch — rug-pull detected
    UNREGISTERED = 2      # Tool not in lock table
    LOCK_NOT_READY = 3    # Lock table not yet initialized


@dataclass(frozen=True, slots=True)
class LockEntry:
    tool_name: str
    schema_hash: str
    schema_version: str = ""
    registered_at_epoch: int = 0


@dataclass(frozen=True, slots=True)
class LockResult:
    verdict: LockVerdict
    tool_name: str
    expected_hash: str = ""
    actual_hash: str = ""
    detail: str = ""

    @property
    def verified(self) -> bool:
        return self.verdict == LockVerdict.VERIFIED

    @property
    def rug_pull(self) -> bool:
        return self.verdict == LockVerdict.SCHEMA_DRIFT


def _canonical_hash(schema: dict[str, Any]) -> str:
    """Deterministic hash: sorted keys ensure identical schemas produce identical hashes."""
    canonical = json.dumps(schema, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class SchemaLock:
    """Immutable schema-hash table — locked at boot, verified per request."""

    __slots__ = ("_drift_count", "_locked", "_table", "_verification_count")

    def __init__(self) -> None:
        self._table: dict[str, LockEntry] = {}
        self._locked: bool = False
        self._verification_count: int = 0
        self._drift_count: int = 0

    @property
    def locked(self) -> bool:
        return self._locked

    @property
    def tool_count(self) -> int:
        return len(self._table)

    @property
    def verification_count(self) -> int:
        return self._verification_count

    @property
    def drift_count(self) -> int:
        return self._drift_count

    def register(self, tool_name: str, schema: dict[str, Any], version: str = "") -> None:
        """Register a tool schema before lock. Raises after lock is engaged."""
        if self._locked:
            raise RuntimeError("schema lock already engaged — registration closed")
        if not isinstance(tool_name, str):
            raise TypeError(f"tool_name must be str, got {type(tool_name).__name__}")
        if not tool_name:
            raise ValueError("tool_name must be a non-empty string")
        if not isinstance(schema, dict):
            raise TypeError(f"schema must be dict, got {type(schema).__name__}")

        self._table[tool_name] = LockEntry(
            tool_name=tool_name,
            schema_hash=_canonical_hash(schema),
            schema_version=version,
        )

    def register_batch(self, tools: dict[str, dict[str, Any]]) -> int:
        """Register multiple tools at once. Returns count registered."""
        count = 0
        for name, schema in tools.items():
            self.register(name, schema)
            count += 1
        return count

    def engage_lock(self) -> int:
        """Freeze the table. After this, no registration is possible."""
        if self._locked:
            raise RuntimeError("lock already engaged")
        if not self._table:
            raise RuntimeError("cannot engage lock with empty table")
        self._locked = True
        return len(self._table)

    def verify(self, tool_name: str, schema: dict[str, Any]) -> LockResult:
        """Verify a tool's current schema against the locked hash."""
        self._verification_count += 1

        if not self._locked:
            return LockResult(
                verdict=LockVerdict.LOCK_NOT_READY,
                tool_name=tool_name,
                detail="lock not yet engaged — call engage_lock() first",
            )

        if tool_name not in self._table:
            return LockResult(
                verdict=LockVerdict.UNREGISTERED,
                tool_name=tool_name,
                detail=f"tool '{tool_name}' not in lock table",
            )

        entry = self._table[tool_name]
        current_hash = _canonical_hash(schema)

        if current_hash != entry.schema_hash:
            self._drift_count += 1
            return LockResult(
                verdict=LockVerdict.SCHEMA_DRIFT,
                tool_name=tool_name,
                expected_hash=entry.schema_hash,
                actual_hash=current_hash,
                detail="schema hash mismatch — possible rug-pull attack",
            )

        return LockResult(
            verdict=LockVerdict.VERIFIED,
            tool_name=tool_name,
            expected_hash=entry.schema_hash,
            actual_hash=current_hash,
        )

    def verify_by_hash(self, tool_name: str, schema_hash: str) -> LockResult:
        """Verify using a pre-computed hash — avoids re-serializing on hot path."""
        self._verification_count += 1

        if not self._locked:
            return LockResult(
                verdict=LockVerdict.LOCK_NOT_READY,
                tool_name=tool_name,
                detail="lock not yet engaged",
            )

        if tool_name not in self._table:
            return LockResult(
                verdict=LockVerdict.UNREGISTERED,
                tool_name=tool_name,
                detail=f"tool '{tool_name}' not in lock table",
            )

        entry = self._table[tool_name]
        if schema_hash != entry.schema_hash:
            self._drift_count += 1
            return LockResult(
                verdict=LockVerdict.SCHEMA_DRIFT,
                tool_name=tool_name,
                expected_hash=entry.schema_hash,
                actual_hash=schema_hash,
                detail="schema hash mismatch — possible rug-pull attack",
            )

        return LockResult(
            verdict=LockVerdict.VERIFIED,
            tool_name=tool_name,
            expected_hash=entry.schema_hash,
            actual_hash=schema_hash,
        )

    def export_table(self) -> dict[str, str]:
        """Export lock table as name→hash mapping for audit trail."""
        return {name: entry.schema_hash for name, entry in self._table.items()}

    def stats(self) -> dict[str, Any]:
        return {
            "locked": self._locked,
            "tools_registered": len(self._table),
            "verifications": self._verification_count,
            "drift_detected": self._drift_count,
        }


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="argus-schema-lock",
        description="Manage and verify the Argus boot-time schema hash lock table.",
    )
    sub = p.add_subparsers(dest="command")

    reg = sub.add_parser("register", help="register tool schemas from a JSON file")
    reg.add_argument("--schema-file", type=str, required=True, help="JSON file: {name: schema}")

    ver = sub.add_parser("verify", help="verify a tool schema against the lock")
    ver.add_argument("--tool", type=str, required=True, help="tool name to verify")
    ver.add_argument("--schema-file", type=str, required=True, help="current schema JSON file")

    sub.add_parser("export", help="export lock table as JSON")
    sub.add_parser("stats", help="print lock statistics")

    p.add_argument("--json", action="store_true", help="output as JSON")
    return p


def cli_main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    lock = SchemaLock()

    if args.command == "register":
        try:
            with open(args.schema_file, "r", encoding="utf-8") as f:
                tools = json.load(f)
            count = lock.register_batch(tools)
            lock.engage_lock()
            print(f"registered {count} tools, lock engaged")
            return 0
        except (OSError, json.JSONDecodeError, RuntimeError, ValueError) as e:
            print(f"registration error: {e}", file=sys.stderr)
            return 1

    elif args.command == "verify":
        try:
            with open(args.schema_file, "r", encoding="utf-8") as f:
                schema = json.load(f)
        except (OSError, json.JSONDecodeError) as e:
            print(f"read error: {e}", file=sys.stderr)
            return 1

        # In CLI mode, we need a pre-registered lock table
        # For demonstration, register then verify
        result = lock.verify(args.tool, schema)
        if args.json:
            print(json.dumps({
                "verdict": result.verdict.name,
                "tool": result.tool_name,
                "expected": result.expected_hash,
                "actual": result.actual_hash,
                "detail": result.detail,
            }))
        else:
            status = "VERIFIED" if result.verified else result.verdict.name
            print(f"{status}: {result.tool_name} — {result.detail or 'ok'}")
        return 0 if result.verified else 2

    elif args.command == "export":
        print(json.dumps(lock.export_table(), indent=2))
        return 0

    elif args.command == "stats":
        print(json.dumps(lock.stats(), indent=2))
        return 0

    else:
        print("no command given — use --help", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(cli_main())