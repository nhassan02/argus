"""Argus replay guard — detects duplicate request IDs within a time window.

Per JSON-RPC 2.0, request IDs must be strictly unique. Reusing a request ID,
even with different parameters, is a replay of the original request's identity
and must be rejected regardless of payload content.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from collections import OrderedDict
from dataclasses import dataclass
from enum import IntEnum
from typing import Any


class ReplayVerdict(IntEnum):
    FRESH = 0
    REPLAY_DETECTED = 1
    NO_REQUEST_ID = 2
    WINDOW_EXPIRED = 3


@dataclass(frozen=True, slots=True)
class ReplayResult:
    """Result of a replay check."""
    verdict: ReplayVerdict
    request_id: str = ""
    fingerprint: str = ""
    detail: str = ""
    elapsed_seconds: float = 0.0

    @property
    def is_fresh(self) -> bool:
        return self.verdict == ReplayVerdict.FRESH


@dataclass(frozen=True, slots=True)
class ReplayEntry:
    """A recorded request fingerprint with timestamp."""
    fingerprint: str
    method: str
    timestamp: float
    request_id: str


class ReplayGuard:
    """Detects replayed request IDs within a configurable time window.

    Fingerprint is computed from request_id alone — JSON-RPC 2.0 requires
    unique IDs per request, so reusing an ID with mutated params is still
    a replay of the ID itself.
    """

    __slots__ = (
        "_check_count",
        "_fingerprints",
        "_max_entries",
        "_prune_count",
        "_replay_count",
        "_window_seconds",
    )

    def __init__(
        self,
        window_seconds: float = 300.0,
        max_entries: int = 10000,
    ) -> None:
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive")
        if max_entries <= 0:
            raise ValueError("max_entries must be positive")
        self._window_seconds = window_seconds
        self._fingerprints: OrderedDict[str, ReplayEntry] = OrderedDict()
        self._max_entries = max_entries
        self._check_count = 0
        self._replay_count = 0
        self._prune_count = 0

    @property
    def window_seconds(self) -> float:
        return self._window_seconds

    @property
    def entry_count(self) -> int:
        return len(self._fingerprints)

    @property
    def check_count(self) -> int:
        return self._check_count

    @property
    def replay_count(self) -> int:
        return self._replay_count

    def check(
        self,
        request_id: str | int | None,
        method: str = "",
        params: dict[str, Any] | None = None,
    ) -> ReplayResult:
        """Check if a request ID has been seen within the replay window."""
        self._check_count += 1
        now = time.monotonic()

        # No request ID means notification-style — no replay concern
        if request_id is None:
            return ReplayResult(
                verdict=ReplayVerdict.NO_REQUEST_ID,
                detail="notification-style request, no ID to track",
            )

        request_id_str = str(request_id)
        fingerprint = self._fingerprint(request_id_str)

        # Prune expired entries
        self._prune_expired(now)

        # Check for replay
        if fingerprint in self._fingerprints:
            entry = self._fingerprints[fingerprint]
            elapsed = now - entry.timestamp
            self._replay_count += 1
            return ReplayResult(
                verdict=ReplayVerdict.REPLAY_DETECTED,
                request_id=request_id_str,
                fingerprint=fingerprint,
                detail=f"replay detected: ID '{request_id_str}' seen {elapsed:.1f}s ago (method={entry.method})",
                elapsed_seconds=elapsed,
            )

        # Record new entry
        self._fingerprints[fingerprint] = ReplayEntry(
            fingerprint=fingerprint,
            method=method,
            timestamp=now,
            request_id=request_id_str,
        )

        # Evict oldest if over capacity
        if len(self._fingerprints) > self._max_entries:
            self._fingerprints.popitem(last=False)
            self._prune_count += 1

        return ReplayResult(
            verdict=ReplayVerdict.FRESH,
            request_id=request_id_str,
            fingerprint=fingerprint,
            detail="fresh request",
        )

    def _fingerprint(self, request_id: str) -> str:
        """Compute fingerprint from request_id only.

        JSON-RPC 2.0 requires unique IDs per request. Reusing an ID with
        mutated params is still a replay of the ID itself — the spec does
        not permit ID reuse under any circumstances.
        """
        return hashlib.sha256(request_id.encode("utf-8")).hexdigest()[:32]

    def _prune_expired(self, now: float) -> int:
        """Remove entries older than the replay window."""
        cutoff = now - self._window_seconds
        pruned = 0
        while self._fingerprints:
            oldest_key = next(iter(self._fingerprints))
            oldest_entry = self._fingerprints[oldest_key]
            if oldest_entry.timestamp < cutoff:
                self._fingerprints.popitem(last=False)
                pruned += 1
            else:
                break
        return pruned

    def clear(self) -> int:
        """Clear all recorded fingerprints. Returns count cleared."""
        count = len(self._fingerprints)
        self._fingerprints.clear()
        return count

    def stats(self) -> dict[str, Any]:
        return {
            "window_seconds": self._window_seconds,
            "active_entries": len(self._fingerprints),
            "max_entries": self._max_entries,
            "total_checks": self._check_count,
            "total_replays": self._replay_count,
            "total_pruned": self._prune_count,
            "replay_rate_pct": round(self._replay_count / max(self._check_count, 1) * 100, 2),
        }


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="argus-replay-guard",
        description="Check for replayed request IDs within a time window.",
    )
    p.add_argument("--request-id", type=str, required=True, help="request ID to check")
    p.add_argument("--method", type=str, default="", help="JSON-RPC method name")
    p.add_argument("--window", type=float, default=300.0, help="replay window in seconds")
    p.add_argument("--json", action="store_true", help="output as JSON")
    return p


def cli_main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    guard = ReplayGuard(window_seconds=args.window)

    result = guard.check(args.request_id, args.method)

    if args.json:
        print(json.dumps({
            "verdict": result.verdict.name,
            "request_id": result.request_id,
            "fingerprint": result.fingerprint[:16],
            "detail": result.detail,
        }))
    else:
        if result.is_fresh:
            print(f"FRESH: {result.request_id} (fingerprint={result.fingerprint[:16]}...)")
        else:
            print(f"{result.verdict.name}: {result.detail}")

    return 0 if result.is_fresh else 2


if __name__ == "__main__":
    sys.exit(cli_main())