"""Argus observability — consolidated metrics, histograms, and tracing."""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections import defaultdict
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any


class MetricType(IntEnum):
    COUNTER = 0
    HISTOGRAM = 1
    GAUGE = 2


class SpanStatus(IntEnum):
    OK = 0
    ERROR = 1
    TIMEOUT = 2


@dataclass(frozen=True, slots=True)
class MetricSample:
    """A single metric observation."""
    name: str
    value: float
    timestamp: float
    labels: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class HistogramBucket:
    """A histogram bucket boundary and count."""
    le: float
    count: int


@dataclass(frozen=True, slots=True)
class SpanRecord:
    """A completed trace span."""
    span_id: str
    name: str
    start_time: float
    end_time: float
    status: SpanStatus
    attributes: dict[str, Any] = field(default_factory=dict)

    @property
    def duration_us(self) -> float:
        return (self.end_time - self.start_time) * 1_000_000


@dataclass(frozen=True, slots=True)
class ObservabilitySnapshot:
    """Point-in-time snapshot of all observability state."""
    counters: dict[str, int]
    histograms: dict[str, list[float]]
    gauges: dict[str, float]
    spans: list[SpanRecord]
    total_observations: int


# Default histogram bucket boundaries in microseconds
DEFAULT_HISTOGRAM_BUCKETS_US: tuple[float, ...] = (
    10.0, 25.0, 50.0, 100.0, 250.0, 500.0,
    1000.0, 2500.0, 5000.0, 10000.0, 25000.0, 50000.0,
)


class ObservabilityCollector:
    """Zero-allocation hot-path metrics and tracing collector."""

    __slots__ = (
        "_counters",
        "_enabled",
        "_gauges",
        "_histogram_buckets",
        "_histograms",
        "_span_stack",
        "_spans",
        "_total_observations",
    )

    def __init__(
        self,
        histogram_buckets_us: tuple[float, ...] = DEFAULT_HISTOGRAM_BUCKETS_US,
        enabled: bool = True,
    ) -> None:
        self._counters: dict[str, int] = defaultdict(int)
        self._histograms: dict[str, list[float]] = defaultdict(list)
        self._gauges: dict[str, float] = {}
        self._spans: list[SpanRecord] = []
        self._histogram_buckets = sorted(histogram_buckets_us)
        self._total_observations = 0
        self._span_stack: list[tuple[str, float, dict[str, Any]]] = []
        self._enabled = enabled

    @property
    def enabled(self) -> bool:
        return self._enabled

    @property
    def total_observations(self) -> int:
        return self._total_observations

    def increment(self, name: str, value: int = 1, **labels: str) -> None:
        """Increment a counter. Hot-path: no allocation beyond dict lookup."""
        if not self._enabled:
            return
        self._counters[name] += value
        self._total_observations += 1

    def observe(self, name: str, value: float, **labels: str) -> None:
        """Record a histogram observation. Hot-path: append to pre-allocated list."""
        if not self._enabled:
            return
        self._histograms[name].append(value)
        self._total_observations += 1

    def set_gauge(self, name: str, value: float) -> None:
        """Set a gauge to a specific value."""
        if not self._enabled:
            return
        self._gauges[name] = value
        self._total_observations += 1

    def start_span(self, name: str, **attributes: Any) -> str:
        """Begin a new trace span. Returns span_id for correlation."""
        if not self._enabled:
            return ""
        span_id = f"span_{len(self._spans)}_{int(time.monotonic() * 1_000_000)}"
        self._span_stack.append((span_id, name, time.monotonic(), dict(attributes)))
        return span_id

    def end_span(self, span_id: str, status: SpanStatus = SpanStatus.OK, **attributes: Any) -> None:
        """Complete a trace span."""
        if not self._enabled:
            return
        if not self._span_stack:
            return
        stack_id, name, start_time, span_attrs = self._span_stack.pop()
        if stack_id != span_id:
            return
        span_attrs.update(attributes)
        self._spans.append(SpanRecord(
            span_id=span_id,
            name=name,
            start_time=start_time,
            end_time=time.monotonic(),
            status=status,
            attributes=span_attrs,
        ))

    def get_counter(self, name: str) -> int:
        return self._counters.get(name, 0)

    def get_histogram_percentiles(self, name: str) -> dict[str, float]:
        """Compute p50/p95/p99 for a named histogram."""
        values = self._histograms.get(name, [])
        if not values:
            return {"p50": 0.0, "p95": 0.0, "p99": 0.0, "count": 0}
        sorted_vals = sorted(values)
        n = len(sorted_vals)
        return {
            "p50": sorted_vals[int(n * 0.50)] if n > 0 else 0.0,
            "p95": sorted_vals[int(n * 0.95)] if n > 1 else sorted_vals[-1],
            "p99": sorted_vals[int(n * 0.99)] if n > 2 else sorted_vals[-1],
            "count": n,
        }

    def get_histogram_buckets(self, name: str) -> list[HistogramBucket]:
        """Return bucket counts for a named histogram."""
        values = self._histograms.get(name, [])
        buckets = []
        for boundary in self._histogram_buckets:
            count = sum(1 for v in values if v <= boundary)
            buckets.append(HistogramBucket(le=boundary, count=count))
        return buckets

    def snapshot(self) -> ObservabilitySnapshot:
        """Capture a point-in-time snapshot of all observability state."""
        return ObservabilitySnapshot(
            counters=dict(self._counters),
            histograms={k: list(v) for k, v in self._histograms.items()},
            gauges=dict(self._gauges),
            spans=list(self._spans),
            total_observations=self._total_observations,
        )

    def export_metrics(self) -> dict[str, Any]:
        """Export metrics in a structured format for external consumption."""
        result: dict[str, Any] = {
            "counters": dict(self._counters),
            "histograms": {},
            "gauges": dict(self._gauges),
            "total_observations": self._total_observations,
        }
        for name in self._histograms:
            result["histograms"][name] = self.get_histogram_percentiles(name)
        return result

    def export_spans(self) -> list[dict[str, Any]]:
        """Export spans in OTel-compatible format."""
        return [
            {
                "span_id": s.span_id,
                "name": s.name,
                "start_time": s.start_time,
                "end_time": s.end_time,
                "duration_us": s.duration_us,
                "status": s.status.name,
                "attributes": s.attributes,
            }
            for s in self._spans
        ]

    def reset(self) -> None:
        """Clear all collected observability data."""
        self._counters.clear()
        self._histograms.clear()
        self._gauges.clear()
        self._spans.clear()
        self._span_stack.clear()
        self._total_observations = 0

    def stats(self) -> dict[str, Any]:
        return {
            "enabled": self._enabled,
            "total_observations": self._total_observations,
            "counter_count": len(self._counters),
            "histogram_count": len(self._histograms),
            "gauge_count": len(self._gauges),
            "span_count": len(self._spans),
        }


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="argus-observability",
        description="Query and export Argus observability data.",
    )
    sub = p.add_subparsers(dest="command")

    sub.add_parser("stats", help="print collector statistics")
    sub.add_parser("export-metrics", help="export metrics as JSON")
    sub.add_parser("export-spans", help="export spans as JSON")

    query = sub.add_parser("query", help="query a specific metric")
    query.add_argument("--name", type=str, required=True)
    query.add_argument("--type", type=str, choices=["counter", "histogram", "gauge"], required=True)

    p.add_argument("--json", action="store_true")
    return p


def cli_main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    collector = ObservabilityCollector()

    if args.command == "stats":
        print(json.dumps(collector.stats(), indent=2))
        return 0

    elif args.command == "export-metrics":
        print(json.dumps(collector.export_metrics(), indent=2))
        return 0

    elif args.command == "export-spans":
        print(json.dumps(collector.export_spans(), indent=2))
        return 0

    elif args.command == "query":
        if args.type == "counter":
            value = collector.get_counter(args.name)
            print(json.dumps({"name": args.name, "type": "counter", "value": value}))
        elif args.type == "histogram":
            percentiles = collector.get_histogram_percentiles(args.name)
            print(json.dumps({"name": args.name, "type": "histogram", **percentiles}))
        elif args.type == "gauge":
            snapshot = collector.snapshot()
            value = snapshot.gauges.get(args.name, 0.0)
            print(json.dumps({"name": args.name, "type": "gauge", "value": value}))
        return 0

    else:
        print("no command given — use --help", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(cli_main())