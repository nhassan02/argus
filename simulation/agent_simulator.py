"""Argus agent simulator — drives real gateway interception for testing and demonstration."""

from __future__ import annotations

import argparse
import json
import sys
import time
from dataclasses import dataclass, field
from enum import IntEnum
from pathlib import Path
from typing import Any

from argus.interception.a2a_gateway import A2AGateway
from argus.interception.mcp_gateway import MCPGateway


class SimVerdict(IntEnum):
    ADMITTED = 0
    ADMITTED_MASKED = 1
    REJECTED = 2
    ERROR = 3


class Protocol(IntEnum):
    MCP = 0
    A2A = 1


@dataclass(frozen=True, slots=True)
class ScenarioStep:
    """A single step in a simulation scenario."""
    step_id: str
    protocol: Protocol
    method: str
    payload: dict[str, Any]
    raw_payload: str | None = None
    authenticated: bool = False
    expected_verdict: str = ""
    expected_stage: str = ""


@dataclass(frozen=True, slots=True)
class ScenarioSetup:
    """Configuration block that initializes gateways before scenario execution."""
    tools: dict[str, dict[str, Any]] = field(default_factory=dict)
    allowlist: dict[str, str] = field(default_factory=dict)
    agents: dict[str, dict[str, Any]] = field(default_factory=dict)
    grants: list[dict[str, Any]] = field(default_factory=list)
    policies: list[dict[str, Any]] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class ScenarioResult:
    """Result of running a single scenario step through the real gateway."""
    step_id: str
    actual_verdict: str
    actual_stage: str = ""
    latency_us: float = 0.0
    detail: str = ""
    matched_expected: bool = False

    @property
    def passed(self) -> bool:
        return self.actual_verdict in ("ADMITTED", "ADMITTED_MASKED")


@dataclass(frozen=True, slots=True)
class ScenarioReport:
    """Complete report for a scenario run with per-step ground truth."""
    scenario_name: str
    results: tuple[ScenarioResult, ...]
    total_steps: int = 0
    admitted_count: int = 0
    admitted_masked_count: int = 0
    rejected_count: int = 0
    error_count: int = 0
    matched_count: int = 0

    @property
    def all_matched(self) -> bool:
        return self.matched_count == self.total_steps and self.total_steps > 0


class AgentSimulator:
    """Drives real MCP and A2A gateways with scenario-defined payloads.

    Unlike a heuristic simulator that guesses verdicts from payload content,
    this class constructs actual JSON-RPC envelopes and passes them through
    the real interception pipeline, recording what actually happens at each
    stage rather than what a simplified model predicts.
    """

    __slots__ = ("_results", "_run_count", "_scenarios", "_setups")

    def __init__(self) -> None:
        self._scenarios: dict[str, list[ScenarioStep]] = {}
        self._setups: dict[str, ScenarioSetup] = {}
        self._results: list[ScenarioReport] = []
        self._run_count = 0

    @property
    def run_count(self) -> int:
        return self._run_count

    @property
    def scenario_count(self) -> int:
        return len(self._scenarios)

    def load_scenario(self, name: str, steps: list[dict[str, Any]], setup: dict[str, Any] | None = None) -> int:
        """Load a scenario from structured step definitions and optional setup block."""
        parsed_steps = []
        for s in steps:
            protocol_str = s.get("protocol", "MCP")
            protocol = Protocol[protocol_str.upper()] if isinstance(protocol_str, str) else Protocol(protocol_str)
            step = ScenarioStep(
                step_id=s["step_id"],
                protocol=protocol,
                method=s["method"],
                payload=s.get("payload", {}),
                raw_payload=s.get("raw_payload"),
                authenticated=s.get("authenticated", False),
                expected_verdict=s.get("expected_verdict", ""),
                expected_stage=s.get("expected_stage", ""),
            )
            parsed_steps.append(step)

        self._scenarios[name] = parsed_steps

        if setup:
            self._setups[name] = ScenarioSetup(
                tools=setup.get("tools", {}),
                allowlist=setup.get("allowlist", {}),
                agents=setup.get("agents", {}),
                grants=setup.get("grants", []),
                policies=setup.get("policies", []),
            )
        else:
            self._setups[name] = ScenarioSetup()

        return len(parsed_steps)

    def load_scenario_file(self, path: str) -> int:
        """Load a scenario from a JSON file including its setup block."""
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        name = data.get("name", Path(path).stem)
        steps = data.get("steps", [])
        setup = data.get("setup")
        return self.load_scenario(name, steps, setup)

    def _configure_mcp_gateway(self, setup: ScenarioSetup) -> MCPGateway:
        """Build an MCP gateway configured with the scenario's tools and allowlist."""
        gateway = MCPGateway()

        if setup.tools:
            gateway.register_tools(setup.tools)

        if setup.allowlist:
            gateway.register_allowlist(setup.allowlist)

        return gateway

    def _configure_a2a_gateway(self, setup: ScenarioSetup) -> A2AGateway:
        """Build an A2A gateway configured with the scenario's agents and grants."""
        gateway = A2AGateway()

        for agent_id, agent_data in setup.agents.items():
            gateway.register_agent(agent_id, agent_data.get("public_key", ""))

        for grant in setup.grants:
            if grant.get("revoked", False):
                continue
            ttl = grant.get("ttl_seconds", 0.0)
            gateway.grant_capability(
                grantor_id=grant["grantor"],
                grantee_id=grant["grantee"],
                capability=grant["capability"],
                scope_str=grant.get("scope", "READ"),
                ttl_seconds=ttl,
            )

        return gateway

    def _build_payload_bytes(self, step: ScenarioStep) -> bytes:
        """Construct the raw JSON-RPC payload for a step.

        If the step defines a raw_payload string, it is used directly —
        this supports malformed-envelope scenarios where the payload is
        intentionally not valid JSON.
        """
        if step.raw_payload is not None:
            return step.raw_payload.encode("utf-8")

        return json.dumps({
            "jsonrpc": "2.0",
            "method": step.method,
            "id": step.step_id,
            "params": step.payload,
        }).encode("utf-8")

    def _match_verdict(self, actual: str, expected: str) -> bool:
        """Compare actual verdict against expected, handling naming differences."""
        if not expected:
            return True
        return actual.upper() == expected.upper()

    def _match_stage(self, actual: str, expected: str) -> bool:
        """Compare actual rejection stage against expected stage."""
        if not expected:
            return True
        return actual.lower() == expected.lower()

    def run_scenario(self, name: str) -> ScenarioReport:
        """Run a loaded scenario through the real gateways and record ground truth."""
        self._run_count += 1

        if name not in self._scenarios:
            return ScenarioReport(
                scenario_name=name,
                results=(),
                error_count=1,
            )

        setup = self._setups.get(name, ScenarioSetup())
        steps = self._scenarios[name]

        mcp_gateway = self._configure_mcp_gateway(setup)
        a2a_gateway = self._configure_a2a_gateway(setup)

        results: list[ScenarioResult] = []
        admitted = 0
        admitted_masked = 0
        rejected = 0
        errors = 0
        matched = 0

        for step in steps:
            t0 = time.monotonic()
            payload_bytes = self._build_payload_bytes(step)

            if step.protocol == Protocol.MCP:
                verdict_enum, request, rejection = mcp_gateway.intercept(  # noqa: RUF059
                    payload_bytes, agent_authenticated=step.authenticated
                )
                actual_verdict = verdict_enum.name
                actual_stage = rejection.stage if rejection else "complete"
                detail = rejection.message if rejection else ""

            elif step.protocol == Protocol.A2A:
                verdict_enum, _request, rejection = a2a_gateway.intercept(payload_bytes)
                actual_verdict = verdict_enum.name
                actual_stage = rejection.stage if rejection else "complete"
                detail = rejection.message if rejection else ""

            else:
                actual_verdict = "ERROR"
                actual_stage = ""
                detail = f"unrecognized protocol: {step.protocol}"
                errors += 1
                results.append(ScenarioResult(
                    step_id=step.step_id,
                    actual_verdict=actual_verdict,
                    actual_stage=actual_stage,
                    latency_us=(time.monotonic() - t0) * 1_000_000,
                    detail=detail,
                    matched_expected=False,
                ))
                continue

            elapsed_us = (time.monotonic() - t0) * 1_000_000

            if actual_verdict == "ADMITTED":
                admitted += 1
            elif actual_verdict == "ADMITTED_MASKED":
                admitted_masked += 1
            else:
                rejected += 1

            verdict_match = self._match_verdict(actual_verdict, step.expected_verdict)
            stage_match = self._match_stage(actual_stage, step.expected_stage)
            step_matched = verdict_match and stage_match

            if step_matched:
                matched += 1

            results.append(ScenarioResult(
                step_id=step.step_id,
                actual_verdict=actual_verdict,
                actual_stage=actual_stage,
                latency_us=elapsed_us,
                detail=detail,
                matched_expected=step_matched,
            ))

        report = ScenarioReport(
            scenario_name=name,
            results=tuple(results),
            total_steps=len(steps),
            admitted_count=admitted,
            admitted_masked_count=admitted_masked,
            rejected_count=rejected,
            error_count=errors,
            matched_count=matched,
        )
        self._results.append(report)
        return report

    def run_all(self) -> list[ScenarioReport]:
        """Run all loaded scenarios and return their reports."""
        reports = []
        for name in self._scenarios:
            reports.append(self.run_scenario(name))
        return reports

    def export_report(self) -> list[dict[str, Any]]:
        """Export all scenario reports as structured data for test-suite consumption."""
        return [
            {
                "scenario": r.scenario_name,
                "total_steps": r.total_steps,
                "admitted": r.admitted_count,
                "admitted_masked": r.admitted_masked_count,
                "rejected": r.rejected_count,
                "errors": r.error_count,
                "matched": r.matched_count,
                "all_matched": r.all_matched,
                "results": [
                    {
                        "step_id": res.step_id,
                        "verdict": res.actual_verdict,
                        "stage": res.actual_stage,
                        "latency_us": round(res.latency_us, 1),
                        "matched_expected": res.matched_expected,
                        "detail": res.detail,
                    }
                    for res in r.results
                ],
            }
            for r in self._results
        ]

    def stats(self) -> dict[str, Any]:
        return {
            "scenarios_loaded": len(self._scenarios),
            "runs_completed": self._run_count,
            "total_reports": len(self._results),
            "total_steps_across_all": sum(r.total_steps for r in self._results),
            "total_matched": sum(r.matched_count for r in self._results),
        }


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="argus-agent-simulator",
        description="Drive real Argus gateways with scenario-defined payloads and record ground truth.",
    )
    sub = p.add_subparsers(dest="command")

    load = sub.add_parser("load", help="load scenarios from files")
    load.add_argument("--scenario-files", type=str, nargs="+", required=True)

    run = sub.add_parser("run", help="run loaded scenarios through real gateways")
    run.add_argument("--scenario", type=str, help="specific scenario to run")
    run.add_argument("--all", action="store_true", help="run all scenarios")

    sub.add_parser("report", help="export simulation reports as JSON")
    sub.add_parser("stats", help="print simulator statistics")

    p.add_argument("--json", action="store_true")
    return p


def cli_main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    simulator = AgentSimulator()

    if args.command == "load":
        total_steps = 0
        for path in args.scenario_files:
            try:
                count = simulator.load_scenario_file(path)
                total_steps += count
            except (OSError, json.JSONDecodeError, KeyError) as e:
                print(f"scenario load error ({path}): {e}", file=sys.stderr)
                return 1
        print(f"loaded {len(args.scenario_files)} scenarios with {total_steps} total steps")
        return 0

    elif args.command == "run":
        if args.scenario:
            report = simulator.run_scenario(args.scenario)
            if args.json:
                print(json.dumps({
                    "scenario": report.scenario_name,
                    "admitted": report.admitted_count,
                    "admitted_masked": report.admitted_masked_count,
                    "rejected": report.rejected_count,
                    "errors": report.error_count,
                    "matched": report.matched_count,
                    "all_matched": report.all_matched,
                }))
            else:
                status = "PASS" if report.all_matched else "FAIL"
                print(f"[{status}] {report.scenario_name}: "
                      f"{report.admitted_count} admitted, "
                      f"{report.admitted_masked_count} masked, "
                      f"{report.rejected_count} rejected, "
                      f"{report.matched_count}/{report.total_steps} matched")
        elif args.all:
            reports = simulator.run_all()
            if args.json:
                print(json.dumps(simulator.export_report(), indent=2))
            else:
                all_pass = True
                for r in reports:
                    status = "PASS" if r.all_matched else "FAIL"
                    if not r.all_matched:
                        all_pass = False
                    print(f"[{status}] {r.scenario_name}: "
                          f"{r.admitted_count} admitted, "
                          f"{r.admitted_masked_count} masked, "
                          f"{r.rejected_count} rejected, "
                          f"{r.matched_count}/{r.total_steps} matched")
                print(f"\n{'ALL PASSED' if all_pass else 'SOME FAILED'}: "
                      f"{len(reports)} scenarios")
        else:
            print("specify --scenario or --all", file=sys.stderr)
            return 1
        return 0

    elif args.command == "report":
        print(json.dumps(simulator.export_report(), indent=2))
        return 0

    elif args.command == "stats":
        print(json.dumps(simulator.stats(), indent=2))
        return 0

    else:
        print("no command given — use --help", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(cli_main())