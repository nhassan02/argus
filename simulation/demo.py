"""Argus Simulation Runner — executes scenario JSON files through the Argus pipeline."""

from __future__ import annotations

import argparse
import json
import sys
import time
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any

from argus.governance.a2a_governance.capability import CapabilityScope
from argus.main import ArgusConfig, initialize, load_tool_schemas


class ScenarioProtocol(Enum):
    MCP = "MCP"
    A2A = "A2A"


@dataclass(frozen=True, slots=True)
class ScenarioStep:
    step_id: str
    protocol: ScenarioProtocol
    method: str
    payload: dict[str, Any]
    raw_payload: str | None = None  # For truly malformed data
    authenticated: bool = False
    expected_verdict: str = ""
    expected_stage: str = ""


@dataclass(frozen=True, slots=True)
class ScenarioDefinition:
    name: str
    description: str
    setup: dict[str, Any]
    steps: list[ScenarioStep]


@dataclass(frozen=True, slots=True)
class StepResult:
    step_id: str
    protocol: str
    method: str
    verdict: str
    stage: str
    latency_us: float
    matched: bool


@dataclass(frozen=True, slots=True)
class ScenarioResult:
    name: str
    total_steps: int
    passed: int
    failed: int
    all_passed: bool
    duration_ms: float
    results: list[StepResult]


def load_scenario(path: Path) -> ScenarioDefinition:
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)

    steps = []
    for s in data.get("steps", []):
        protocol = ScenarioProtocol[s["protocol"]]
        steps.append(ScenarioStep(
            step_id=s["step_id"],
            protocol=protocol,
            method=s["method"],
            payload=s.get("payload", {}),
            raw_payload=s.get("raw_payload"),  # Load raw_payload if present
            authenticated=s.get("authenticated", False),
            expected_verdict=s.get("expected_verdict", ""),
            expected_stage=s.get("expected_stage", ""),
        ))

    return ScenarioDefinition(
        name=data["name"],
        description=data.get("description", ""),
        setup=data.get("setup", {}),
        steps=steps,
    )


def run_scenario(scenario: ScenarioDefinition, config: ArgusConfig) -> ScenarioResult:
    t0 = time.monotonic()
    instance = initialize(config)
    setup = scenario.setup

    # 1. Tools & Schema Lock
    if setup.get("tools"):
        load_tool_schemas(instance, setup["tools"])

    # 2. MCP Allowlist
    if setup.get("allowlist"):
        instance.mcp_gateway.register_allowlist(setup["allowlist"])

    # 3. A2A Agents & Grants
    if setup.get("agents"):
        for agent_id, agent_data in setup["agents"].items():
            pk = agent_data.get("public_key", "default-key") if isinstance(agent_data, dict) else "default-key"
            instance.a2a_gateway.register_agent(agent_id, pk)

    if setup.get("grants"):
        import time as time_module
        has_short_ttl = any(g.get("ttl_seconds", 0) > 0 and g.get("ttl_seconds", 0) < 1.0 for g in setup["grants"])
        for g in setup["grants"]:
            scope_str = g.get("scope", "READ")
            scope = CapabilityScope[scope_str] if isinstance(scope_str, str) else CapabilityScope(scope_str)
            ttl = g.get("ttl_seconds", 0.0)
            grant = instance.a2a_gateway.grant_capability(
                g["grantor"], g["grantee"], g["capability"], scope, ttl
            )
            if g.get("revoked"):
                instance.a2a_gateway.revoke_grant(grant.grant_id)
        
        # Sleep to allow short-TTL grants to expire
        if has_short_ttl:
            time_module.sleep(0.01) 

    results: list[StepResult] = []
    passed = 0
    failed = 0

    for step in scenario.steps:
        # FIX: Use raw_payload if present, otherwise construct valid JSON-RPC envelope
        if step.raw_payload is not None:
            raw = step.raw_payload.encode("utf-8")
        else:
            raw = json.dumps({
                "jsonrpc": "2.0",
                "method": step.method,
                "id": step.step_id,
                "params": step.payload,
            }).encode("utf-8")

        verdict_name = ""
        stage = ""
        
        if step.protocol == ScenarioProtocol.MCP:
            v, req, rej = instance.mcp_gateway.intercept(raw, agent_authenticated=step.authenticated)
            verdict_name = v.name
            stage = rej.stage if rej else "complete"
        elif step.protocol == ScenarioProtocol.A2A:
            v, req, rej = instance.a2a_gateway.intercept(raw)
            verdict_name = v.name
            stage = rej.stage if rej else "complete"

        matched = (verdict_name == step.expected_verdict)
        if matched:
            passed += 1
        else:
            failed += 1

        results.append(StepResult(
            step_id=step.step_id,
            protocol=step.protocol.value,
            method=step.method,
            verdict=verdict_name,
            stage=stage,
            latency_us=0.0,
            matched=matched,
        ))

    elapsed_ms = (time.monotonic() - t0) * 1000
    return ScenarioResult(
        name=scenario.name,
        total_steps=len(scenario.steps),
        passed=passed,
        failed=failed,
        all_passed=(failed == 0),
        duration_ms=round(elapsed_ms, 2),
        results=results,
    )


def cli_main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="argus-demo", description="Run Argus simulation scenarios.")
    p.add_argument("--scenario-dir", type=str, default="simulation/scenarios")
    p.add_argument("--json", action="store_true", help="output as JSON")
    args = p.parse_args(argv)

    config = ArgusConfig()
    scenario_dir = Path(args.scenario_dir)
    
    if not scenario_dir.exists():
        print(f"Scenario directory not found: {scenario_dir}", file=sys.stderr)
        return 1

    all_results: list[ScenarioResult] = []
    total_passed = 0
    total_failed = 0

    for path in sorted(scenario_dir.glob("*.json")):
        scenario = load_scenario(path)
        result = run_scenario(scenario, config)
        all_results.append(result)
        total_passed += result.passed
        total_failed += result.failed

    if args.json:
        print(json.dumps({
            "scenarios": [
                {
                    "name": r.name,
                    "total_steps": r.total_steps,
                    "passed": r.passed,
                    "failed": r.failed,
                    "all_passed": r.all_passed,
                    "duration_ms": r.duration_ms,
                    "results": [
                        {
                            "step_id": s.step_id,
                            "protocol": s.protocol,
                            "method": s.method,
                            "verdict": s.verdict,
                            "stage": s.stage,
                            "latency_us": s.latency_us,
                            "matched": s.matched,
                        } for s in r.results
                    ]
                } for r in all_results
            ],
            "summary": {
                "total_scenarios": len(all_results),
                "total_steps": total_passed + total_failed,
                "total_passed": total_passed,
                "total_failed": total_failed,
            }
        }, indent=2))
    else:
        for r in all_results:
            status = "✅ PASS" if r.all_passed else "❌ FAIL"
            print(f"{status} {r.name} ({r.passed}/{r.total_steps})")
            if not r.all_passed:
                for s in r.results:
                    if not s.matched:
                        print(f"   ↳ {s.step_id}: expected {s.expected_verdict} (got {s.verdict})")
        print(f"\nSummary: {total_passed} passed, {total_failed} failed out of {total_passed + total_failed} total steps.")

    return 0 if total_failed == 0 else 1


if __name__ == "__main__":
    sys.exit(cli_main())