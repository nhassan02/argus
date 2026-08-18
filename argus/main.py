"""Argus main — composition root and CLI entry point.

I built this module to be the single place where all six governance layers
are constructed, wired together, and exposed to the command line. Every
component in the Argus pipeline receives its dependencies from the
initialize() function below — nothing is constructed lazily, and nothing
can be used before this module has built it.

Layers are initialized in strict dependency order:
  1. Interception  (gateways own their internal guards)
  2. Policy        (compiler before proof checker)
  3. Governance    (AST engine components)
  4. A2A Governance (capability + content governors)
  5. Audit         (decision log → signer → verifier)
  6. Return-path   (sanitizer → canary injector)
  +  Observability  (cross-cutting)
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any

from argus.audit.crypto_signer import CryptoSigner
from argus.audit.decision_log import DecisionLog
from argus.audit.verifier import AuditVerifier
from argus.governance.a2a_governance.capability import CapabilityGovernor
from argus.governance.a2a_governance.content import ContentGovernor
from argus.governance.ast_engine.equivalence import EquivalenceProver
from argus.governance.ast_engine.rewriter import ASTRewriter
from argus.governance.ast_engine.sql_parser import ASTParser
from argus.interception.a2a_gateway import A2AGateway
from argus.interception.mcp_gateway import MCPGateway
from argus.observability.observability import ObservabilityCollector
from argus.policy.compiler import PolicyCompiler
from argus.policy.proof_checker import ProofChecker
from argus.return_path.canary import CanaryInjector
from argus.return_path.sanitizer import ReturnPathSanitizer, SensitivityLevel


class InitVerdict(IntEnum):
    READY = 0
    CONFIG_ERROR = 1
    SCHEMA_LOAD_ERROR = 2
    POLICY_COMPILE_ERROR = 3


@dataclass(frozen=True, slots=True)
class ArgusConfig:
    """Runtime configuration for the Argus governance plane."""
    byte_limit: int = 4096
    replay_window: float = 300.0
    signing_key: str = "argus-default-signing-key"
    canary_key: str = "argus-default-canary-key"
    sensitivity: str = "MEDIUM"
    observability_enabled: bool = True


@dataclass(frozen=True, slots=True)
class ArgusInstance:
    """A fully initialized Argus governance plane."""
    config: ArgusConfig
    mcp_gateway: MCPGateway
    a2a_gateway: A2AGateway
    policy_compiler: PolicyCompiler
    proof_checker: ProofChecker
    ast_parser: ASTParser
    ast_rewriter: ASTRewriter
    equivalence_prover: EquivalenceProver
    capability_governor: CapabilityGovernor
    content_governor: ContentGovernor
    decision_log: DecisionLog
    crypto_signer: CryptoSigner
    audit_verifier: AuditVerifier
    sanitizer: ReturnPathSanitizer
    canary_injector: CanaryInjector
    observability: ObservabilityCollector
    initialized_at: float = field(default_factory=time.monotonic)


def initialize(config: ArgusConfig) -> ArgusInstance:
    """Initialize all Argus components in strict dependency order.

    Each layer's components are constructed before the next layer begins,
    so downstream layers can reference upstream instances if needed.
    Gateways are self-contained — each constructs its own SizeGuard,
    ProtocolParser, ReplayGuard, SchemaLock, and QueryAllowlist internally.
    """

    # Layer 1: Interception — gateways are self-contained; each constructs
    # its own SizeGuard, ProtocolParser, ReplayGuard, SchemaLock, and
    # QueryAllowlist internally
    mcp_gateway = MCPGateway(
        byte_limit=config.byte_limit,
        replay_window=config.replay_window,
    )
    a2a_gateway = A2AGateway(
        byte_limit=config.byte_limit,
        replay_window=config.replay_window,
    )

    # Layer 2: Policy — compiler before proof checker
    policy_compiler = PolicyCompiler()
    proof_checker = ProofChecker()

    # Layer 3: Governance — AST engine components
    ast_parser = ASTParser()
    ast_rewriter = ASTRewriter()
    equivalence_prover = EquivalenceProver()

    # Layer 4: A2A governance
    capability_governor = CapabilityGovernor(secret_key=config.signing_key)
    content_governor = ContentGovernor()

    # Layer 5: Audit — decision log before signer, signer before verifier
    decision_log = DecisionLog()
    crypto_signer = CryptoSigner(secret_key=config.signing_key)
    audit_verifier = AuditVerifier(secret_key=config.signing_key)

    # Layer 6: Return-path security
    # SensitivityLevel conversion: the config stores a string for CLI
    # convenience; the sanitizer expects the enum. An invalid string
    # here means the caller passed something outside LOW/MEDIUM/HIGH,
    # which is a configuration error, not a runtime surprise.
    sanitizer = ReturnPathSanitizer(
        sensitivity=SensitivityLevel[config.sensitivity],
    )
    canary_injector = CanaryInjector(secret_key=config.canary_key)

    # Cross-cutting: Observability
    observability = ObservabilityCollector(enabled=config.observability_enabled)

    return ArgusInstance(
        config=config,
        mcp_gateway=mcp_gateway,
        a2a_gateway=a2a_gateway,
        policy_compiler=policy_compiler,
        proof_checker=proof_checker,
        ast_parser=ast_parser,
        ast_rewriter=ast_rewriter,
        equivalence_prover=equivalence_prover,
        capability_governor=capability_governor,
        content_governor=content_governor,
        decision_log=decision_log,
        crypto_signer=crypto_signer,
        audit_verifier=audit_verifier,
        sanitizer=sanitizer,
        canary_injector=canary_injector,
        observability=observability,
    )


def load_tool_schemas(
    instance: ArgusInstance, schemas: dict[str, dict[str, Any]]
) -> int:
    """Load tool schemas into the MCP gateway's schema lock.

    Calls register_tools which internally engages the schema lock,
    so the lock is frozen after this call returns. Attempting to
    register additional tools afterward raises RuntimeError.
    """
    return instance.mcp_gateway.register_tools(schemas)


def load_allowlist(
    instance: ArgusInstance, patterns: dict[str, str]
) -> int:
    """Load query allowlist patterns into the MCP gateway.

    Calls register_allowlist which internally engages the allowlist
    lock, so the allowlist is frozen after this call returns. This is
    the whitelist-with-graduated-response model's boot-time step:
    every query not matching a registered pattern will be rejected
    at the allowlist stage (default-deny).
    """
    return instance.mcp_gateway.register_allowlist(patterns)


def load_agents(
    instance: ArgusInstance, agents: dict[str, dict[str, Any]]
) -> int:
    """Register agents in the A2A capability governor.

    Each agent's public_key is hashed internally by the governor.
    Registering the same agent_id twice raises ValueError.
    """
    count = 0
    for agent_id, data in agents.items():
        instance.capability_governor.register_agent(
            agent_id, data.get("public_key", "")
        )
        count += 1
    return count


def load_policies(
    instance: ArgusInstance, rules: list[dict[str, Any]]
) -> tuple[int, str | None]:
    """Load governance rules into the policy compiler and compile them.

    Returns (count, warning) where warning is None if compilation was
    clean, or a string describing conflicts or compilation failure.
    Compiling at load time catches contradictory rules (e.g. PII_MASK
    and COLUMN_DROP on the same column) immediately rather than
    deferring the failure to the first query that triggers it.
    """
    count = instance.policy_compiler.add_rules_batch(rules)
    result = instance.policy_compiler.compile()

    if not result.compiled:
        return count, (
            f"policy compilation failed: {result.verdict.name}"
            f" — {result.error_detail}"
        )

    if result.conflicts:
        conflict_names = [
            f"{c.rule_a_id} ↔ {c.rule_b_id} ({c.conflict_type.name})"
            for c in result.conflicts
        ]
        return count, (
            f"compiled with {len(result.conflicts)} warning(s):"
            f" {'; '.join(conflict_names)}"
        )

    return count, None


def stats(instance: ArgusInstance) -> dict[str, Any]:
    """Collect stats from all components.

    Each component exposes its own stats() method. This function
    aggregates them into a single dict keyed by component name.
    """
    return {
        "mcp_gateway": instance.mcp_gateway.stats(),
        "a2a_gateway": instance.a2a_gateway.stats(),
        "policy_compiler": instance.policy_compiler.stats(),
        "proof_checker": instance.proof_checker.stats(),
        "ast_parser": instance.ast_parser.stats(),
        "ast_rewriter": instance.ast_rewriter.stats(),
        "equivalence_prover": instance.equivalence_prover.stats(),
        "capability_governor": instance.capability_governor.stats(),
        "content_governor": instance.content_governor.stats(),
        "decision_log": instance.decision_log.stats(),
        "crypto_signer": instance.crypto_signer.stats(),
        "audit_verifier": instance.audit_verifier.stats(),
        "sanitizer": instance.sanitizer.stats(),
        "canary_injector": instance.canary_injector.stats(),
        "observability": instance.observability.stats(),
    }


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="argus",
        description="Argus — zero-trust multi-agent governance plane.",
    )
    sub = p.add_subparsers(dest="command")

    init = sub.add_parser("init", help="initialize Argus and report status")
    init.add_argument("--byte-limit", type=int, default=4096)
    init.add_argument("--replay-window", type=float, default=300.0)
    init.add_argument("--signing-key", type=str, default="argus-default-signing-key")
    init.add_argument("--canary-key", type=str, default="argus-default-canary-key")
    init.add_argument(
        "--sensitivity", type=str, default="MEDIUM",
        choices=["LOW", "MEDIUM", "HIGH"],
        help="sanitizer sensitivity level",
    )
    init.add_argument(
        "--no-observability", action="store_true",
        help="disable observability collection",
    )

    load = sub.add_parser("load", help="load schemas, agents, policies, and allowlist")
    load.add_argument("--schemas-file", type=str, help="JSON file of tool schemas")
    load.add_argument("--agents-file", type=str, help="JSON file of agent registrations")
    load.add_argument("--policies-file", type=str, help="JSON file of governance rules")
    load.add_argument("--allowlist-file", type=str, help="JSON file of query allowlist patterns")

    sub.add_parser("stats", help="print stats from all components")

    p.add_argument("--json", action="store_true")
    return p


def cli_main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)

    if args.command == "init":
        config = ArgusConfig(
            byte_limit=args.byte_limit,
            replay_window=args.replay_window,
            signing_key=args.signing_key,
            canary_key=args.canary_key,
            sensitivity=args.sensitivity,
            observability_enabled=not args.no_observability,
        )

        try:
            instance = initialize(config)
        except (KeyError, ValueError) as e:
            # KeyError: invalid sensitivity string that somehow bypassed
            # argparse choices (defensive). ValueError: signing/canary key
            # too short for the crypto components.
            print(f"configuration error: {e}", file=sys.stderr)
            return 1

        if args.json:
            print(json.dumps({
                "verdict": "READY",
                "components": len(stats(instance)),
                "initialized_at": instance.initialized_at,
            }))
        else:
            print(f"READY: {len(stats(instance))} components initialized")
        return 0

    elif args.command == "load":
        # Warn if no files were provided — loading nothing is technically
        # valid but almost always a mistake worth surfacing.
        if not any([
            args.schemas_file, args.agents_file,
            args.policies_file, args.allowlist_file,
        ]):
            print(
                "warning: no files provided — nothing loaded",
                file=sys.stderr,
            )

        config = ArgusConfig()
        instance = initialize(config)

        schemas_loaded = 0
        agents_loaded = 0
        policies_loaded = 0
        policies_warning: str | None = None
        allowlist_loaded = 0

        if args.schemas_file:
            try:
                with open(args.schemas_file, "r", encoding="utf-8") as f:
                    schemas = json.load(f)
                schemas_loaded = load_tool_schemas(instance, schemas)
            except (OSError, json.JSONDecodeError, RuntimeError, ValueError) as e:
                print(f"schemas error: {e}", file=sys.stderr)
                return 1

        if args.agents_file:
            try:
                with open(args.agents_file, "r", encoding="utf-8") as f:
                    agents = json.load(f)
                agents_loaded = load_agents(instance, agents)
            except (OSError, json.JSONDecodeError, ValueError) as e:
                print(f"agents error: {e}", file=sys.stderr)
                return 1

        if args.policies_file:
            try:
                with open(args.policies_file, "r", encoding="utf-8") as f:
                    policies = json.load(f)
                policies_loaded, policies_warning = load_policies(instance, policies)
            except (OSError, json.JSONDecodeError, ValueError, RuntimeError) as e:
                print(f"policies error: {e}", file=sys.stderr)
                return 1

        if args.allowlist_file:
            try:
                with open(args.allowlist_file, "r", encoding="utf-8") as f:
                    patterns = json.load(f)
                allowlist_loaded = load_allowlist(instance, patterns)
            except (OSError, json.JSONDecodeError, RuntimeError) as e:
                print(f"allowlist error: {e}", file=sys.stderr)
                return 1

        # Surface policy compilation warnings after all loading completes,
        # so the user sees them alongside the summary rather than buried
        # mid-output.
        if policies_warning:
            print(f"WARNING: {policies_warning}", file=sys.stderr)

        if args.json:
            output = {
                "schemas_loaded": schemas_loaded,
                "agents_loaded": agents_loaded,
                "policies_loaded": policies_loaded,
                "allowlist_loaded": allowlist_loaded,
            }
            if policies_warning:
                output["policies_warning"] = policies_warning
            print(json.dumps(output))
        else:
            print(
                f"loaded {schemas_loaded} schemas,"
                f" {agents_loaded} agents,"
                f" {policies_loaded} policies,"
                f" {allowlist_loaded} allowlist patterns"
            )
        return 0

    elif args.command == "stats":
        config = ArgusConfig()
        instance = initialize(config)
        print(json.dumps(stats(instance), indent=2))
        return 0

    else:
        print("no command given — use --help", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(cli_main())