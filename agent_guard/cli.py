"""Command-line interface for agent-guard."""

from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional

from .audit import AuditLogger
from .config import GuardConfig
from .guard import AgentGuard
from .runner import CommandRunner
from .types import RiskLevel


# ANSI Color formatting utilities (zero dependency)
class Color:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RED = "\033[31m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    BLUE = "\033[34m"
    CYAN = "\033[36m"
    WHITE = "\033[37m"
    BG_RED = "\033[41m"
    BG_GREEN = "\033[42m"


def _colorize(text: str, color: str) -> str:
    if not sys.stdout.isatty():
        return text
    return f"{color}{text}{Color.RESET}"


BANNER = r"""
  ___                    _      ____                     _ 
 / _ \                  | |    / ___|                   | |
/ /_\ \ __ _  ___ _ __  | |_  | |  __ _   _  __ _ _ __  __| |
|  _  |/ _` |/ _ \ '_ \ | __| | | |_ | | | |/ _` | '__|/ _` |
| | | | (_| |  __/ | | || |_  | |__| | |_| | (_| | |  | (_| |
\_| |_/\__, |\___|_| |_| \__|  \____/ \__,_|\__,_|_|   \__,_|
        __/ |   AI Coding Agent Safety Guardrails
       |___/    Zero-Dependency High-Throughput Interceptor
"""


def cmd_check(args: argparse.Namespace) -> int:
    """Evaluate a command for security threats."""
    config = GuardConfig.load(args.config)
    guard = AgentGuard(config)
    
    command = " ".join(args.command)
    decision = guard.evaluate(command)

    if args.json:
        print(json.dumps(decision.to_dict(), indent=2))
        return 0 if decision.allowed else 1

    # Pretty CLI output
    status_tag = _colorize(" [ALLOWED] ", Color.BG_GREEN + Color.WHITE + Color.BOLD) if decision.allowed else _colorize(" [BLOCKED] ", Color.BG_RED + Color.WHITE + Color.BOLD)
    risk_color = {
        RiskLevel.SAFE: Color.GREEN,
        RiskLevel.LOW: Color.CYAN,
        RiskLevel.MEDIUM: Color.YELLOW,
        RiskLevel.HIGH: Color.RED,
        RiskLevel.CRITICAL: Color.BOLD + Color.RED,
    }.get(decision.risk_level, Color.WHITE)

    print(f"\n{status_tag} Risk: {_colorize(decision.risk_level.name, risk_color)} | Action: {decision.action.value} | Latency: {decision.latency_us:.1f}µs")
    print(f"{_colorize('Command:', Color.BOLD)} {command}")

    if decision.reasons:
        print(f"\n{_colorize('Security Analysis:', Color.BOLD)}")
        for idx, reason in enumerate(decision.reasons, 1):
            print(f"  {idx}. {_colorize(reason, Color.YELLOW)}")

    if decision.matches:
        print(f"\n{_colorize('Triggered Rules:', Color.BOLD)}")
        for m in decision.matches:
            print(f"  • [{m.rule_id}] {m.name} ({m.category.value})")

    print()
    return 0 if decision.allowed else 1


def cmd_exec(args: argparse.Namespace) -> int:
    """Execute a command after agent-guard pre-execution interception."""
    config = GuardConfig.load(args.config)
    runner = CommandRunner(config=config)
    
    command = " ".join(args.command)
    result = runner.run(command)

    if result.blocked:
        if args.json:
            print(json.dumps(result.to_dict(), indent=2), file=sys.stderr)
        else:
            print(_colorize(f"\n🚨 AGENT-GUARD INTERCEPTED DANGEROUS EXECUTION", Color.BOLD + Color.RED), file=sys.stderr)
            print(result.stderr, file=sys.stderr)
        return result.exit_code

    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
    else:
        if result.stdout:
            sys.stdout.write(result.stdout)
            sys.stdout.flush()
        if result.stderr:
            sys.stderr.write(result.stderr)
            sys.stderr.flush()

    return result.exit_code


def cmd_audit(args: argparse.Namespace) -> int:
    """Query and display audit security logs."""
    config = GuardConfig.load(args.config)
    logger = AuditLogger(config.audit_log_path)

    min_risk = RiskLevel.from_str(args.min_risk) if args.min_risk else None
    records = logger.read_records(limit=args.limit, min_risk=min_risk)

    if args.json:
        print(json.dumps([r.to_dict() for r in records], indent=2))
        return 0

    print(f"\n{_colorize('AGENT-GUARD AUDIT TRAIL', Color.BOLD + Color.CYAN)} (Path: {logger.log_path})")
    print("=" * 80)
    if not records:
        print("No audit records found.")
        print("=" * 80)
        return 0

    for r in records:
        status_symbol = _colorize("✔", Color.GREEN) if r.allowed else _colorize("✖", Color.RED)
        risk_colored = _colorize(r.risk_level, Color.RED if r.risk_level in ("HIGH", "CRITICAL") else Color.YELLOW if r.risk_level == "MEDIUM" else Color.GREEN)
        print(f"[{r.timestamp}] {status_symbol} [{risk_colored}] {r.command}")
        if r.reasons:
            for reason in r.reasons:
                print(f"    ↳ {reason}")
    print("=" * 80)
    print(f"Showing {len(records)} events.\n")
    return 0


def cmd_rules(args: argparse.Namespace) -> int:
    """List all registered security rules and active protections."""
    from .rules import get_default_rules
    rules = get_default_rules()

    # Filter by category
    if getattr(args, "category", None):
        target_cat = args.category.strip().lower()
        rules = [r for r in rules if r.category.value.lower() == target_cat or r.category.name.lower() == target_cat]

    # Filter by risk level (minimum threshold filter: specified level and above)
    if getattr(args, "level", None):
        target_lvl = RiskLevel.from_str(args.level)
        rules = [r for r in rules if r.risk_level >= target_lvl]

    # Limit results
    if getattr(args, "limit", None) and args.limit > 0:
        rules = rules[: args.limit]

    if args.json:
        data = [
            {
                "id": r.id,
                "name": r.name,
                "category": r.category.value,
                "risk_level": r.risk_level.name,
                "description": r.description,
                "remediation": r.remediation,
            }
            for r in rules
        ]
        print(json.dumps(data, indent=2))
        return 0

    print(f"\n{_colorize('ACTIVE AGENT-GUARD SECURITY POLICIES', Color.BOLD + Color.CYAN)} ({len(rules)} Rules)")
    print("=" * 90)
    if not rules:
        print("No matching security rules found.")
    for r in rules:
        risk_color = Color.RED if r.risk_level >= RiskLevel.HIGH else Color.YELLOW if r.risk_level >= RiskLevel.MEDIUM else Color.GREEN
        print(f"[{_colorize(r.id, Color.BOLD)}] {_colorize(r.name, Color.WHITE)} | Risk: {_colorize(r.risk_level.name, risk_color)} | Cat: {r.category.value}")
        print(f"    Desc: {r.description}")
        print(f"    Fix:  {_colorize(r.remediation, Color.DIM)}")
        print("-" * 90)
    print()
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    """Main CLI entrypoint."""
    parser = argparse.ArgumentParser(
        prog="agent-guard",
        description="agent-guard: Zero-Dependency AI Coding Agent Execution Guardrails & Pre-Execution Interceptor",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version="agent-guard 0.1.0")
    parser.add_argument("--config", "-c", type=str, help="Path to custom config.json")
    
    subparsers = parser.add_subparsers(dest="subcommand", help="Available subcommands")

    # Command: check / evaluate / inspect
    parser_check = subparsers.add_parser("check", aliases=["evaluate", "inspect"], help="Inspect a command for security threats without running it")
    parser_check.add_argument("command", nargs=argparse.REMAINDER, help="Command string to inspect")
    parser_check.add_argument("--json", action="store_true", help="Output decision as JSON")

    # Command: exec / run
    parser_exec = subparsers.add_parser("exec", aliases=["run"], help="Execute a command with pre-execution safety interception")
    parser_exec.add_argument("command", nargs=argparse.REMAINDER, help="Command string to execute")
    parser_exec.add_argument("--json", action="store_true", help="Output execution result as JSON")

    # Command: audit
    parser_audit = subparsers.add_parser("audit", help="Display recent security audit records")
    parser_audit.add_argument("--limit", "-n", type=int, default=20, help="Number of records to show")
    parser_audit.add_argument("--min-risk", type=str, help="Filter by minimum risk level (SAFE/LOW/MEDIUM/HIGH/CRITICAL)")
    parser_audit.add_argument("--json", action="store_true", help="Output records as JSON")

    # Command: rules
    parser_rules = subparsers.add_parser("rules", help="List all security inspection rules")
    parser_rules.add_argument("--limit", "-n", type=int, default=None, help="Maximum number of rules to display")
    parser_rules.add_argument("--category", "-c", type=str, default=None, help="Filter by category (e.g., file_destruction, credential_exposure)")
    parser_rules.add_argument("--level", "-l", type=str, default=None, help="Filter by minimum risk level (safe, low, medium, high, critical) - returns specified level and above")
    parser_rules.add_argument("--json", action="store_true", help="Output rules as JSON")

    args = parser.parse_args(argv)

    if not args.subcommand:
        if sys.stdout.isatty():
            print(_colorize(BANNER, Color.CYAN))
        parser.print_help()
        return 0

    if args.subcommand in ("check", "evaluate", "inspect"):
        return cmd_check(args)
    elif args.subcommand in ("exec", "run"):
        return cmd_exec(args)
    elif args.subcommand == "audit":
        return cmd_audit(args)
    elif args.subcommand == "rules":
        return cmd_rules(args)

    return 0


if __name__ == "__main__":
    sys.exit(main())
