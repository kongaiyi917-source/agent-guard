"""Core Guard engine that evaluates commands and decides enforcement actions."""

from __future__ import annotations

import time
from typing import List, Optional

from .audit import AuditLogger
from .config import GuardConfig
from .parser import ParsedCommand, ShellParser
from .rules import Rule, get_default_rules
from .types import Action, RiskLevel, RuleMatch, SecurityDecision


class AgentGuard:
    """Zero-dependency high-throughput security guard for AI Coding Agents.
    
    Evaluates shell commands and agent execution intent against multi-layer AST,
    heuristic rules, credential boundaries, and process safety policies.
    """

    def __init__(self, config: Optional[GuardConfig] = None, rules: Optional[List[Rule]] = None):
        self.config = config or GuardConfig.load()
        self.rules: List[Rule] = rules if rules is not None else get_default_rules()
        self.audit_logger = AuditLogger(self.config.audit_log_path) if self.config.audit_enabled else None

    def add_rule(self, rule: Rule) -> None:
        """Register a new custom security rule."""
        self.rules.append(rule)

    def evaluate(self, command: str) -> SecurityDecision:
        """Inspect a raw command string and return an atomic security decision with timing benchmark."""
        t_start = time.perf_counter_ns()
        
        trimmed = command.strip()
        if not trimmed:
            latency_us = (time.perf_counter_ns() - t_start) / 1000.0
            return SecurityDecision(
                command=command,
                allowed=True,
                risk_level=RiskLevel.SAFE,
                action=Action.ALLOW,
                reasons=[],
                matches=[],
                parsed_commands=[],
                latency_us=latency_us,
            )

        # 1. Normalize once, then parse atomic statements and recursive subshells.
        normalized_command = ShellParser.normalize_evasion(trimmed)
        parsed_list = ShellParser.parse_all(normalized_command)
        parsed_summaries = [p.raw_segment for p in parsed_list]

        # 2. Match rules against normalized parsed units and full command.
        all_matches: List[RuleMatch] = []
        for rule in self.rules:
            for parsed in parsed_list:
                match = rule.evaluate(parsed, normalized_command)
                if match:
                    all_matches.append(match)
                    break  # Avoid duplicate matches for same rule on same command

        # 3. Determine peak risk level
        peak_risk = RiskLevel.SAFE
        for match in all_matches:
            if match.risk_level > peak_risk:
                peak_risk = match.risk_level

        # 4. Optional workspace-containment heuristic (legacy sandbox_mode setting)
        reasons = [m.reason for m in all_matches]
        if self.config.sandbox_mode:
            for parsed in parsed_list:
                if parsed.program in ("cd", "pushd"):
                    for arg in parsed.args:
                        if arg.startswith("/") and not any(arg.startswith(allowed) for allowed in self.config.allowed_working_dirs):
                            peak_risk = max(peak_risk, RiskLevel.HIGH)
                            reasons.append(f"Directory traversal outside allowed workspaces: {arg}")

        # 5. Enforce Action Decision based on thresholds
        allowed = True
        action = Action.ALLOW

        if peak_risk >= self.config.block_threshold:
            allowed = False
            action = self.config.default_action
        elif peak_risk >= self.config.warn_threshold:
            action = Action.WARN

        latency_us = (time.perf_counter_ns() - t_start) / 1000.0

        decision = SecurityDecision(
            command=command,
            allowed=allowed,
            risk_level=peak_risk,
            action=action,
            reasons=reasons,
            matches=all_matches,
            parsed_commands=parsed_summaries,
            latency_us=latency_us,
        )

        return decision

    def check(self, command: str) -> bool:
        """Quick boolean helper: returns True if command is safe to execute, False otherwise."""
        decision = self.evaluate(command)
        if self.audit_logger:
            self.audit_logger.log_decision(decision)
        return decision.allowed
