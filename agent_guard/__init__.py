"""agent-guard: Zero-Dependency Command Interceptor & Security Guardrails."""

from .audit import AuditLogger
from .config import GuardConfig
from .guard import AgentGuard
from .parser import ParsedCommand, ShellParser
from .rules import Rule, get_default_rules
from .runner import CommandRunner
from .types import (
    Action,
    AuditRecord,
    ExecutionResult,
    RiskLevel,
    RuleCategory,
    RuleMatch,
    SecurityDecision,
)

__version__ = "0.1.0"
__all__ = [
    "AgentGuard",
    "CommandRunner",
    "GuardConfig",
    "AuditLogger",
    "ShellParser",
    "ParsedCommand",
    "Rule",
    "get_default_rules",
    "RiskLevel",
    "Action",
    "RuleCategory",
    "RuleMatch",
    "SecurityDecision",
    "ExecutionResult",
    "AuditRecord",
]
