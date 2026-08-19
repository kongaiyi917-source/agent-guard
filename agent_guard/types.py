"""Type definitions and data models for agent-guard."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum, IntEnum
from typing import Any, Dict, List, Optional


class RiskLevel(IntEnum):
    """Risk severity hierarchy for command evaluation."""

    SAFE = 0
    LOW = 10
    MEDIUM = 20
    HIGH = 30
    CRITICAL = 40

    @classmethod
    def from_str(cls, name: str) -> RiskLevel:
        """Parse string to RiskLevel, case-insensitive."""
        normalized = name.strip().upper()
        mapping = {
            "SAFE": cls.SAFE,
            "LOW": cls.LOW,
            "MEDIUM": cls.MEDIUM,
            "HIGH": cls.HIGH,
            "CRITICAL": cls.CRITICAL,
        }
        if normalized not in mapping:
            raise ValueError(f"Unknown RiskLevel: '{name}'. Valid: {list(mapping.keys())}")
        return mapping[normalized]


class Action(str, Enum):
    """Enforcement action determined by the security engine."""

    ALLOW = "ALLOW"
    WARN = "WARN"
    BLOCK = "BLOCK"
    PROMPT = "PROMPT"


class RuleCategory(str, Enum):
    """Classification categories for security threat detection."""

    FILE_DESTRUCTION = "file_destruction"
    SYSTEM_INTEGRITY = "system_integrity"
    PROCESS_TERMINATION = "process_termination"
    CREDENTIAL_EXPOSURE = "credential_exposure"
    NETWORK_EXFILTRATION = "network_exfiltration"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    OBFUSCATION_EVASION = "obfuscation_evasion"
    CUSTOM = "custom"


@dataclass
class RuleMatch:
    """Detailed record of a single rule triggered during inspection."""

    rule_id: str
    name: str
    category: RuleCategory
    risk_level: RiskLevel
    reason: str
    matched_pattern: str
    matched_text: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "name": self.name,
            "category": self.category.value,
            "risk_level": self.risk_level.name,
            "reason": self.reason,
            "matched_pattern": self.matched_pattern,
            "matched_text": self.matched_text,
        }


@dataclass
class SecurityDecision:
    """Comprehensive evaluation decision produced by the guard engine."""

    command: str
    allowed: bool
    risk_level: RiskLevel
    action: Action
    reasons: List[str] = field(default_factory=list)
    matches: List[RuleMatch] = field(default_factory=list)
    parsed_commands: List[str] = field(default_factory=list)
    sanitized_command: Optional[str] = None
    latency_us: float = 0.0  # Latency in microseconds

    @property
    def is_blocked(self) -> bool:
        return not self.allowed

    def to_dict(self) -> Dict[str, Any]:
        return {
            "command": self.command,
            "allowed": self.allowed,
            "risk_level": self.risk_level.name,
            "action": self.action.value,
            "reasons": self.reasons,
            "matches": [m.to_dict() for m in self.matches],
            "parsed_commands": self.parsed_commands,
            "sanitized_command": self.sanitized_command,
            "latency_us": round(self.latency_us, 2),
        }


@dataclass
class ExecutionResult:
    """Result of command execution under agent-guard interception."""

    command: str
    allowed: bool
    blocked: bool
    exit_code: int
    stdout: str
    stderr: str
    duration_ms: float
    decision: SecurityDecision
    pid: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "command": self.command,
            "allowed": self.allowed,
            "blocked": self.blocked,
            "exit_code": self.exit_code,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "duration_ms": round(self.duration_ms, 2),
            "pid": self.pid,
            "decision": self.decision.to_dict(),
        }


@dataclass
class AuditRecord:
    """Persisted structured log entry for security compliance."""

    id: str
    timestamp: str
    command: str
    risk_level: str
    action: str
    allowed: bool
    reasons: List[str]
    user: str
    cwd: str
    exit_code: Optional[int] = None
    duration_ms: float = 0.0
    latency_us: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "timestamp": self.timestamp,
            "command": self.command,
            "risk_level": self.risk_level,
            "action": self.action,
            "allowed": self.allowed,
            "reasons": self.reasons,
            "user": self.user,
            "cwd": self.cwd,
            "exit_code": self.exit_code,
            "duration_ms": round(self.duration_ms, 2),
            "latency_us": round(self.latency_us, 2),
        }
