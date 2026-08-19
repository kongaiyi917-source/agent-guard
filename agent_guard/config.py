"""Configuration manager for agent-guard."""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from .types import Action, RiskLevel


@dataclass
class GuardConfig:
    """Configuration settings controlling inspection behavior and policy thresholds."""

    # Default action threshold: Commands at or above this risk level will be blocked
    block_threshold: RiskLevel = RiskLevel.HIGH
    
    # Action threshold for warning: Commands at or above this will emit a warning
    warn_threshold: RiskLevel = RiskLevel.MEDIUM
    
    # Default action if blocked
    default_action: Action = Action.BLOCK
    
    # Audit log settings
    audit_enabled: bool = True
    audit_log_path: str = os.path.expanduser("~/.agent_guard/audit.jsonl")
    
    # Legacy field name: enables a workspace-containment heuristic, not OS isolation.
    sandbox_mode: bool = True
    allowed_working_dirs: List[str] = field(default_factory=lambda: [os.getcwd()])
    
    # Command timeout in seconds for runner
    command_timeout_seconds: int = 60
    
    # Custom rule file path
    custom_rules_path: Optional[str] = None
    
    # Enable deep de-obfuscation
    enable_deep_inspection: bool = True

    @classmethod
    def load(cls, config_path: Optional[str] = None) -> GuardConfig:
        """Load configuration from JSON file or return sensible defaults."""
        search_paths = [
            config_path,
            os.environ.get("AGENT_GUARD_CONFIG"),
            os.path.join(os.getcwd(), ".agent-guard.json"),
            os.path.expanduser("~/.agent_guard/config.json"),
        ]

        for path in search_paths:
            if path and os.path.isfile(path):
                try:
                    with open(path, "r", encoding="utf-8") as f:
                        data = json.load(f)
                    return cls.from_dict(data)
                except Exception:
                    pass
        return cls()

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> GuardConfig:
        """Instantiate config from dictionary with type conversions."""
        block_thresh = RiskLevel.from_str(data.get("block_threshold", "HIGH")) if isinstance(data.get("block_threshold"), str) else data.get("block_threshold", RiskLevel.HIGH)
        warn_thresh = RiskLevel.from_str(data.get("warn_threshold", "MEDIUM")) if isinstance(data.get("warn_threshold"), str) else data.get("warn_threshold", RiskLevel.MEDIUM)
        
        return cls(
            block_threshold=block_thresh,
            warn_threshold=warn_thresh,
            default_action=Action(data.get("default_action", "BLOCK")),
            audit_enabled=data.get("audit_enabled", True),
            audit_log_path=data.get("audit_log_path", os.path.expanduser("~/.agent_guard/audit.jsonl")),
            sandbox_mode=data.get("sandbox_mode", True),
            allowed_working_dirs=data.get("allowed_working_dirs", [os.getcwd()]),
            command_timeout_seconds=data.get("command_timeout_seconds", 60),
            custom_rules_path=data.get("custom_rules_path"),
            enable_deep_inspection=data.get("enable_deep_inspection", True),
        )

    def to_dict(self) -> Dict[str, Any]:
        """Serialize configuration to JSON-serializable dictionary."""
        return {
            "block_threshold": self.block_threshold.name,
            "warn_threshold": self.warn_threshold.name,
            "default_action": self.default_action.value,
            "audit_enabled": self.audit_enabled,
            "audit_log_path": self.audit_log_path,
            "sandbox_mode": self.sandbox_mode,
            "allowed_working_dirs": self.allowed_working_dirs,
            "command_timeout_seconds": self.command_timeout_seconds,
            "custom_rules_path": self.custom_rules_path,
            "enable_deep_inspection": self.enable_deep_inspection,
        }

    def save(self, target_path: str) -> None:
        """Save configuration to JSON file."""
        p = Path(target_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        with open(p, "w", encoding="utf-8") as f:
            json.dump(self.to_dict(), f, indent=2)
