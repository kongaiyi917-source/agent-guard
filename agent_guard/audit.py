"""Structured security audit logging subsystem for agent-guard."""

from __future__ import annotations

import getpass
import json
import os
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from .types import AuditRecord, RiskLevel, SecurityDecision


class AuditLogger:
    """Zero-dependency JSON-Lines structured audit trail with query capabilities."""

    def __init__(self, log_path: Optional[str] = None):
        if not log_path:
            log_path = os.path.expanduser("~/.agent_guard/audit.jsonl")
        self.log_path = Path(log_path)
        self._ensure_log_dir()

    def _ensure_log_dir(self) -> None:
        """Create parent directory with secure user-only permissions if not exists."""
        try:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            # Secure directory to 0700 on POSIX
            if hasattr(os, "chmod"):
                os.chmod(self.log_path.parent, 0o700)
        except Exception:
            pass

    def _ensure_file_permissions(self) -> None:
        """Ensure audit log file has strict user-only (0600) permissions on POSIX."""
        try:
            if self.log_path.exists() and hasattr(os, "chmod"):
                os.chmod(self.log_path, 0o600)
        except Exception:
            pass

    def log_decision(
        self,
        decision: SecurityDecision,
        exit_code: Optional[int] = None,
        duration_ms: float = 0.0,
    ) -> AuditRecord:
        """Record a security decision and optional execution outcome."""
        record = AuditRecord(
            id=str(uuid.uuid4()),
            timestamp=datetime.now(timezone.utc).isoformat(),
            command=decision.command,
            risk_level=decision.risk_level.name,
            action=decision.action.value,
            allowed=decision.allowed,
            reasons=decision.reasons,
            user=getpass.getuser(),
            cwd=os.getcwd(),
            exit_code=exit_code,
            duration_ms=duration_ms,
            latency_us=decision.latency_us,
        )

        try:
            with open(self.log_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(record.to_dict()) + "\n")
            self._ensure_file_permissions()
        except Exception:
            # Audit logger should never crash caller process on I/O error
            pass

        return record

    def read_records(self, limit: int = 100, min_risk: Optional[RiskLevel] = None) -> List[AuditRecord]:
        """Query recent audit records in reverse chronological order."""
        if not self.log_path.exists():
            return []

        records: List[AuditRecord] = []
        try:
            with open(self.log_path, "r", encoding="utf-8") as f:
                lines = f.readlines()
                for line in reversed(lines):
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        data = json.loads(line)
                        rec = AuditRecord(
                            id=data["id"],
                            timestamp=data["timestamp"],
                            command=data["command"],
                            risk_level=data["risk_level"],
                            action=data["action"],
                            allowed=data["allowed"],
                            reasons=data.get("reasons", []),
                            user=data.get("user", "unknown"),
                            cwd=data.get("cwd", ""),
                            exit_code=data.get("exit_code"),
                            duration_ms=data.get("duration_ms", 0.0),
                            latency_us=data.get("latency_us", 0.0),
                        )
                        if min_risk:
                            rec_risk = RiskLevel.from_str(rec.risk_level)
                            if rec_risk < min_risk:
                                continue
                        records.append(rec)
                        if len(records) >= limit:
                            break
                    except Exception:
                        continue
        except Exception:
            return []

        return records

    def clear(self) -> None:
        """Clear audit trail log file."""
        if self.log_path.exists():
            try:
                self.log_path.unlink()
            except Exception:
                pass
