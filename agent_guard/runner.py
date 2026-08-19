"""Command runner with pre-execution interception and timeout enforcement."""

from __future__ import annotations

import os
import subprocess
import time
from typing import Dict, Optional

from .audit import AuditLogger
from .config import GuardConfig
from .guard import AgentGuard
from .types import ExecutionResult, SecurityDecision


class CommandRunner:
    """Process wrapper that evaluates commands through AgentGuard before execution."""

    def __init__(self, guard: Optional[AgentGuard] = None, config: Optional[GuardConfig] = None):
        self.config = config or GuardConfig.load()
        self.guard = guard or AgentGuard(self.config)
        self.audit_logger = self.guard.audit_logger or (AuditLogger(self.config.audit_log_path) if self.config.audit_enabled else None)

    def run(
        self,
        command: str,
        cwd: Optional[str] = None,
        env: Optional[Dict[str, str]] = None,
        timeout: Optional[int] = None,
    ) -> ExecutionResult:
        """Evaluate and execute command within secure bounds."""
        effective_timeout = timeout or self.config.command_timeout_seconds
        working_dir = cwd or os.getcwd()

        # 1. Evaluate with security engine
        decision = self.guard.evaluate(command)

        # 2. Intercept blocked commands
        if not decision.allowed:
            if self.audit_logger:
                self.audit_logger.log_decision(decision, exit_code=126, duration_ms=0.0)

            reason_str = "\n".join(f"- {r}" for r in decision.reasons)
            err_msg = (
                f"[agent-guard] BLOCKED (Risk: {decision.risk_level.name})\n"
                f"Command: {command}\n"
                f"Action: {decision.action.value}\n"
                f"Reasons:\n{reason_str}"
            )
            return ExecutionResult(
                command=command,
                allowed=False,
                blocked=True,
                exit_code=126,  # Standard POSIX code for command invoked cannot execute
                stdout="",
                stderr=err_msg,
                duration_ms=0.0,
                decision=decision,
                pid=None,
            )

        # 3. Execute allowed command in subprocess
        t_start = time.perf_counter()
        exit_code = 0
        stdout_str = ""
        stderr_str = ""
        proc_pid = None

        run_env = os.environ.copy()
        if env:
            run_env.update(env)

        try:
            proc = subprocess.Popen(
                command,
                shell=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                cwd=working_dir,
                env=run_env,
            )
            proc_pid = proc.pid
            stdout_str, stderr_str = proc.communicate(timeout=effective_timeout)
            exit_code = proc.returncode
        except subprocess.TimeoutExpired:
            proc.kill()
            stdout_str, stderr_str = proc.communicate()
            exit_code = 124  # Standard timeout exit code
            stderr_str += f"\n[agent-guard] Execution timed out after {effective_timeout}s."
        except Exception as ex:
            exit_code = 1
            stderr_str = f"[agent-guard] Execution failed: {str(ex)}"

        duration_ms = (time.perf_counter() - t_start) * 1000.0

        if self.audit_logger:
            self.audit_logger.log_decision(decision, exit_code=exit_code, duration_ms=duration_ms)

        return ExecutionResult(
            command=command,
            allowed=True,
            blocked=False,
            exit_code=exit_code,
            stdout=stdout_str,
            stderr=stderr_str,
            duration_ms=duration_ms,
            decision=decision,
            pid=proc_pid,
        )
