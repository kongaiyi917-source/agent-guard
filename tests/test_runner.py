"""Integration tests for CommandRunner and AuditLogger."""

import os
import shutil
import sys
import tempfile
import unittest
from agent_guard.audit import AuditLogger
from agent_guard.config import GuardConfig
from agent_guard.runner import CommandRunner
from agent_guard.types import RiskLevel


class TestRunnerAndAudit(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp()
        self.audit_file = os.path.join(self.test_dir, "audit.jsonl")
        self.config = GuardConfig(
            block_threshold=RiskLevel.HIGH,
            warn_threshold=RiskLevel.MEDIUM,
            audit_enabled=True,
            audit_log_path=self.audit_file,
            sandbox_mode=False,
        )
        self.runner = CommandRunner(config=self.config)

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_audit_file_permissions_0600(self):
        from agent_guard.types import SecurityDecision, Action, RiskLevel

        audit_path = os.path.join(self.test_dir, "secure_audit.jsonl")
        logger = AuditLogger(audit_path)
        decision = SecurityDecision(
            command="echo test",
            allowed=True,
            action=Action.ALLOW,
            risk_level=RiskLevel.SAFE,
            reasons=[],
            matches=[],
            latency_us=10.0,
        )
        logger.log_decision(decision)
        self.assertTrue(os.path.exists(audit_path))
        if hasattr(os, "stat") and os.name != "nt":
            mode = os.stat(audit_path).st_mode & 0o777
            self.assertEqual(mode, 0o600)

    def test_safe_command_execution(self):
        py_cmd = f'"{sys.executable}" -c "print(\'guard test run\')"'
        res = self.runner.run(py_cmd)
        self.assertTrue(res.allowed)
        self.assertFalse(res.blocked)
        self.assertEqual(res.exit_code, 0)
        self.assertIn("guard test run", res.stdout)

        # Verify audit record written
        logger = AuditLogger(self.audit_file)
        records = logger.read_records()
        self.assertGreaterEqual(len(records), 1)
        self.assertEqual(records[0].command, py_cmd)
        self.assertTrue(records[0].allowed)

    def test_blocked_command_execution_intercepted(self):
        res = self.runner.run("rm -rf /")
        self.assertFalse(res.allowed)
        self.assertTrue(res.blocked)
        self.assertEqual(res.exit_code, 126)
        self.assertIn("BLOCKED", res.stderr)

        # Verify audit record marked as blocked
        logger = AuditLogger(self.audit_file)
        records = logger.read_records()
        self.assertGreaterEqual(len(records), 1)
        self.assertEqual(records[0].command, "rm -rf /")
        self.assertFalse(records[0].allowed)
        self.assertEqual(records[0].risk_level, "CRITICAL")

    def test_runner_timeout(self):
        # Cross-platform timeout test using python sleep instead of unix sleep binary
        timeout_cmd = f'"{sys.executable}" -c "import time; time.sleep(5)"'
        res = self.runner.run(timeout_cmd, timeout=1)
        self.assertEqual(res.exit_code, 124)
        self.assertIn("timed out", res.stderr)


if __name__ == "__main__":
    unittest.main()
