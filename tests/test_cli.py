"""End-to-end CLI integration tests."""

import json
import unittest
from io import StringIO
from unittest.mock import patch

from agent_guard.cli import main


class TestCLI(unittest.TestCase):
    def test_cli_check_safe_command(self):
        with patch("sys.stdout", new=StringIO()) as fake_out:
            exit_code = main(["check", "ls", "-la"])
            self.assertEqual(exit_code, 0)
            self.assertIn("ALLOWED", fake_out.getvalue())

    def test_cli_check_dangerous_command_blocked(self):
        with patch("sys.stdout", new=StringIO()) as fake_out:
            exit_code = main(["check", "rm", "-rf", "/"])
            self.assertEqual(exit_code, 1)
            self.assertIn("BLOCKED", fake_out.getvalue())

    def test_cli_check_json_output(self):
        with patch("sys.stdout", new=StringIO()) as fake_out:
            exit_code = main(["check", "--json", "cat", "~/.ssh/id_rsa"])
            self.assertEqual(exit_code, 1)
            data = json.loads(fake_out.getvalue())
            self.assertFalse(data["allowed"])
            self.assertEqual(data["risk_level"], "CRITICAL")

    def test_cli_rules_list(self):
        with patch("sys.stdout", new=StringIO()) as fake_out:
            exit_code = main(["rules", "--json"])
            self.assertEqual(exit_code, 0)
            rules_data = json.loads(fake_out.getvalue())
            self.assertEqual(len(rules_data), 16)

    def test_cli_rules_level_filtering_and_above(self):
        with patch("sys.stdout", new=StringIO()) as fake_out:
            exit_code = main(["rules", "--level", "critical", "--json"])
            self.assertEqual(exit_code, 0)
            rules_data = json.loads(fake_out.getvalue())
            self.assertTrue(all(r["risk_level"] == "CRITICAL" for r in rules_data))
            self.assertEqual(len(rules_data), 9)

        with patch("sys.stdout", new=StringIO()) as fake_out:
            exit_code = main(["rules", "--level", "high", "--json"])
            self.assertEqual(exit_code, 0)
            rules_data = json.loads(fake_out.getvalue())
            self.assertTrue(all(r["risk_level"] in ("HIGH", "CRITICAL") for r in rules_data))
            self.assertEqual(len(rules_data), 16)



if __name__ == "__main__":
    unittest.main()
