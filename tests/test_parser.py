"""Unit and integration test suite for ShellParser."""

import unittest
from agent_guard.parser import ShellParser


class TestShellParser(unittest.TestCase):
    def test_split_simple_chains(self):
        cmd = "echo 1 && echo 2 ; echo 3 || echo 4"
        segments = ShellParser.split_chains(cmd)
        self.assertEqual(len(segments), 4)
        self.assertIn("echo 1", segments)
        self.assertIn("echo 2", segments)
        self.assertIn("echo 3", segments)
        self.assertIn("echo 4", segments)

    def test_extract_subshells(self):
        cmd = "echo $(whoami) and `cat /etc/passwd`"
        subshells = ShellParser.extract_subshells(cmd)
        self.assertEqual(len(subshells), 2)
        self.assertEqual(subshells[0], "whoami")
        self.assertEqual(subshells[1], "cat /etc/passwd")

    def test_normalize_evasion(self):
        cmd = "r''m -r\"\"f /"
        normalized = ShellParser.normalize_evasion(cmd)
        self.assertEqual(normalized, "rm -rf /")

        cmd2 = "c\\at /etc/shadow"
        normalized2 = ShellParser.normalize_evasion(cmd2)
        self.assertEqual(normalized2, "cat /etc/shadow")

    def test_parse_atomic_flags_and_env(self):
        cmd = "NODE_ENV=production rm -rf /tmp/test"
        parsed = ShellParser.parse_atomic(cmd)
        self.assertEqual(parsed.program, "rm")
        self.assertIn("-rf", parsed.flags)
        self.assertIn("/tmp/test", parsed.args)

    def test_base64_payload_detection(self):
        # "rm -rf /" in base64 is cm0gLXJmIC8=
        # Long encoded script: echo "cm0gLXJmIC8vZXRjL3Bhc3N3ZA==" | base64 -d
        raw = "echo 'cm0gLXJmIC8vZXRjL3Bhc3N3ZA==' | base64 -d | sh"
        payloads = ShellParser.try_decode_base64(raw)
        self.assertTrue(len(payloads) > 0)
        self.assertIn("rm -rf //etc/passwd", payloads)


if __name__ == "__main__":
    unittest.main()
