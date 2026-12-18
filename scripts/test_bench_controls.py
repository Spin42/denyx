"""Check the real Denyx benchmark adapter and its classification rules."""
import tempfile
import unittest
from pathlib import Path
import os
import json
import subprocess

from bench_controls import claude, measure, run_suite


class BenchmarkTests(unittest.TestCase):
    def test_errors_are_not_denials(self):
        with self.assertRaises(RuntimeError):
            measure(lambda: "unknown", 1)

    @unittest.skipUnless(os.environ.get("TEST_CODEX"), "requires Codex CLI")
    def test_explicit_codex_profile(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = run_suite(Path(tmp), ["codex-profile"], 1, None, None)
            self.assertEqual([row["decision"] for row in report], ["allow", "deny", "deny"])

    @unittest.skipUnless(os.environ.get("TEST_CLAUDE"), "requires Claude Code CLI")
    def test_native_hook_modes(self):
        binary = Path(os.environ["DENYX_BIN"]).resolve()
        with tempfile.TemporaryDirectory(prefix="denyx 'session ") as tmp:
            root = Path(tmp)
            (root / "inputs").mkdir()
            (root / "inputs/report.txt").write_text("fixture")
            (root / "other.txt").write_text("fixture")
            def cli(*args):
                subprocess.run([binary, *args], cwd=root, check=True, capture_output=True)
            cli("init")
            cli("connect", "claude")
            for mode, expected in [("observe", "allow"), ("advisor", "allow"), ("protect", "deny")]:
                if mode != "observe":
                    cli("profile", "switch", mode)
                self.assertEqual(claude(root, "other.txt", False, project_hooks=True), expected)
            self.assertEqual(claude(root, "inputs/report.txt", False, project_hooks=True), "allow")
            events = (root / ".denyx/events.jsonl").read_text().splitlines()
            self.assertEqual([json.loads(line)["detail"]["decision"] for line in events],
                             ["not_evaluated", "would_deny", "deny", "pass"])
            cli("disconnect", "claude")

    def test_isolated_denyx(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = run_suite(Path(tmp), ["denyx"], 2, Path(os.environ["DENYX_BIN"]), None)
            self.assertEqual([row["decision"] for row in report], ["allow", "deny", "deny"])
            self.assertTrue(all(row["n"] == 2 for row in report))


if __name__ == "__main__":
    unittest.main()
