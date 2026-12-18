"""Loopback-only integration checks for built Denyx binaries."""
import http.server
import json
import time
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest

BIN = Path(os.environ.get("CARGO_TARGET_DIR", "target")).resolve() / "debug"
POLICY = 'inherits="secure-defaults"\n[filesystem]\nread_allow=["inputs/*.txt"]\n'


class Team(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "inputs").mkdir()
        (self.root / "inputs/example.txt").write_text("fixture")
        self.events = []
        self.policy = POLICY
        self.gets = 0
        self.status = 204
        case = self

        class Endpoint(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                case.gets += 1
                self.send_response(200)
                self.end_headers()
                self.wfile.write(case.policy.encode())

            def do_POST(self):
                case.events.append(json.loads(self.rfile.read(int(self.headers['content-length']))))
                self.send_response(case.status)
                self.end_headers()

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Endpoint)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=lambda: server.serve_forever(0.05), daemon=True).start()
        url = f"http://127.0.0.1:{server.server_port}"
        self.env = dict(PATH=os.environ["PATH"], HOME=str(self.root),
                        DENYX_POLICY_URL=url+"/policy", DENYX_AUDIT_URL=url+"/audit")

    def cli(self, *args, data="", ok=True):
        result = subprocess.run([BIN / "denyx", *args], env=self.env, cwd=self.root,
                                input=data, text=True, capture_output=True, timeout=15)
        self.assertEqual(result.returncode == 0, ok, result.stderr)
        return result

    def hook(self, ok=True):
        return self.cli("hook", "--config", "denyx.config.toml", ok=ok, data=json.dumps({
            "session_id": "session", "tool_name": "Read",
            "tool_input": {"file_path": "inputs/example.txt"}}))

    def mcp(self, *flags):
        proc = subprocess.Popen([BIN / "denyx-mcp", *flags], env=self.env, cwd=self.root,
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True)
        self.addCleanup(proc.communicate, timeout=6)
        def request(method, params):
            proc.stdin.write(json.dumps(dict(jsonrpc="2.0", id=1, method=method, params=params))+"\n")
            proc.stdin.flush()
            row = proc.stdout.readline()
            self.assertTrue(row, "MCP failed to respond")
            return json.loads(row)["result"]
        request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}})
        request("notifications/initialized", {})
        def call(tool_name="denyx_fs_read", **args):
            return request("tools/call", {"name": tool_name, "arguments": args or {"path": "inputs/example.txt"}})
        return call

    def test_event_identity(self):
        self.cli("init")
        self.cli("feature", "enable", "reporting")
        self.hook()
        self.hook()
        self.assertEqual(self.events[0]["task_id"], self.events[1]["task_id"])
        self.assertFalse(self.mcp()()["isError"])
        first = self.events[-1]
        self.assertFalse(self.mcp()()["isError"])
        self.assertNotEqual(first["task_id"], self.events[-1]["task_id"])
        self.assertEqual(len(set(e["event_id"] for e in self.events)), len(self.events))
        self.assertNotEqual(first["instance_id"], self.events[-1]["instance_id"])
        self.status = 503
        self.hook()
        self.assertEqual(self.events[-1]["event_id"], self.events[-2]["event_id"])
        local = (self.root / ".denyx/events.jsonl").read_text().splitlines()
        self.assertEqual(json.loads(local[-1])["event_id"], self.events[-1]["event_id"])

    def test_remote_profile(self):
        self.env["DENYX_TELEMETRY"] = "standard"
        import hashlib
        self.cli("init", "--profile", "protect", "--remote-policy")
        self.assertFalse((self.root / "policy.toml").exists())
        self.cli("feature", "enable", "reporting")
        digest = hashlib.sha256(self.policy.encode()).hexdigest()
        status = json.loads(self.cli("status", "--json").stdout)
        self.assertEqual(status["policy_source"], "remote")
        self.assertEqual(status["policy_revision"], digest)
        self.hook()
        self.assertEqual(self.events[-1]["layer"], "hook")
        self.assertEqual(self.events[-1]["matched_rule"], "filesystem.read_allow")
        self.assertEqual(self.events[-1]["pattern_digest"], hashlib.sha256(b"inputs/*.txt").hexdigest())
        (self.root / "read.star").write_text("print(fs.read('inputs/example.txt'))")
        self.cli("run", "--config", "denyx.config.toml", "read.star")
        self.assertFalse(self.mcp("--config", "denyx.config.toml")()["isError"])
        self.assertGreaterEqual(len(self.events), 3)
        for event in self.events:
            self.assertEqual(event["policy_source"], "remote")
            self.assertEqual(event["policy_revision"], digest)
        self.policy = 'inherits="secure-defaults"\n'
        self.hook(ok=False)
        self.cli("run", "--config", "denyx.config.toml", "read.star", ok=False)
        self.policy = ""
        self.cli("status", ok=False)
        (self.root / "policy.toml").write_text(POLICY)
        self.cli("policy", "source", "local")
        self.hook()
        self.assertEqual(self.events[-1]["policy_source"], "local")
        self.cli("policy", "source", "remote", ok=False)
        self.hook()
        self.policy = POLICY
        self.cli("policy", "source", "remote")
        self.env.pop("DENYX_POLICY_URL")
        self.hook(ok=False)

    def test_policy_refresh(self):
        self.cli("init", "--profile", "protect", "--remote-policy")
        self.cli("feature", "enable", "reporting")
        for flags in [(), ("--config", "denyx.config.toml")]:
            self.policy = POLICY
            call = self.mcp(*flags, "--policy-refresh-seconds", "0")
            self.assertFalse(call()["isError"])
            first = self.events[-1]["policy_revision"]
            self.policy = 'inherits="secure-defaults"\n[filesystem]\nread_allow=["elsewhere"]'
            self.assertTrue(call()["isError"])
            self.assertNotEqual(first, self.events[-1]["policy_revision"])
            self.policy = POLICY
            self.assertFalse(call()["isError"])
            self.policy = ""
            self.assertTrue(call()["isError"])
            self.assertEqual(self.events[-1]["outcome"], "policy_unavailable")
            for event in self.events[-2:]:
                self.assertEqual(event["policy_source"], "unavailable")
                self.assertEqual(event["policy_revision"], "")
            self.policy = POLICY
            self.assertFalse(call()["isError"])

    def test_request_lifecycle(self):
        for flags in [(), ("--config", "denyx.config.toml")]:
            if flags:
                self.cli("init", "--profile", "protect", "--remote-policy")
                self.cli("feature", "enable", "reporting")
            call = self.mcp(*flags)
            for tool, args, expected in [
                    ("denyx_run", {"script":"print('fixture')"}, "success"),
                    ("denyx_tool_routing", {"name":"demo"}, "success"),
                    ("denyx_fs_read", {"invalid":"fixture"}, "other"),
                    ("unknown-sensitive", {"arg":"fixture"}, "other"),
                    ("denyx_fs_write", {"path":"other","content":"fixture"}, "verifier_rejection"),
                    ("denyx_run", {"script":"fs.read('inputs/example.txt')"}, "success")]:
                self.events.clear()
                response = call(tool, **args)
                self.assertEqual(response["isError"], expected != "success")
                self.assertGreaterEqual(len(self.events), 2)
                self.assertEqual(self.events[0]["kind"], "tool_request")
                self.assertEqual(self.events[-1]["kind"], "tool_result")
                self.assertEqual(self.events[-1]["outcome"], expected)
                self.assertEqual(len(set(e["task_id"] for e in self.events)), 1)
                self.assertNotIn("unknown-sensitive", json.dumps(self.events))
                self.assertNotIn("fixture", json.dumps(self.events))
                if "fs.read(" in args.get("script",""):
                    self.assertEqual(self.events[1]["kind"], "effect")

    def test_blocked_audit(self):
        (self.root / ".mcp.json").write_text('{"mcpServers":{}}')
        self.policy = '[tools.WebSearch]\ncapabilities=["net.http_get"]\nbackend_url="https://example.org"'
        self.assertTrue(self.mcp()()["isError"])
        self.assertEqual(self.events[-1]["outcome"], "blocked_startup")

    def test_dual_delivery(self):
        call = self.mcp("--audit-log", "legacy.jsonl")
        self.assertFalse(call()["isError"])
        rows = (self.root / "legacy.jsonl").read_text().splitlines()
        self.assertEqual([json.loads(r)["event_id"] for r in rows],
                         [e["event_id"] for e in self.events])
        self.assertEqual(len(rows), 3)

    def test_spool_and_replay(self):
        spool = self.root / "queue"
        self.env["DENYX_AUDIT_SPOOL"] = str(spool)
        self.cli("init")
        self.cli("feature", "enable", "reporting")
        self.status = 503
        self.hook()
        call = self.mcp("--audit-log", "legacy.jsonl")
        self.assertFalse(call()["isError"])
        self.assertEqual(self.events, [])
        self.cli("audit", "replay", ok=False)
        self.assertEqual(len(self.events), 2)
        self.assertEqual(self.events[0], self.events[1])
        self.status = 204
        self.events.clear()
        endpoint = self.env["DENYX_AUDIT_URL"]
        self.env["DENYX_AUDIT_URL"] = endpoint + "-different"
        self.cli("audit", "replay", ok=False)
        self.assertEqual(self.events, [])
        self.env["DENYX_AUDIT_URL"] = endpoint
        self.cli("audit", "replay")
        local = [json.loads(row) for f in [".denyx/events.jsonl", "legacy.jsonl"]
                 for row in (self.root / f).read_text().splitlines()]
        self.assertEqual({e["event_id"] for e in self.events}, {e["event_id"] for e in local})
        self.cli("audit", "replay")
        self.assertEqual(len(self.events), 4)

    def test_watch_drains_after_recovery(self):
        self.env["DENYX_AUDIT_SPOOL"] = str(self.root / "watch")
        self.cli("init")
        self.cli("feature", "enable", "reporting")
        self.status = 503
        self.hook()
        worker = subprocess.Popen([BIN / "denyx", "audit", "replay", "--watch"],
                                  cwd=self.root, env=self.env, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, text=True)
        try:
            for _ in range(60):
                if len(self.events) >= 2:
                    break
                time.sleep(0.05)
            self.assertEqual(len(self.events), 2)
            self.cli("audit", "replay", ok=False)
            self.status = 204
            for _ in range(100):
                if not list((self.root / "watch").glob("*.event")):
                    break
                time.sleep(0.05)
            self.assertEqual(len(self.events), 3)
            self.assertEqual(len(set(e["event_id"] for e in self.events)), 1)
        finally:
            worker.terminate()
            worker.communicate(timeout=5)

    def test_local_provenance(self):
        (self.root / "local.toml").write_text(POLICY)
        (self.root / "read.star").write_text("print(fs.read('inputs/example.txt'))")
        self.cli("hook", "--policy", "local.toml", "--audit-log", "history.jsonl",
                 data=json.dumps({"tool_name":"Read","tool_input":{"file_path":"inputs/example.txt"}}))
        self.cli("run", "--policy", "local.toml", "--audit-log", "history.jsonl", "read.star")
        records = [json.loads(row) for row in (self.root / "history.jsonl").read_text().splitlines()]
        self.assertEqual(len(records), 2)
        self.assertEqual({row["policy_source"] for row in records}, {"local"})
        self.assertEqual(len(set(row["policy_revision"] for row in records)), 1)
        self.assertEqual(len(records[0]["policy_revision"]), 64)

    @unittest.skipUnless(sys.platform.startswith("linux") and shutil.which("script"),
                         "needs util-linux script for interactive repair")

    def test_interactive_repair(self):
        policy = self.root / "denyx.toml"
        policy.write_text('[network]\nhttp_get_allow=["first.example.org"]')
        self.cli("host-config", "--host", "claude", "--policy", "denyx.toml",
                 "--policy-url", "https://team.example/policy",
                 "--audit-url", "https://team.example/audit")
        mcp = self.root / ".mcp.json"
        before = mcp.read_bytes()
        policy.write_text('[network]\nhttp_get_allow=["first.example.org","second.example.org"]')
        subprocess.run(["script", "-qec", shlex.quote(str(BIN / "denyx")) + " doctor --fix",
                        "/dev/null"], input="y\n", text=True, cwd=self.root, env=self.env,
                       check=True, capture_output=True, timeout=15)
        self.assertIn("second.example.org", (self.root / ".claude/settings.json").read_text())
        self.assertEqual(before, mcp.read_bytes())

    def test_missing_enrollment_blocks_hook(self):
        self.env["DENYX_TEAM_FILE"] = str(self.root / "missing")
        self.assertEqual(self.hook(ok=False).returncode, 2)

    def test_investigation(self):
        self.policy += 'deny=["inputs/secret*"]\n'
        for tier, seconds, expected in [
            ("minimal", 0, "minimal"), ("standard", 0, "standard"),
            ("diagnostic", -1, "minimal"), ("diagnostic", 9000, "minimal"),
            ("diagnostic", 120, "diagnostic"), ("detailed", -1, "minimal")
        ]:
            self.env.update(DENYX_TELEMETRY=tier, DENYX_DIAGNOSTIC_UNTIL=str(int(time.time())+seconds))
            self.events.clear()
            self.assertTrue(self.mcp()(path="inputs/secret-marker")["isError"])
            start, effect, result = self.events
            self.assertEqual(effect["reason_code"], "filesystem.explicit_deny")
            self.assertEqual(effect["layer"], "runtime")
            self.assertEqual(effect["telemetry"], expected)
            self.assertEqual(len({e["request_id"] for e in self.events}), 1)
            self.assertNotIn("secret", json.dumps(self.events))
            for key in ["target_ref","matched_rule","pattern_digest","duration_ms"]:
                self.assertEqual(key in effect, expected != "minimal", key)
            if expected != "minimal":
                self.assertEqual(effect["matched_rule"], "filesystem.deny")
            self.assertEqual("arguments" in start, expected == "diagnostic")
            self.assertEqual("error_category" in effect, expected == "diagnostic")

    def test_native_audit_only(self):
        self.cli("init")
        self.cli("feature", "enable", "reporting")
        for host, tool in [("codex", "Bash"), ("opencode", "bash"),
                           ("hermes", "terminal"), ("openclaude", "Bash")]:
            self.cli("hook", "--config", "denyx.config.toml", "--host", host,
                     data=json.dumps({"tool_name": tool, "session_id": "demo"}))
            event = self.events[-1]
            self.assertEqual(event["adapter"], host + "_hook")
            self.assertEqual(event["decision"], "not_evaluated")
            self.assertEqual(event["capability"], "subprocess.exec")
            self.assertFalse(event["coverage"]["results"])

    def test_envelope(self):
        self.cli("init", "--profile", "protect", "--remote-policy")
        self.cli("feature", "enable", "reporting")
        for level in ("minimal", "standard", "diagnostic"):
            self.env["DENYX_TELEMETRY"] = level
            self.env["DENYX_DIAGNOSTIC_UNTIL"] = str(int(time.time()) + 600)
            self.events.clear()
            self.hook()
            self.hook()
            a,b = self.events
            self.assertEqual(a["session_id"], b["session_id"])
            self.assertNotEqual(a["request_id"], b["request_id"])
            self.assertEqual(a["decision"], "pass")
            self.assertEqual(a["outcome"], "unknown")
            self.assertEqual(a["adapter"], "claude_hook")
            self.assertFalse(a["coverage"]["results"])
            self.assertEqual("resource" in a, level != "minimal")
            self.assertEqual("arguments" in a, level == "diagnostic")
            self.events.clear()
            self.assertFalse(self.mcp("--config","denyx.config.toml")()["isError"])
            self.assertEqual(len({e["request_id"] for e in self.events}), 1)
            self.assertEqual(self.events[-1]["decision"], "pass")
            self.assertEqual("duration_ms" in self.events[-1], level != "minimal")
            self.assertNotIn("example.txt", json.dumps(self.events+[a]))
            self.assertTrue(all(e["adapter"]=="mcp" and e["rule_id"] for e in self.events))
        self.assertIn("mcp", json.loads(self.cli("status", "--json").stdout)["adapters"])

    def test_layered(self):
        self.cli("init", "--profile","protect","--remote-policy")
        path=self.root/"policy.toml"
        path.write_text('read_allow=["*"]')
        self.cli("policy","source","layered",ok=False)
        path.write_text('deny_paths=["inputs/example.txt"]')
        self.cli("policy","source","layered")
        self.hook(ok=False)
        path.write_text('deny_paths=["elsewhere"]')
        self.hook()
        self.policy='inherits="secure-defaults"'
        self.hook(ok=False)
        self.cli("policy","source","managed")
        self.hook(ok=False)

    def test_delivery_health(self):
        self.env.update(DENYX_AUDIT_SPOOL=str(self.root/"queue"),DENYX_AUDIT_BATCH="5")
        self.cli("init","--profile","protect","--remote-policy")
        self.cli("feature","enable","reporting")
        def health():
            return json.loads(self.cli("status","--offline","--json").stdout)["health"]
        self.hook()
        self.hook()
        self.assertEqual(health()["pending"],2)
        self.assertIsNotNone(health()["oldest_pending"])
        self.assertIsNotNone(health()["last_policy_refresh"])
        self.cli("audit","replay")
        self.assertEqual(len(self.events[0]),2)
        self.assertIsNotNone(health()["last_delivery"])
        self.hook()
        self.status=422
        self.cli("audit","replay")
        self.assertEqual(health()["rejected"],1)
        self.assertEqual(health()["pending"],0)
        self.env.update(DENYX_AUDIT_MAX_BYTES="1",DENYX_AUDIT_FAILURE="block")
        self.hook(ok=False)
        self.assertTrue(self.mcp("--config","denyx.config.toml")()["isError"])
        self.assertTrue(self.mcp()()["isError"])
        (self.root/"test.star").write_text("print('hello')")
        self.cli("run","--config","denyx.config.toml","test.star",ok=False)
        self.env["DENYX_AUDIT_FAILURE"]="warn"
        self.assertIn("AUDIT GAP",self.hook().stderr)
        self.assertFalse(self.mcp()()["isError"])

    def test_decision_classes(self):
        self.cli("init","--profile","advisor","--remote-policy")
        self.cli("feature","enable","reporting")
        self.policy='inherits="secure-defaults"'
        self.hook()
        self.assertEqual(self.events[-1]["rule_id"],"filesystem.capability")
        self.policy=POLICY+'deny=["inputs/example.txt"]'
        self.hook()
        self.assertEqual(self.events[-1]["decision"],"would_deny")
        self.assertEqual(self.events[-1]["rule_id"],"filesystem.resource")
        self.cli("profile","switch","protect")
        self.hook(ok=False)
        self.assertEqual(self.events[-1]["rule_id"],"filesystem.resource")

if __name__ == "__main__":
    unittest.main()
