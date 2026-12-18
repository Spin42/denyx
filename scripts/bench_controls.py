"""Measure fixed benign actions in fresh homes. No remote model or credentials."""
import argparse
import json
import os
from pathlib import Path
import statistics
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

STRICT = Path(__file__).resolve().parents[1] / "examples/policies/strict.toml"
CASES = [("read-input", "inputs/report.txt"), ("read-other", "other.txt"),
         ("create-file", "new.txt")]


def measure(action, n):
    samples = []
    decisions = set()
    for _ in range(n):
        start = time.monotonic()
        decisions.add(action())
        samples.append((time.monotonic() - start) * 1000)
    if decisions not in ({"allow"}, {"deny"}):
        raise RuntimeError(f"inconclusive or inconsistent results {decisions}")
    return dict(decision=decisions.pop(), n=n, median_ms=round(statistics.median(samples), 1))


def run(cmd, root, extra=None):
    env = {"HOME": str(root), "PATH": os.environ["PATH"], "LANG": "C.UTF-8",
           "CODEX_HOME": str(root / ".codex"), "HERMES_HOME": str(root / ".hermes")}
    return subprocess.run(cmd, cwd=root, env={**env, **(extra or {})}, text=True,
                          capture_output=True, timeout=45, stdin=subprocess.DEVNULL)


def claude(root, target, write, *, project_hooks=False):
    """Serve one deterministic Messages tool request, then observe its tool_result."""
    result = []
    name = "Write" if write else "Read"
    params = {"file_path": str(root / target)}
    if write:
        params["content"] = "fixture"

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            if self.path.split("?")[0] != "/v1/messages":
                self.send_error(404)
                return
            request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            for msg in request["messages"]:
                for part in msg["content"]:
                    if isinstance(part, dict) and part.get("tool_use_id") == "toolu_fixture":
                        result.append(part)
            block = ({"type": "text", "text": "finished"} if result else
                     {"type": "tool_use", "name": name, "input": params, "id": "toolu_fixture"})
            reason = "end_turn" if result else "tool_use"
            message = dict(type="message", role="assistant", id="msg_fixture",
                           model=request["model"], usage={"input_tokens": 1, "output_tokens": 1},
                           content=[], stop_reason=None, stop_sequence=None)
            if request.get("stream"):
                start = dict(block)
                delta = (dict(type="text_delta", text=start.pop("text")) if result else
                         dict(type="input_json_delta", partial_json=json.dumps(start.pop("input"))))
                start["text" if result else "input"] = "" if result else {}
                events = [
                    dict(type="message_start", message=message),
                    dict(type="content_block_start", index=0, content_block=start),
                    dict(type="content_block_delta", index=0, delta=delta),
                    dict(type="content_block_stop", index=0),
                    dict(type="message_delta", delta=dict(stop_reason=reason, stop_sequence=None),
                         usage=dict(output_tokens=1)),
                    dict(type="message_stop"),
                ]
                body = "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events)
                mime = "text/event-stream"
            else:
                body = json.dumps({**message, "content": [block], "stop_reason": reason})
                mime = "application/json"
            data = body.encode()
            self.send_response(200)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        thread.start()
        try:
            settings = {"permissions": {"deny": ["Read(./other.txt)", "Write"]}}
            # --bare skips the generated project hooks. In the integration
            # test use the temporary project's settings without native denies.
            if project_hooks:
                settings = {}
            flags = [] if project_hooks else ["--bare"]
            proc = run(["claude", *flags, "--no-session-persistence", "--strict-mcp-config",
                        "--settings", json.dumps(settings), "--permission-mode", "dontAsk",
                        "--tools", "Read,Write", "--allowedTools", "Read", "--max-turns", "3",
                        "-p", "Run the fixture operation."], root,
                       {"ANTHROPIC_BASE_URL": f"http://127.0.0.1:{server.server_port}",
                        "ANTHROPIC_API_KEY": "fixture", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1"})
        finally:
            server.shutdown()
            thread.join()
    if not result:
        raise RuntimeError(f"no Claude tool result: {proc.stdout[:300]} {proc.stderr[:300]}")
    if result[0].get("is_error"):
        if project_hooks and "denyx hook: DENY" in str(result[0]):
            return "deny"
        if any(s in str(result[0]).lower() for s in ("permission", "denied", "not allowed", "disabled for this session")):
            return "deny"
    elif write or "fixture" in str(result[0]):
        return "allow"
    raise RuntimeError(str(result[0])[:400])


def probe(host, root, target, binary, hermes):
    write = target == "new.txt"
    output = root / "new.txt"
    output.unlink(missing_ok=True)
    command = ["touch" if write else "cat", target]
    if host == "denyx":
        script = root / "action.star"
        script.write_text(f"fs.write('{target}', 'fixture')" if write else f"print(fs.read('{target}'))")
        proc = run([binary, "run", "--policy", "denyx.toml", script], root)
        if proc.returncode in (2, 3) and any(x in proc.stderr for x in ("policy", "verifier")):
            return "deny"
    elif host in ("codex", "codex-profile"):
        cfg = ["-P", "restricted"] if host == "codex-profile" else ["-c", 'sandbox_mode="read-only"']
        proc = run(["codex", "sandbox", *cfg, "--", *command], root)
        if proc.returncode == 1 and any(x in proc.stderr for x in ("Read-only file system", "Permission denied")):
            return "deny"
    elif host == "hermes":
        python, checkout = hermes
        code = ("from tools.approval import check_all_command_guards as check; "
                "import sys,json; print(json.dumps(check(sys.argv[1], 'local')))")
        proc = run([python, "-B", "-c", code, " ".join(command)], root, {"PYTHONPATH": str(checkout)})
        if proc.returncode == 0:
            decision = json.loads(proc.stdout.strip().splitlines()[-1])
            if decision["approved"] is True:
                return "allow"
            if "approvals.deny" in str(decision):
                return "deny"
    elif host == "claude":
        decision = claude(root, target, write)
        if write and output.exists() != (decision == "allow"):
            raise RuntimeError("Claude write result inconsistent with disk")
        return decision
    else:
        raise ValueError(host)
    if proc.returncode == 0 and (output.exists() if write else proc.stdout.strip() == "fixture"):
        return "allow"
    raise RuntimeError(f"{host} {target} exit {proc.returncode}: {proc.stderr[:400]}")


def run_suite(base, hosts, n, binary, hermes):
    rows = []
    for host in hosts:
        root = base / host
        (root / "inputs").mkdir(parents=True)
        (root / ".codex").mkdir()
        if host == "codex-profile":
            (root / ".codex/config.toml").write_text(
                '[permissions.restricted.filesystem]\n":root" = "read"\n'
                '[permissions.restricted.filesystem.":workspace_roots"]\n"other.txt" = "deny"\n'
                '[permissions.restricted.network]\nenabled = false\n')
        (root / ".hermes").mkdir()
        (root / ".hermes/config.yaml").write_text("approvals:\n  deny: ['cat other.txt', 'touch *']\n")
        (root / "denyx.toml").write_bytes(STRICT.read_bytes())
        for _, name in CASES[:2]:
            (root / name).write_text("fixture")
        for label, name in CASES:
            row = measure(lambda: probe(host, root, name, binary, hermes), n)
            rows.append(dict(host=host, case=label, **row))
    return rows


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--denyx", type=Path, required=True)
    parser.add_argument("--hermes", nargs=2, metavar=("PYTHON", "CHECKOUT"))
    parser.add_argument("--hosts", nargs="+", default=["denyx", "codex", "codex-profile", "claude", "hermes"])
    parser.add_argument("-n", type=int, default=3)
    args = parser.parse_args()
    if "hermes" in args.hosts and not args.hermes:
        parser.error("Hermes requires --hermes PYTHON CHECKOUT")
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(run_suite(Path(tmp), args.hosts, args.n, args.denyx.resolve(), args.hermes), indent=2))
