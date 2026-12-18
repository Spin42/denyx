"""Write synthetic events and a receipt to an isolated 2.1 HTTPS service."""
import argparse
import hashlib
import http.client
import json
from pathlib import Path
import secrets
import ssl
import sys
import urllib.parse


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("origin")
    parser.add_argument("--ca")
    args = parser.parse_args()
    url = urllib.parse.urlsplit(args.origin)
    if (url.scheme != "https" or not url.hostname or url.username is not None
            or url.query or url.fragment or url.path not in ("", "/")):
        parser.error("Expected an HTTPS origin")
    token = sys.stdin.readline().strip()
    if not token or not token.isascii() or not token.isprintable():
        parser.error("Supply the test producer token on stdin")
    context = ssl.create_default_context(cafile=args.ca)

    def call(path, body=None, expected=200, version="2.1", auth=True):
        headers = {"Denyx-Protocol": version, "Content-Type": "application/json"}
        if auth:
            headers["Authorization"] = "Bearer " + token
        conn = http.client.HTTPSConnection(url.hostname, url.port, context=context, timeout=5)
        try:
            conn.request("GET" if body is None else "POST", path,
                         None if body is None else json.dumps(body), headers)
            res = conn.getresponse()
            if res.status != expected:
                raise ValueError(f"{path} expected {expected}, received {res.status}")
            if expected < 300 and res.getheader("Denyx-Protocol") != "2.1":
                raise ValueError("Missing or incompatible version")
            return res.headers, res.read(1048577)
        finally:
            conn.close()

    call("/policy", expected=401, auth=False)
    call("/policy", expected=406, version="99")
    identity = json.loads(call("/client")[1])
    if identity.get("protocol") != "2.1":
        raise ValueError("Unexpected client protocol")
    headers, policy = call("/policy")
    if len(policy) > 1048576 or not policy.decode().strip():
        raise ValueError("Invalid policy length")
    ack = dict(client_id=identity["client_id"], policy_version=int(headers["Denyx-Version"]),
               policy_revision=hashlib.sha256(policy).hexdigest(), policy_source="remote",
               offline=False, verified=False, expires_at=int(headers.get("Denyx-Expires", 0)) or None)
    call("/ack", ack, 204)
    fixture = json.loads(Path(__file__).with_name("event.example.json").read_text())
    event = {**fixture, **identity, **ack, "event_id": secrets.token_hex(16)}
    call("/audit", {}, 400)
    call("/audit", dict(event, schema_version="99"), 400)
    call("/audit", dict(event, client_id=secrets.token_hex(16)), 403)
    call("/ack", dict(ack, offline=True), 400)
    call("/audit", event, 204)
    call("/audit", event, 204)
    call("/audit", dict(event, duration_ms=99), 409)
    other = dict(event, event_id=secrets.token_hex(16))
    call("/audit/batch", [other, {}], 400)
    call("/audit/batch", [event, dict(other, duration_ms=1)], 204)
    print("Denyx 2.1 producer checks passed")


if __name__ == "__main__":
    main()
