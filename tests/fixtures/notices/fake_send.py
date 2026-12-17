#!/usr/bin/env python3
"""Fake provider send command for notify tests. Mode comes from FAKE_SEND_MODE; every call's JSON
argument is appended as one line to the file named by FAKE_SEND_CALLS."""
import json
import os
import sys
import time

try:
    args, via = json.loads(sys.argv[-1]), "argv"
    if not isinstance(args, dict):
        raise ValueError
except ValueError:
    args, via = json.loads(sys.stdin.read()), "stdin"
calls = os.environ.get("FAKE_SEND_CALLS")
if calls:
    with open(calls, "a", encoding="utf-8") as f:
        f.write(json.dumps({"args": args, "cwd": os.getcwd(), "via": via}) + "\n")
mode = os.environ.get("FAKE_SEND_MODE", "sent-ok")
reply = {"id": "msg-0001", "status": "sent", "to_addresses": [a.upper() for a in args["to"]],
         "cc_addresses": args.get("cc", []), "from_address": "seat@example.com",
         "timestamp": "2026-12-03T10:00:00Z"}
if mode == "status-failed":
    reply["status"] = "failed"
elif mode == "cc-mismatch":
    reply["cc_addresses"] = []
elif mode == "nonzero-exit":
    print(json.dumps({"id": "msg-0009"}))
    sys.exit(1)
elif mode == "display-name":
    reply["to_addresses"] = ["Pat Owner <%s>" % a.upper() for a in args["to"]]
    reply["cc_addresses"] = ['"The Boss" <%s>' % a for a in args.get("cc", [])]
elif mode == "two-in-one":
    reply["to_addresses"] = [", ".join(args["to"] + ["extra@example.net"])]
elif mode == "non-string-to":
    reply["to_addresses"] = args["to"] + [5]
elif mode == "odd-id":
    reply["id"] = "m\tx\ny"
elif mode == "sleep":
    time.sleep(30)
elif mode == "grandchild":       # a helper that outlives the command and keeps its stdout open
    import subprocess
    helper = subprocess.Popen([sys.executable, "-I", "-c", "import time; time.sleep(6)"])
    with open(calls + ".grandchild", "w", encoding="utf-8") as f:
        f.write(str(helper.pid))
    time.sleep(30)
if mode == "non-utf8":            # one Latin-1 byte ahead of a reply that is otherwise fine
    sys.stdout.flush()
    sys.stdout.buffer.write(b"\xe9 " + json.dumps(reply).encode() + b"\n")
    sys.exit(0)
if mode == "non-utf8-inside":     # a Latin-1 display name in a field the verifier never reads
    raw = json.dumps(dict(reply, from_address="SEAT_NAME <seat@example.com>")).encode()
    sys.stdout.buffer.write(raw.replace(b"SEAT_NAME", b"Acm\xe9 PM") + b"\n")
    sys.exit(0)
if mode in ("mcp-wrapped", "mcp-error"):
    print(json.dumps({"content": [{"type": "text", "text": json.dumps(reply)}], "isError": mode == "mcp-error"}))
else:
    print(json.dumps(reply))
