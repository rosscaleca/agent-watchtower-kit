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
if mode in ("mcp-wrapped", "mcp-error"):
    print(json.dumps({"content": [{"type": "text", "text": json.dumps(reply)}], "isError": mode == "mcp-error"}))
else:
    print(json.dumps(reply))
