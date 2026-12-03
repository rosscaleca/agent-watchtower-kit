#!/usr/bin/env python3
"""notify: guard, render, send through the seat's command, verify and log one notice.

    python3 -I notices/notify.py <spec.json> --seat <seat dir> [--preview <out.html>]

Exit 0 sent, previewed or already sent; 2 refused; 3 send failed or not verified. Output is only the
status lines; the body is never printed. Stdlib only.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import guard  # noqa: E402
import render  # noqa: E402

SEND_TIMEOUT = 120
LOG_HEADER = ["sent_utc", "kind", "audience", "client_id", "message_id", "to", "subject"]
_CLIENT_ID = re.compile(r"\A[A-Za-z0-9._:-]{1,200}\Z")
_ACK_KEYS = {"client_id", "subject", "to", "kind"}


class Refused(Exception):
    pass


def _refuse(msg):
    raise Refused(msg)


def _is_str_list(v):
    return isinstance(v, list) and all(isinstance(x, str) for x in v)


def validate_spec(spec):
    if not isinstance(spec, dict):
        _refuse("spec must be a JSON object")
    for k in ("client_id", "subject", "kind"):
        if not isinstance(spec.get(k), str) or not spec[k].strip():
            _refuse("spec %s must be a non-empty string" % k)
    if not _CLIENT_ID.match(spec["client_id"]):
        _refuse("spec client_id must be 1-200 characters of [A-Za-z0-9._:-]")
    if spec["kind"] not in guard.KINDS:
        _refuse("spec kind %r is not one of %s" % (spec["kind"], ", ".join(guard.KINDS)))
    for k in ("to", "cc"):
        if k in spec and not _is_str_list(spec[k]):
            _refuse("spec %s must be a list of strings" % k)
    if "intro" in spec and not (isinstance(spec["intro"], str) or _is_str_list(spec["intro"])):
        _refuse("spec intro must be a string or a list of strings")
    if "meta" in spec and not (isinstance(spec["meta"], list)
                               and all(isinstance(m, list) and len(m) == 2 for m in spec["meta"])):
        _refuse("spec meta must be a list of 2-item lists")
    for k in ("findings", "sections"):
        if k in spec and not (isinstance(spec[k], list) and all(isinstance(x, dict) for x in spec[k])):
            _refuse("spec %s must be a list of objects" % k)
    if "untrusted" in spec:
        u = spec["untrusted"]
        if not (isinstance(u, list) and all(isinstance(b, dict) and isinstance(b.get("source"), str)
                                            and _is_str_list(b.get("lines")) for b in u)):
            _refuse("spec untrusted must be a list of objects with a string source and a list of string lines")
    if "actions" in spec and not _is_str_list(spec["actions"]):
        _refuse("spec actions must be a list of strings")
    if "approved" in spec and not isinstance(spec["approved"], str):
        _refuse("spec approved must be a string")


def _inside(seat, path):
    base = os.path.realpath(seat)
    target = os.path.realpath(path)
    return target == base or target.startswith(base + os.sep)


def load_settings(seat):
    path = os.path.join(seat, "context", "notices.json")
    try:
        with open(path, encoding="utf-8") as f:
            cfg = json.load(f)
    except (OSError, ValueError) as e:
        _refuse("notices.json is missing or unreadable (%s)" % type(e).__name__)
    if not isinstance(cfg, dict):
        _refuse("notices.json must be a JSON object")
    return cfg


def parse_send_output(stdout, shape):
    """The provider reply as a dict. ``mcp`` unwraps ``{"content":[{"text": ...}], "isError": bool}``
    and sets ``isError`` on the result. Raises ValueError when it cannot be parsed."""
    try:
        obj = json.loads(stdout.strip())
    except ValueError:
        lines = [ln for ln in stdout.splitlines() if ln.strip()]
        try:
            obj = json.loads(lines[-1])
        except (ValueError, IndexError):
            raise ValueError("send output is not JSON")
    if shape == "mcp":
        if not isinstance(obj, dict):
            raise ValueError("mcp reply is not an object")
        try:
            inner = json.loads("".join(str(c.get("text", "")) for c in obj["content"]))
        except (KeyError, TypeError, ValueError, AttributeError):
            inner = {}
        if not isinstance(inner, dict):
            inner = {}
        inner["isError"] = bool(obj.get("isError"))
        return inner
    if not isinstance(obj, dict):
        raise ValueError("send output is not an object")
    return obj


def _msg_id(stdout):
    m = re.search(r'"id"\s*:\s*"([^"]{1,200})"', stdout or "")
    return m.group(1) if m else None


def _clean(v):
    return re.sub(r"[\t\r\n]", " ", str(v))


def _logged_id(log_path, client_id):
    try:
        with open(log_path, encoding="utf-8") as f:
            for line in f:
                cols = line.rstrip("\n").split("\t")
                if len(cols) > 4 and cols[0] != LOG_HEADER[0] and cols[3] == client_id:
                    return cols[4]
    except OSError:
        pass
    return None


def _append_log(log_path, row):
    os.makedirs(os.path.dirname(log_path), exist_ok=True)
    new = not os.path.exists(log_path)
    with open(log_path, "a", encoding="utf-8") as f:
        if new:
            f.write("\t".join(LOG_HEADER) + "\n")
        f.write("\t".join(_clean(c) for c in row) + "\n")


def _lc(v):
    return sorted(a.lower() for a in (v or []) if isinstance(a, str))


def run(spec_path, seat, preview):
    try:
        with open(spec_path, encoding="utf-8") as f:
            spec = json.load(f)
    except (OSError, ValueError) as e:
        _refuse("spec is missing or not JSON (%s)" % type(e).__name__)
    validate_spec(spec)                                              # 1
    settings = load_settings(seat)
    try:
        recipients = guard.load_recipients(seat)
    except ValueError as e:
        _refuse(str(e))
    log_rel = settings.get("log") or "reports/mail.tsv"
    if not isinstance(log_rel, str):
        _refuse("notices.json log must be a path")
    log_path = os.path.join(seat, log_rel)
    if not _inside(seat, log_path):
        _refuse("notices.json log resolves outside the seat directory")

    to = spec["to"] if "to" in spec else list(recipients["owner"])   # 2
    cc = spec.get("cc") or []
    kind = spec["kind"]
    audience = guard.audience_of(recipients, to[0]) if to else None

    style_cfg = settings
    if audience == "client":
        style = {"brand": style_cfg.get("client_brand", ""), "signature": style_cfg.get("client_signature", ""),
                 "actions_note": style_cfg.get("client_actions_note", "")}
    else:
        style = {"brand": style_cfg.get("brand", ""), "signature": style_cfg.get("signature", ""),
                 "actions_note": style_cfg.get("actions_note", "")}

    render_spec = spec
    if audience == "correspondent" and kind == "ack":                # 5
        extra = sorted(set(spec) - _ACK_KEYS)
        if extra:
            _refuse("an ack to a correspondent may carry only client_id, subject, to and kind (found: %s)"
                    % ", ".join(extra))
        ack = settings.get("ack_text")
        if not isinstance(ack, str) or not ack.strip():
            _refuse("notices.json has no ack_text")
        render_spec = {"subject": spec["subject"], "kind": "ack", "intro": ack}
        style["actions_note"] = ""

    text_body = render.render_text(render_spec, style)
    check = guard.check_send(recipients, settings, to, cc, kind,      # 3
                             spec["subject"] + "\n" + text_body, spec.get("approved"))
    if not check.ok:
        _refuse("; ".join(check.reasons))
    prefixes = settings.get("prefixes") or {}
    prefix = prefixes.get(check.audience, "") if isinstance(prefixes, dict) else ""
    if isinstance(prefix, str) and prefix and not spec["subject"].startswith(prefix):   # 4
        _refuse("subject must start with %r for the %s audience" % (prefix, check.audience))
    html_body = render.render_html(render_spec, style)

    if preview:                                                      # 7
        with open(preview, "w", encoding="utf-8") as f:
            f.write(html_body)
        print("preview: %s (%d bytes html, %d bytes text)"
              % (preview, len(html_body.encode("utf-8")), len(text_body.encode("utf-8"))))
        return 0

    prior = _logged_id(log_path, spec["client_id"])                  # 8
    if prior is not None:
        print("already sent: id=%s" % prior)
        return 0

    argv = settings.get("send_command")
    if not (isinstance(argv, list) and argv and all(isinstance(a, str) for a in argv)):
        _refuse("notices.json send_command must be a non-empty list of strings")
    shape = settings.get("output_shape", "plain")
    if shape not in ("plain", "mcp"):
        _refuse("notices.json output_shape must be 'plain' or 'mcp'")
    args = {"to": check.to, "subject": spec["subject"], "text": text_body, "html": html_body,
            "client_id": spec["client_id"]}
    if check.cc:
        args["cc"] = check.cc
    tail = "read its status before any resend"
    try:                                                             # 9
        proc = subprocess.run(argv + [json.dumps(args)], capture_output=True, text=True,
                              timeout=SEND_TIMEOUT, cwd=seat)
    except subprocess.TimeoutExpired as e:
        out = e.stdout.decode("utf-8", "replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
        return _not_verified("the send command timed out", _msg_id(out), tail)
    except OSError as e:
        return _not_verified("the send command could not run (%s)" % type(e).__name__, None, tail)
    if proc.returncode != 0:
        return _not_verified("the send command exited %d" % proc.returncode, _msg_id(proc.stdout), tail)
    try:                                                             # 10
        reply = parse_send_output(proc.stdout, shape)
    except ValueError as e:
        return _not_verified(str(e), _msg_id(proc.stdout), tail)
    mid = reply.get("id") if isinstance(reply.get("id"), str) else None
    if reply.get("isError"):
        return _not_verified("the provider reported an error", mid, tail)
    if reply.get("status") != "sent":
        return _not_verified("status is %r, not 'sent'" % (reply.get("status"),), mid, tail)
    if _lc(reply.get("to_addresses")) != sorted(check.to):
        return _not_verified("to_addresses do not match the recipients", mid, tail)
    if _lc(reply.get("cc_addresses")) != sorted(check.cc):
        return _not_verified("cc_addresses do not match the recipients", mid, tail)
    sent = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    note = ""
    try:                                                             # 11
        _append_log(log_path, [sent, kind, check.audience, spec["client_id"], mid or "",
                               ",".join(check.to), spec["subject"]])
    except OSError:
        note = " (log write failed; do not resend)"
    print("sent+verified: id=%s to=%s cc=%s%s" % (mid or "", ",".join(check.to), ",".join(check.cc), note))
    return 0


def _not_verified(why, mid, tail):
    print("send NOT verified: %s%s — %s" % (why, " message id=%s" % mid if mid else "", tail))
    return 3


def main(argv):
    ap = argparse.ArgumentParser(prog="notify.py")
    ap.add_argument("spec")
    ap.add_argument("--seat", required=True)
    ap.add_argument("--preview")
    try:
        ns = ap.parse_args(argv)
    except SystemExit as e:
        return 2 if e.code else 0
    try:
        return run(ns.spec, ns.seat, ns.preview)
    except Refused as e:
        print("refused: %s" % e)
        return 2
    except OSError as e:
        print("refused: %s" % type(e).__name__)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
