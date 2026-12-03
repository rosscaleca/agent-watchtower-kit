#!/usr/bin/env python3
"""PreToolUse guard for outbound sends through MCP connectors (SMS above all).

A connector gives a session a tool that sends a text or a mail as the owner. This hook decides,
per call, whether that send may go. It is registered in the user's ``~/.claude/settings.json``
(``just outbound-guard <abs config>`` prints the block) with matcher ``mcp__.*``.

Why it fails CLOSED while ``stop_drain`` fails OPEN: a missed wake is recoverable (the next
turn boundary, or the digest, re-reads the logs), but a sent text is not. So an unreadable host
config, an unreadable seat config or a corrupt rate file never means "allow": send-shaped tools
are denied until someone fixes it. Tools that cannot send (``get_messages`` and the like) still
pass, so a broken config does not take the whole connector down.

Host config (``--config``, an absolute path; JSON)::

    {"deny":  ["<glob>", ...],                      # tool names refused outright
     "send":  [{"tool": "<glob>", "channel": "sms"|"email",
                "to_fields": ["to", ...], "text_fields": ["text", ...]}],
     "seats": {"<abs project root>": "<abs seat dir>"}}

Matching is ``fnmatch`` on ``tool_name``. The seat is the longest root containing the event's
``cwd`` (realpath); its ``context/notices.json`` and ``context/recipients.json`` decide:

* always denied, config or not: campaign, bulk, broadcast and subscribe tools;
* SMS: ``sms.enabled`` must be true; every recipient must be in ``sms_numbers`` (any common
  spelling); the text fits ``sms.max_chars`` (160); and no more than ``per_hour`` (3) and
  ``per_day`` (10) go per seat, counted in ``<state-dir>/<sha1(seat)[:12]>.json``;
* email through a connector: recipients only in ``owner`` / ``owner_other``; anything else
  goes through ``notices/notify.py``, which guards and logs.

A deny reason never prints a full number or address: numbers show their last four digits,
addresses their domain. No opinion is exit 0 with no output.
"""
import argparse
import fnmatch
import hashlib
import json
import os
import re
import sys
import tempfile
from datetime import datetime
from typing import Any, List, Optional

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "notices"))
from guard import normalize_address  # noqa: E402

ALWAYS_DENIED = ["mcp__*__*send_campaign*", "mcp__*__*create_campaign*", "mcp__*__*start_campaign*",
                 "mcp__*__*bulk*", "mcp__*__*broadcast*", "mcp__*__*subscribe*"]
FAIL_CLOSED = ALWAYS_DENIED + ["mcp__*__*send*", "mcp__*__*sms*", "mcp__*__*text_message*"]
DEFAULT_STATE_DIR = os.path.join("~", ".local", "state", "watchtower", "outbound")
DEFAULT_MAX_CHARS, DEFAULT_PER_HOUR, DEFAULT_PER_DAY = 160, 3, 10
RECIPIENT_KEYS = ("number", "phone", "address", "email")


class Deny(Exception):
    """Raised inside ``decide`` with the (already masked) reason."""


def _matches(tool: str, globs) -> bool:
    return any(isinstance(g, str) and fnmatch.fnmatchcase(tool, g) for g in globs)


def normalize_number(s: str, default_cc: Optional[str]) -> Optional[str]:
    """``"(555) 010-0123"`` -> ``"+15550100123"`` when ``default_cc`` is ``"1"``.

    Spaces, ``-``, ``.`` and parentheses are dropped. A leading ``+`` is kept; otherwise only
    digits are allowed and ``+<default_cc>`` is prefixed (no default, no guess: None). The result
    is ``+`` and 8 to 15 digits. Letters, ``*``, ``#`` and extensions are None.
    """
    if not isinstance(s, str):
        return None
    t = re.sub(r"[ \-.()]", "", s)
    if t.startswith("+"):
        digits = t[1:]
    else:
        cc = str(default_cc).lstrip("+") if default_cc not in (None, "") else ""
        if not cc or not cc.isdigit():
            return None
        digits = cc + t
    if not (digits.isascii() and digits.isdigit() and 8 <= len(digits) <= 15):
        return None
    return "+" + digits


def _mask_number(raw: str) -> str:
    digits = re.sub(r"\D", "", raw)
    return "…" + digits[-4:] if len(digits) >= 4 else "…"


def _mask_address(raw: str) -> str:
    addr = normalize_address(raw)
    return "an address at " + addr.rsplit("@", 1)[1] if addr else "an unreadable address"


def _recipients(tool_input: dict, fields) -> List[str]:
    """Every recipient string in the present ``fields``, split on ``,`` and ``;``."""
    found, out = False, []
    for field in fields:
        if field not in tool_input:
            continue
        found = True
        value = tool_input[field]
        items = value if isinstance(value, list) else [value]
        for item in items:
            if isinstance(item, dict):
                present = [item[k] for k in RECIPIENT_KEYS if k in item]
                if not present:
                    raise Deny("a recipient object has no number, phone, address or email")
                item = present[0]
            if not isinstance(item, str):
                raise Deny("a recipient is not a plain string (nested or unsupported type)")
            out.extend(p.strip() for p in re.split(r"[;,]", item) if p.strip())
    if not found or not out:
        raise Deny("no recipient found in the call (fields: %s)" % ", ".join(map(str, fields)))
    return out


def _read_json(path: str) -> Any:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def _find_seat(cwd: Any, seats: Any) -> str:
    if not isinstance(cwd, str) or not os.path.isabs(cwd):
        raise Deny("the call carries no absolute cwd, so no seat can be chosen")
    if not isinstance(seats, dict):
        raise Deny("no seat config: outbound sends are off here")
    real_cwd, best = os.path.realpath(cwd), None
    for root, seat in seats.items():
        if not (isinstance(root, str) and isinstance(seat, str) and os.path.isabs(root)):
            continue
        r = os.path.realpath(root)
        if real_cwd == r or real_cwd.startswith(r.rstrip(os.sep) + os.sep):
            if best is None or len(r) > len(best[0]):
                best = (r, seat)
    if best is None:
        raise Deny("no seat config: outbound sends are off here")
    return best[1]


def _int(value: Any, default: int) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else default


def _load_state(path: str) -> List[float]:
    try:
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
        sent = doc["sent"]
        if not isinstance(sent, list) or not all(
                isinstance(x, (int, float)) and not isinstance(x, bool) for x in sent):
            raise ValueError("bad shape")
        return [float(x) for x in sent]
    except FileNotFoundError:
        return []
    except (OSError, ValueError, KeyError, TypeError):
        raise Deny("the rate state file is unreadable or corrupt, so sends are held "
                   "(fail closed); remove it to reset: %s" % path)


def _save_state(path: str, sent: List[float]) -> None:
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".rate-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump({"sent": sent}, fh)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _check_sms(rule, event_input, seat, notices, recipients, state_dir, now) -> None:
    sms = notices.get("sms") if isinstance(notices, dict) else None
    if not isinstance(sms, dict) or sms.get("enabled") is not True:
        raise Deny("SMS is not enabled for this seat (notices.json sms.enabled)")
    cc = sms.get("default_country_code")
    listed = recipients.get("sms_numbers", []) if isinstance(recipients, dict) else []
    allowed = {normalize_number(n, cc) for n in listed if isinstance(n, str)} - {None}
    for raw in _recipients(event_input, rule.get("to_fields", [])):
        num = normalize_number(raw, cc)
        if num is None:
            raise Deny("recipient %s is not a readable phone number" % _mask_number(raw))
        if num not in allowed:
            raise Deny("recipient %s is not in this seat's sms_numbers" % _mask_number(raw))
    text = None
    for field in rule.get("text_fields", []):
        if field in event_input:
            text = event_input[field]
            break
    if not isinstance(text, str):
        raise Deny("no text field found, so the length cannot be checked")
    limit = _int(sms.get("max_chars"), DEFAULT_MAX_CHARS)
    if len(text) > limit:
        raise Deny("text is %d characters; the limit is %d (one segment)" % (len(text), limit))
    path = os.path.join(os.path.expanduser(state_dir), hashlib.sha1(seat.encode("utf-8")).hexdigest()[:12] + ".json")
    t = now.timestamp()
    sent = [x for x in _load_state(path) if t - 86400 < x <= t + 60]
    per_hour, per_day = _int(sms.get("per_hour"), DEFAULT_PER_HOUR), _int(sms.get("per_day"), DEFAULT_PER_DAY)
    if sum(1 for x in sent if t - 3600 < x) >= per_hour:
        raise Deny("rate limit: %d texts an hour already sent for this seat" % per_hour)
    if len(sent) >= per_day:
        raise Deny("rate limit: %d texts a day already sent for this seat" % per_day)
    _save_state(path, sent + [t])      # recorded only now that every check has passed


def _check_email(rule, event_input, recipients) -> None:
    owners = set()
    for key in ("owner", "owner_other"):
        value = recipients.get(key, []) if isinstance(recipients, dict) else []
        for item in (value if isinstance(value, list) else [value]):
            addr = normalize_address(item) if isinstance(item, str) else None
            if addr:
                owners.add(addr)
    for raw in _recipients(event_input, rule.get("to_fields", [])):
        addr = normalize_address(raw)
        if addr is None:
            raise Deny("a recipient is not a readable address")
        if addr not in owners:
            raise Deny("recipient (%s) is not the owner; mail to anyone else goes through notify.py"
                       % _mask_address(raw))


def decide(event: dict, host_cfg: Any, state_dir: str, now: datetime) -> Optional[str]:
    """A deny reason, or None for no opinion. Pure apart from reading seat config and rate state."""
    tool = event.get("tool_name") if isinstance(event, dict) else None
    if not isinstance(tool, str):
        return None
    if _matches(tool, ALWAYS_DENIED):
        return "campaign, bulk, broadcast and subscribe tools are never allowed from a session"
    if not isinstance(host_cfg, dict):
        if _matches(tool, FAIL_CLOSED):
            return "the outbound guard's config is unreadable, so send tools are held (fail closed)"
        return None
    if _matches(tool, host_cfg.get("deny") or []):
        return "this tool is on the host deny list"
    rule = next((r for r in host_cfg.get("send") or []
                 if isinstance(r, dict) and _matches(tool, [r.get("tool")])), None)
    if rule is None:
        return None
    try:
        seat = _find_seat(event.get("cwd"), host_cfg.get("seats"))
        tool_input = event.get("tool_input")
        if not isinstance(tool_input, dict):
            raise Deny("the call has no tool_input object")
        try:
            notices = _read_json(os.path.join(seat, "context", "notices.json"))
            recipients = _read_json(os.path.join(seat, "context", "recipients.json"))
        except (OSError, ValueError):
            raise Deny("the seat's notices.json or recipients.json is unreadable")
        channel = rule.get("channel")
        if channel == "sms":
            _check_sms(rule, tool_input, os.path.realpath(seat), notices, recipients, state_dir, now)
        elif channel == "email":
            _check_email(rule, tool_input, recipients)
        else:
            raise Deny("the send rule has an unknown channel")
    except Deny as why:
        return str(why)
    except OSError:
        return "the rate state could not be written, so the send is held (fail closed)"
    return None


def _load_config(path: str) -> Any:
    if not os.path.isabs(path):
        return None
    try:
        doc = _read_json(path)
    except (OSError, ValueError):
        return None
    return doc if isinstance(doc, dict) else None


def _deny(reason: str) -> None:
    print(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse", "permissionDecision": "deny",
        "permissionDecisionReason": "outbound guard: " + reason}}))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="PreToolUse guard for connector sends")
    parser.add_argument("--config", required=True, help="absolute path of the host config")
    parser.add_argument("--state-dir", default=DEFAULT_STATE_DIR)
    args = parser.parse_args(argv)
    cfg = _load_config(args.config)
    raw = sys.stdin.read()
    try:
        event = json.loads(raw)
        if not isinstance(event, dict):
            raise ValueError("not an object")
    except ValueError:
        # Garbled input: salvage the tool name if it is readable, so send tools still fail closed.
        m = re.search(r'"tool_name"\s*:\s*"([^"\\]*)"', raw)
        event, cfg = ({"tool_name": m.group(1)} if m else {}), None
    reason = decide(event, cfg, args.state_dir, datetime.now().astimezone())
    if reason:
        _deny(reason)
    return 0


if __name__ == "__main__":
    sys.exit(main())
