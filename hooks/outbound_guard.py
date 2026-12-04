"""PreToolUse guard for outbound sends through MCP connectors (SMS above all).

A connector gives a session a tool that sends a text or a mail as the owner. This hook decides,
per call, whether that send may go. It is registered in the user's ``~/.claude/settings.json``
(``just outbound-guard <abs config>`` prints the block) with matcher ``mcp__.*``, so only MCP
tools ever reach it.

Why it fails CLOSED while ``stop_drain`` fails OPEN: a missed wake is recoverable (the next
turn boundary, or the digest, re-reads the logs), but a sent text is not. A PreToolUse hook that
exits with anything but 0 or 2 is a NON-blocking error, so a crash would let the send through:
``main`` therefore catches every error and prints a deny ("outbound guard error: <Type>; denied"),
a failed import of ``notices/guard.py`` denies every call the same way, and unreadable or
unparseable input is a deny too. An unreadable or misshaped host config denies send-shaped tools,
naming why; tools that cannot send (``get_messages`` and the like) still pass. The settings entry
sets ``"onFailure": "block"``, so a hook that times out or cannot start blocks the call too, and
the rate lock is taken with a bounded wait (``LOCK_WAIT_SECONDS``) well inside the hook timeout.

Where the policy lives. The policy that decides what may be sent (SMS on or off, the listed
numbers, the owner addresses, the caps) is in the HOST config, never in files the guarded session
can edit, and the hook reads nothing from the seat's ``context/``. It also refuses (denies
send-shaped tools) when the host config sits inside any configured seat root or is writable by
group or others. That is a tripwire, not a wall: it stops a confused or injected agent, and makes a
deliberate bypass a visible edit. To raise the bar, make the CONFIG file and its directory
unwritable by the agent's OS user (owned by another user, say). The state directory must stay
writable: the hook runs as that same user, and denies every text when it cannot record one.
Claude Code permission deny rules are a second layer, not a wall: ``Edit(~/.config/...)`` or
``Edit(//abs/path)`` (an Edit rule covers the Write tool too; a ``Write(path)`` rule never matches,
and a single-slash ``Edit(/abs/path)`` is anchored at the settings file's own location, which
for ``~/.claude/settings.json`` is ``~/.claude/``, so it protects nothing).

Host config (``--config``, an absolute path; JSON)::

    {"allow": ["<exact tool name>", ...],           # read tools the name heuristic would deny
     "deny":  ["<glob>", ...],                      # full tool names refused outright
     "send":  [{"tool": "<glob>", "channel": "sms"|"email",
                "to_fields": [...], "text_fields": [...], "allowed_fields": [...]}],
     "seats": {"<abs project root>": {
         "sms": {"enabled": false, "numbers": ["+1..."], "per_hour": 3, "per_day": 10,
                 "max_chars": 160, "default_country_code": null},
         "email_owner": ["owner@example.com"]}}}

``deny`` and ``send[].tool`` match the full tool name with ``fnmatchcase``, both lowercased;
``allow`` names exact tools, compared lowercased. The seat is the longest root containing the
session's project root, ``$CLAUDE_PROJECT_DIR`` (realpath), which Claude Code sets for a hook to
the directory the session started in. Never the event's ``cwd``: that follows the agent's own
``cd``, into another seat's directory included. With the variable unset, empty or not absolute
there is no seat, so a tool with a send rule is denied. Rules:

* always denied, config or not, and whatever ``allow`` says: campaign, bulk, broadcast and
  subscribe tools. The built-in lists match the tool part of an ``mcp__<server>__<tool>`` name
  (everything after the first ``__`` past ``mcp__``, so ``send__now`` counts) lowercased with
  ``_`` and ``-`` removed, so ``BulkSend`` and ``send-campaign`` are caught whatever the server is
  called. A server name that itself holds ``__`` has its tail judged as tool name too: that
  over-denies (``mcp__acme__bulk__list`` is refused), never under-denies;
* a send-shaped tool (``send``, ``sms``, ``textmessage``, ``reply``, ``forward``, ``routing``) with
  no send rule is denied, unless ``allow`` names it exactly. The substring heuristic has false
  positives (``get_sender_profile``); ``allow`` is the escape hatch for a read tool;
* any ``tool_input`` key outside the rule's ``to_fields``, ``text_fields`` and
  ``allowed_fields`` is denied, so a ``cc`` cannot ride along unchecked. A recipient object may
  carry ``number``, ``phone``, ``address``, ``email`` and a ``name`` (a plain display name: no
  ``@ < > , ;``, quote or control characters), nothing else;
* SMS: ``sms.enabled`` must be true; every recipient must be in ``sms.numbers`` (any common
  spelling); every present text field fits ``max_chars`` (160 characters: code points, not SMS
  segments, so one emoji or curly quote can still split a text); and no more than ``per_hour``
  (3) and ``per_day`` (10) texts go per seat. Every recipient entry in a call is one text,
  repeats included, and a call that would take a cap past its limit is denied whole. A recipient
  object with several recipient keys must agree on one recipient;
* email through a connector: recipients only in ``email_owner``; anything else goes through
  ``notices/notify.py``, which guards and logs.

``decide`` only decides. ``main`` records an allowed SMS, one timestamp per text, in
``<state-dir>/<sha1(seat)[:12]>.json`` (timestamps pruned after 24 h) while holding an exclusive
``flock`` on ``<state-dir>/outbound.lock`` across the check and the record; a lock it cannot get
within ``LOCK_WAIT_SECONDS`` is a deny ("rate state is locked"). A deny reason never prints a full
number or address: numbers show their last four digits, addresses their domain. No opinion is exit
0 with no output.
"""
import argparse
import fnmatch
import fcntl
import hashlib
import json
import math
import os
import re
import shlex
import sys
import tempfile
import time
from datetime import datetime
from typing import Any, List, Optional, Tuple

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "notices"))
_IMPORT_ERROR = ""
try:
    # Inside a try: a broken guard.py (or mask.py) must deny, never crash. A crash exits 1, which
    # Claude Code treats as a non-blocking error, so the call would go through.
    from guard import normalize_address  # noqa: E402
except BaseException as _exc:  # noqa: B902
    _IMPORT_ERROR = type(_exc).__name__

    def normalize_address(s):   # never reached: main denies first
        return None

# Matched against the normalized tool part (lowercase, no "_" or "-"): everything after the first
# "__" past "mcp__", so a server name holding "__" over-denies, in the fail-closed direction.
ALWAYS_DENIED = ["*campaign*", "*bulk*", "*broadcast*", "*subscribe*"]
FAIL_CLOSED = ALWAYS_DENIED + ["*send*", "*sms*", "*textmessage*", "*reply*", "*forward*", "*routing*"]
DEFAULT_STATE_DIR = os.path.join("~", ".local", "state", "watchtower", "outbound")
DEFAULT_MAX_CHARS, DEFAULT_PER_HOUR, DEFAULT_PER_DAY = 160, 3, 10
HOOK_TIMEOUT_SECONDS = 10      # the settings entry's timeout
LOCK_WAIT_SECONDS = 2.0        # bounded wait for the rate lock, well inside the hook timeout
LOCK_RETRY_SECONDS = 0.05
RECIPIENT_KEYS = ("number", "phone", "address", "email")
RECIPIENT_OBJECT_KEYS = RECIPIENT_KEYS + ("name",)   # all a recipient object may carry
# A display name holds nothing that could read as an address, a list or a header line.
_BAD_NAME = re.compile(r'[@<>,;"\x00-\x1f\x7f\x85\u2028\u2029]')
CHANNELS = ("sms", "email")
PROJECT_DIR_VAR = "CLAUDE_PROJECT_DIR"   # the session's start root, which a `cd` does not move


class Deny(Exception):
    """Raised inside ``decide`` with the (already masked) reason."""


def _matches(tool: str, globs) -> bool:
    """A host-config glob match on the full tool name, case-insensitive."""
    return any(fnmatch.fnmatchcase(tool.lower(), g.lower()) for g in globs)


def _allowed(tool: str, names) -> bool:
    """An exact, case-insensitive match against the host config's ``allow`` names."""
    return tool.lower() in {n.lower() for n in names}


def _builtin(tool: str, globs) -> bool:
    """Match ``globs`` against the normalized tool part of an ``mcp__<server>__<tool>`` name: all
    of it after the server, so ``mcp__x__send__now`` is judged on ``send__now``."""
    if not tool.startswith("mcp__") or "__" not in tool[5:]:
        return False
    name = re.sub(r"[_\-]", "", tool[5:].split("__", 1)[1].lower())
    return any(fnmatch.fnmatchcase(name, g) for g in globs)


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


def _split(item: str) -> List[str]:
    return [p.strip() for p in re.split(r"[;,]", item) if p.strip()]


def _recipients(tool_input: dict, fields, norm) -> List[str]:
    """Every recipient string in the present ``fields``, split on ``,`` and ``;``. Each entry is
    one text (or one mail), repeats included.

    A recipient object carries only ``RECIPIENT_KEYS`` and a string ``name``: any other key (a
    nested cc, a fallback number, a per-recipient text) is denied, since nothing here checks it.
    One with several recipient keys must agree: every key must normalize to the same
    recipient(s), else deny.
    """
    found, out = False, []
    for field in fields:
        if field not in tool_input:
            continue
        found = True
        value = tool_input[field]
        for item in (value if isinstance(value, list) else [value]):
            if isinstance(item, dict):
                for key in item:
                    if key not in RECIPIENT_OBJECT_KEYS:
                        raise Deny("a recipient object carries a field the guard does not check: %s"
                                   % str(key)[:40])
                if "name" in item and not (isinstance(item["name"], str)
                                           and not _BAD_NAME.search(item["name"])):
                    raise Deny("a recipient object's name is not a plain display name (no @ < > , ; "
                               "quote or control characters)")
                present = [item[k] for k in RECIPIENT_KEYS if k in item]
                if not present:
                    raise Deny("a recipient object has no number, phone, address or email")
                if not all(isinstance(v, str) for v in present):
                    raise Deny("a recipient is not a plain string (nested or unsupported type)")
                forms = [[norm(p) for p in _split(v)] for v in present]
                if any(f != forms[0] or None in f for f in forms[1:]):
                    raise Deny("a recipient object names more than one recipient")
                item = present[0]
            if not isinstance(item, str):
                raise Deny("a recipient is not a plain string (nested or unsupported type)")
            out.extend(_split(item))
    if not found or not out:
        raise Deny("no recipient found in the call (fields: %s)" % ", ".join(fields))
    return out


def _is_str_list(v) -> bool:
    return isinstance(v, list) and all(isinstance(x, str) for x in v)


def _is_posint(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and v > 0


def _valid_seat(seat) -> bool:
    if not isinstance(seat, dict):
        return False
    if "email_owner" in seat and not _is_str_list(seat["email_owner"]):
        return False
    if "sms" in seat:
        sms = seat["sms"]
        if not isinstance(sms, dict):
            return False
        if "enabled" in sms and not isinstance(sms["enabled"], bool):
            return False
        if "numbers" in sms and not _is_str_list(sms["numbers"]):
            return False
        for key in ("per_hour", "per_day", "max_chars"):
            if key in sms and not _is_posint(sms[key]):
                return False
        cc = sms.get("default_country_code")
        if cc is not None and not isinstance(cc, (str, int)) or isinstance(cc, bool):
            return False
    return True


def _valid_cfg(doc) -> bool:
    if not isinstance(doc, dict):
        return False
    for key in ("allow", "deny"):
        if key in doc and not _is_str_list(doc[key]):
            return False
    send = doc.get("send")
    if not isinstance(send, list):
        return False
    for rule in send:
        if not (isinstance(rule, dict) and isinstance(rule.get("tool"), str)
                and rule.get("channel") in CHANNELS
                and _is_str_list(rule.get("to_fields")) and _is_str_list(rule.get("text_fields"))
                and ("allowed_fields" not in rule or _is_str_list(rule["allowed_fields"]))):
            return False
    seats = doc.get("seats")
    if not isinstance(seats, dict):
        return False
    return all(isinstance(k, str) and os.path.isabs(k) and _valid_seat(v) for k, v in seats.items())


def _load_config(path: str) -> Tuple[Optional[dict], str]:
    """``(config, "")``, or ``(None, why)`` for anything unreadable, misshaped or unsafe."""
    if not isinstance(path, str) or not os.path.isabs(path):
        return None, "the config path is not absolute"
    try:
        real = os.path.realpath(path)
        mode = os.stat(real).st_mode
        with open(real, encoding="utf-8") as fh:
            doc = json.load(fh)
    except (OSError, ValueError):
        return None, "the config is unreadable"
    if not _valid_cfg(doc):
        return None, "the config is misshaped"
    for root in doc["seats"]:
        r = os.path.realpath(root).rstrip(os.sep)
        if real.startswith(r + os.sep):
            return None, "the config sits inside a seat root the agent can edit"
    if mode & 0o022:
        return None, "the config is writable by group or others"
    return doc, ""


def _find_seat(project_dir: Any, seats: dict) -> Tuple[str, dict]:
    """The longest seat root containing the session's project root (``$CLAUDE_PROJECT_DIR``).
    Never the event's ``cwd``: that follows the agent's own ``cd``, into another seat included."""
    if not isinstance(project_dir, str) or not os.path.isabs(project_dir):
        raise Deny("%s is unset or not absolute, so no seat can be chosen" % PROJECT_DIR_VAR)
    real_dir, best = os.path.realpath(project_dir), None
    for root, policy in seats.items():
        r = os.path.realpath(root)
        if real_dir == r or real_dir.startswith(r.rstrip(os.sep) + os.sep):
            if best is None or len(r) > len(best[0]):
                best = (r, policy)
    if best is None:
        raise Deny("no seat config: outbound sends are off here")
    return best


def _load_state(path: str) -> List[float]:
    try:
        with open(path, encoding="utf-8") as fh:
            sent = json.load(fh)["sent"]
        if not isinstance(sent, list) or not all(
                isinstance(x, (int, float)) and not isinstance(x, bool) for x in sent):
            raise ValueError("bad shape")
        out = [float(x) for x in sent]
        if not all(math.isfinite(x) for x in out):
            raise ValueError("not finite")
        return out
    except FileNotFoundError:
        return []
    except (OSError, ValueError, KeyError, TypeError, OverflowError):
        raise Deny("the rate state file is unreadable or corrupt, so sends are held "
                   "(fail closed); remove it to reset: %s" % path)


def _save_state(path: str, sent: List[float]) -> None:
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


def _check_fields(rule: dict, tool_input: dict) -> None:
    known = set(rule["to_fields"]) | set(rule["text_fields"]) | set(rule.get("allowed_fields", []))
    for key in tool_input:
        if key not in known:
            raise Deny("unexpected field %s" % str(key)[:40])


def _check_sms(rule, tool_input, seat, policy, state_dir, now):
    """Deny via ``Deny`` or return the record ``(state path, pruned timestamps, now)``."""
    sms = policy.get("sms") or {}
    if sms.get("enabled") is not True:
        raise Deny("SMS is not enabled for this seat (host config sms.enabled)")
    cc = sms.get("default_country_code")
    allowed = {normalize_number(n, cc) for n in sms.get("numbers", [])} - {None}
    norm = lambda raw: normalize_number(raw, cc)  # noqa: E731
    recipients = _recipients(tool_input, rule["to_fields"], norm)
    for raw in recipients:
        num = norm(raw)
        if num is None:
            raise Deny("recipient %s is not a readable phone number" % _mask_number(raw))
        if num not in allowed:
            raise Deny("recipient %s is not in this seat's numbers" % _mask_number(raw))
    texts = [tool_input[f] for f in rule["text_fields"] if f in tool_input]
    if not texts or not all(isinstance(t, str) for t in texts):
        raise Deny("no text field found (or not text), so the length cannot be checked")
    limit = sms.get("max_chars", DEFAULT_MAX_CHARS)
    for t in texts:
        if len(t) > limit:
            raise Deny("text is %d characters; the limit is %d (the hook counts characters, not SMS "
                       "segments)" % (len(t), limit))
    path = os.path.join(os.path.expanduser(state_dir),
                        hashlib.sha1(seat.encode("utf-8")).hexdigest()[:12] + ".json")
    t = now.timestamp()
    sent = [x for x in _load_state(path) if t - 86400 < x <= t + 60]
    per_hour, per_day = sms.get("per_hour", DEFAULT_PER_HOUR), sms.get("per_day", DEFAULT_PER_DAY)
    texts, hour = len(recipients), sum(1 for x in sent if t - 3600 < x)
    if hour + texts > per_hour:
        raise Deny("rate limit: %d texts an hour for this seat: %d already sent, and this call would "
                   "send %d more" % (per_hour, hour, texts))
    if len(sent) + texts > per_day:
        raise Deny("rate limit: %d texts a day for this seat: %d already sent, and this call would "
                   "send %d more" % (per_day, len(sent), texts))
    return path, sent, t, texts


def _check_email(rule, tool_input, policy) -> None:
    owners = {a for a in (normalize_address(x) for x in policy.get("email_owner", [])) if a}
    for raw in _recipients(tool_input, rule["to_fields"], normalize_address):
        addr = normalize_address(raw)
        if addr is None:
            raise Deny("a recipient is not a readable address")
        if addr not in owners:
            raise Deny("recipient (%s) is not the owner; mail to anyone else goes through notify.py"
                       % _mask_address(raw))


def _decide(event, host_cfg, state_dir, now, cfg_problem=""):
    """``(reason or None, record or None)``; record is what ``evaluate`` writes on an allow.
    ``cfg_problem`` is why ``host_cfg`` is None, for the deny reason."""
    tool = event.get("tool_name") if isinstance(event, dict) else None
    if not isinstance(tool, str):
        return None, None
    if _builtin(tool, ALWAYS_DENIED):        # before the config: ``allow`` never exempts these
        return "campaign, bulk, broadcast and subscribe tools are never allowed from a session", None
    if not isinstance(host_cfg, dict):
        if _builtin(tool, FAIL_CLOSED):
            return ("the outbound guard's config is not usable (%s), so send tools are held (fail closed)"
                    % (cfg_problem or "the config is unreadable")), None
        return None, None
    if _matches(tool, host_cfg.get("deny", [])):
        return "this tool is on the host deny list", None
    rule = next((r for r in host_cfg["send"] if _matches(tool, [r["tool"]])), None)
    if rule is None:
        if _builtin(tool, FAIL_CLOSED) and not _allowed(tool, host_cfg.get("allow", [])):
            return "send-shaped tool has no send rule (a read tool can be allow-listed by exact name)", None
        return None, None
    try:
        seat, policy = _find_seat(os.environ.get(PROJECT_DIR_VAR), host_cfg["seats"])
        tool_input = event.get("tool_input")
        if not isinstance(tool_input, dict):
            raise Deny("the call has no tool_input object")
        _check_fields(rule, tool_input)
        if rule["channel"] == "sms":
            return None, _check_sms(rule, tool_input, seat, policy, state_dir, now)
        _check_email(rule, tool_input, policy)
    except Deny as why:
        return str(why), None
    return None, None


def decide(event: dict, host_cfg: Any, state_dir: str, now: datetime, cfg_problem: str = "") -> Optional[str]:
    """A deny reason, or None for no opinion. Reads the rate state but records nothing."""
    return _decide(event, host_cfg, state_dir, now, cfg_problem)[0]


def _lock(fd: int) -> bool:
    """Take an exclusive ``flock`` on ``fd``, waiting at most ``LOCK_WAIT_SECONDS``. A blocking
    wait could outlast the hook's timeout, and a timed-out hook would let the call through."""
    deadline = time.monotonic() + LOCK_WAIT_SECONDS
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except BlockingIOError:
            if time.monotonic() >= deadline:
                return False
            time.sleep(LOCK_RETRY_SECONDS)


def evaluate(event: dict, host_cfg: Any, state_dir: str, now: datetime, cfg_problem: str = "") -> Optional[str]:
    """``decide`` plus recording an allowed SMS, check and record under one exclusive lock."""
    reason, record = _decide(event, host_cfg, state_dir, now, cfg_problem)
    if reason or record is None:
        return reason
    state_dir = os.path.expanduser(state_dir)
    os.makedirs(state_dir, mode=0o700, exist_ok=True)
    fd = os.open(os.path.join(state_dir, "outbound.lock"), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        if not _lock(fd):
            return ("the rate state is locked by another send (waited %gs), so this text is held; "
                    "try again" % LOCK_WAIT_SECONDS)
        reason, record = _decide(event, host_cfg, state_dir, now)   # again, now that nobody races us
        if reason or record is None:
            return reason
        path, sent, t, texts = record
        _save_state(path, sent + [t] * texts)     # one entry per text, so later calls count them
        return None
    finally:
        os.close(fd)           # releases the lock


def settings_entry(repo: str, config: str) -> dict:
    """The user-settings ``hooks`` block; paths are shell-quoted and python runs isolated.
    ``onFailure: block`` makes a timeout or a failure to start block the call (Claude Code
    v2.1.295 or later); without it either would let the call through."""
    command = "python3 -I %s --config %s" % (
        shlex.quote(os.path.join(repo, "hooks", "outbound_guard.py")), shlex.quote(config))
    return {"hooks": {"PreToolUse": [{"matcher": "mcp__.*", "hooks": [{
        "type": "command", "command": command, "timeout": HOOK_TIMEOUT_SECONDS,
        "onFailure": "block"}]}]}}


def _deny(reason: str) -> None:
    if not reason.startswith("outbound guard"):
        reason = "outbound guard: " + reason
    print(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse", "permissionDecision": "deny",
        "permissionDecisionReason": reason}}))


def _run(argv) -> Optional[str]:
    parser = argparse.ArgumentParser(description="PreToolUse guard for connector sends")
    parser.add_argument("--config", required=True, help="absolute path of the host config")
    parser.add_argument("--state-dir", default=DEFAULT_STATE_DIR)
    parser.add_argument("--print-settings", action="store_true",
                        help="print the user-settings block and exit")
    args = parser.parse_args(argv)
    if args.print_settings:
        repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        print(json.dumps(settings_entry(repo, args.config), indent=2))
        return None
    cfg, why = _load_config(args.config)
    event = json.loads(sys.stdin.buffer.read().decode("utf-8"))
    if not isinstance(event, dict) or not isinstance(event.get("tool_name"), str):
        return "the call could not be read, so it is denied"
    return evaluate(event, cfg, args.state_dir, datetime.now().astimezone(), why)


def main(argv=None) -> int:
    if _IMPORT_ERROR:
        _deny("outbound guard error: could not import notices/guard.py (%s); denied" % _IMPORT_ERROR)
        return 0
    try:
        reason = _run(argv)
    except SystemExit as exc:
        if exc.code in (0, None):
            return 0
        _deny("outbound guard error: SystemExit; denied")
        return 0
    except BaseException as exc:      # a crash must never read as "allow" (exit 1 does not block)
        _deny("outbound guard error: %s; denied" % type(exc).__name__)
        return 0
    if reason:
        _deny(reason)
    return 0


if __name__ == "__main__":
    sys.exit(main())
