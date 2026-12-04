"""Send guard: who a seat may mail, what each audience may receive, and the client leak check.

Stdlib only. ``check_send`` is pure: it decides, it never sends. Refusal reasons name addresses
(the caller already holds them) but name a leak by KIND only, never by the matched value.

``approved`` is an attested audit record, not an authorization boundary: the agent writes it
itself. The boundary for substantive replies is draft-show-send plus the owner's always-cc. It must
still be structured: ``<UTC minute>Z seat`` or ``<UTC minute>Z mail:<message-id>``.
"""
import json
import os
import re
import sys
from dataclasses import dataclass, field
from typing import Optional

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mask  # noqa: E402

KINDS = ("findings", "quiet", "fail", "heartbeat", "reply", "ack", "nudge")
REFUSED_VERBS = frozenset({"reply_to_message", "forward_message", "send_draft", "update_routing", "set_forwarding"})

# audience -> kinds it may receive
_ALLOWED = {
    "owner": frozenset(KINDS),
    "correspondent": frozenset({"ack", "reply"}),
    "client": frozenset(KINDS) - {"nudge"},
    "agent": frozenset({"nudge", "reply"}),
}
_NEEDS_APPROVAL = {"correspondent": {"reply"}, "client": {"reply"}}

# recipients.json key -> audience. Order is the order audiences are reported in.
_LIST_KEYS = (("owner", "owner"), ("owner_other", "owner"), ("correspondents", "correspondent"),
              ("clients", "client"), ("agents", "agent"))
# Every key load_recipients reads, by its spelling with case and separators dropped.
_KNOWN_KEYS = {re.sub(r"[^a-z0-9]", "", k): k for k in [key for key, _ in _LIST_KEYS]
               + ["always_cc", "client_senders_file"]}

_DEFAULT_PATTERNS = (
    (re.compile(r"\b\d{6,}\b"), "long number"),
    (re.compile(r"arn:aws:", re.I), "AWS ARN"),
    (re.compile(r"(?:/Users/|/home/|[A-Za-z]:\\)"), "file path"),
)


def is_refused_verb(verb: str) -> bool:
    return verb in REFUSED_VERBS


_APPROVED = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}Z (seat|mail:\S+)\Z")
_BAD_ADDR = re.compile(r'[\s<>,;()"\\\[\]:]')


def normalize_address(s) -> Optional[str]:
    """``"Pat Lee <Pat@Acme.Example>"`` -> ``"pat@acme.example"``.

    Accepts exactly one bare addr-spec or one ``Name <addr-spec>``; anything else (lists, ``,``/``;``,
    CR/LF or other control characters, non-ASCII, an ``@``, ``,``, ``;`` or ``)`` outside the angle
    brackets) is None.
    """
    if not isinstance(s, str) or not s.isascii() or any(ord(c) < 32 or ord(c) == 127 for c in s):
        return None
    s = s.strip()
    if "<" in s or ">" in s:
        i = s.find("<")
        if i < 0 or s.count("<") != 1 or s.count(">") != 1 or not s.endswith(">"):
            return None
        name, addr = s[:i], s[i + 1:-1]
        if any(c in name for c in "@,;)(<>"):
            return None
    else:
        addr = s
    if addr.count("@") != 1 or _BAD_ADDR.search(addr):
        return None
    local, _, domain = addr.partition("@")
    if not local or not domain:
        return None
    return addr.lower()


def _dedupe(seq) -> list:
    out = []
    for a in seq:
        if a and a not in out:
            out.append(a)
    return out


_ALLOWLISTED_HEADING = re.compile(r"allowlisted\b")


def senders_allowlist(path: str) -> list:
    """Addresses in the first column of the table under ``## Allowlisted`` in a senders.md.

    The heading counts when its first word is ``Allowlisted`` (any case), so the template's
    ``## Allowlisted (intake-eligible)`` matches and ``## Known, not allowlisted`` does not. Stops at
    the next ``## `` heading; skips the header row, the separator and HTML-comment placeholders; a
    row whose first cell is not an address is skipped. Missing or unreadable -> [].
    """
    try:
        with open(path, encoding="utf-8") as f:
            lines = f.read().splitlines()
    except (OSError, ValueError):
        return []
    out, inside, in_comment, in_fence = [], False, False, False
    for raw_line in lines:
        # Strip HTML comments (they may span lines) before anything else reads the line.
        line, pos = "", 0
        while pos < len(raw_line):
            if in_comment:
                end = raw_line.find("-->", pos)
                if end < 0:
                    pos = len(raw_line)
                else:
                    in_comment, pos = False, end + 3
            else:
                start = raw_line.find("<!--", pos)
                if start < 0:
                    line += raw_line[pos:]
                    pos = len(raw_line)
                else:
                    line += raw_line[pos:start]
                    in_comment, pos = True, start + 4
        if line.lstrip().startswith(("```", "~~~")):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        if line.startswith("## "):
            inside = bool(_ALLOWLISTED_HEADING.match(line[3:].strip().lower()))
            continue
        if not inside or not line.lstrip().startswith("|"):
            continue
        cells = line.strip().strip("|").split("|")
        cell = cells[0].strip().strip("`*").strip()
        if cell:
            out.append(normalize_address(cell))
    return _dedupe(out)


def load_recipients(seat_dir: str) -> dict:
    """Read ``<seat>/context/recipients.json`` and normalize it. Raises ValueError when it is
    missing or malformed, or when one address sits in two audiences (naming the audiences).

    ``client_senders_file`` must resolve inside the seat. When it is set but resolves outside,
    is missing, or yields no addresses, ``client_senders_problem`` says so (naming the file and the
    cause) and ``check_send`` refuses client sends with that reason; otherwise it is None."""
    path = os.path.join(seat_dir, "context", "recipients.json")
    try:
        with open(path, encoding="utf-8") as f:
            raw = json.load(f)
    except (OSError, ValueError) as e:
        raise ValueError("recipients.json is missing or unreadable (%s)" % type(e).__name__)
    if not isinstance(raw, dict):
        raise ValueError("recipients.json must be a JSON object")
    # Unknown keys are ignored (a retired one, say), but a near-miss of a known key is refused:
    # "always_CC" read as no always_cc would quietly drop the owner's copy of every send.
    for k in raw:
        known = _KNOWN_KEYS.get(re.sub(r"[^a-z0-9]", "", str(k).lower()))
        if known and k != known:
            raise ValueError("recipients.json: key %s looks like a misspelling of %r; fix it"
                             % (repr(k)[:60], known))
    rec = {}
    for key, _ in _LIST_KEYS:
        v = raw.get(key, [])
        if not isinstance(v, list):
            raise ValueError("recipients.json: %r must be a list of addresses" % key)
        norm = [normalize_address(a) for a in v]
        if any(n is None for n in norm):
            raise ValueError("recipients.json: %r holds an entry that is not a valid address" % key)
        rec[key] = _dedupe(norm)
    cc = raw.get("always_cc")
    if cc is not None and not isinstance(cc, str):
        raise ValueError("recipients.json: 'always_cc' must be an address or null")
    if cc:
        rec["always_cc"] = normalize_address(cc)
        if rec["always_cc"] is None:
            raise ValueError("recipients.json: 'always_cc' is not a valid address")
    else:
        rec["always_cc"] = None
    fname = raw.get("client_senders_file")
    if fname is not None and not isinstance(fname, str):
        raise ValueError("recipients.json: 'client_senders_file' must be a path or null")
    rec["client_senders_file"] = fname

    seen = {}
    for key, aud in _LIST_KEYS:
        for a in rec[key]:
            if a in seen and seen[a][0] != aud:
                raise ValueError("recipients.json: an address is listed under both %s and %s"
                                 % (seen[a][1], key))
            seen.setdefault(a, (aud, key))
    rec["client_senders_problem"] = None
    if fname:
        # Allowlisted senders become clients, but never widen or override an explicit audience.
        base = os.path.realpath(seat_dir)
        target = os.path.realpath(os.path.join(seat_dir, fname))
        found = []
        if not (target == base or target.startswith(base + os.sep)):
            cause = "resolves outside the seat directory"
        elif not os.path.isfile(target):
            cause = "is missing"
        else:
            found = senders_allowlist(target)
            cause = "" if found else ("yields no addresses: no table rows under a '## Allowlisted' "
                                      "heading, or the file could not be read")
        if cause:
            rec["client_senders_problem"] = "recipients.json client_senders_file %r %s" % (fname, cause)
        for a in found:
            if a not in seen:
                rec["clients"].append(a)
                seen[a] = ("client", "clients")
    return rec


def audience_of(recipients: dict, address) -> Optional[str]:
    a = normalize_address(address)
    if a is None:
        return None
    for key, aud in _LIST_KEYS:
        if a in recipients.get(key, []):
            return aud
    return None


def leak_settings_problem(settings) -> Optional[str]:
    """Why the config's ``leak_patterns`` / ``leak_words`` cannot be used, naming the key, or None.
    Absent or null is none configured; anything else must be a list of non-empty strings. A
    wrong type must refuse, never quietly turn the seat's own leak words off."""
    for key in ("leak_patterns", "leak_words"):
        v = (settings or {}).get(key)
        if v is not None and not (isinstance(v, list) and all(isinstance(x, str) and x for x in v)):
            return "invalid %s in config (it must be a list of non-empty strings)" % key
    return None


def leak_findings(text: str, settings: dict) -> list:
    """Distinct KINDS of leak in ``text`` (never the values). IPs, phone numbers and emails use
    mask.py's fail-closed detector; the rest are default patterns plus the config's
    ``leak_patterns`` and ``leak_words``. A word matches case-insensitively as a whole word: an
    edge of it that is a letter, digit or underscore is not glued to another; an edge that is
    punctuation matches anywhere, so ``#acme-ops`` and ``C++`` match too."""
    text = text if isinstance(text, str) else str(text)
    settings = settings or {}
    found = list(mask.leak_kinds(text))
    for rx, kind in _DEFAULT_PATTERNS:
        if rx.search(text):
            found.append(kind)
    problem = leak_settings_problem(settings)
    if problem:
        return _dedupe(found + [problem])
    for pat in settings.get("leak_patterns") or []:
        try:
            if re.search(pat, text):
                found.append("configured pattern")
        except re.error:
            found.append("invalid leak pattern in config")
    for w in settings.get("leak_words") or []:
        # Whole words: an edge that is a word character must not touch another one. An edge that is
        # punctuation ("#ops", "C++") needs no boundary, as with \b it never had one.
        left = r"(?<!\w)" if re.match(r"\w", w[0]) else ""
        right = r"(?!\w)" if re.match(r"\w", w[-1]) else ""
        if re.search(left + re.escape(w) + right, text, re.I):
            found.append("word %r" % w)
    return _dedupe(found)


@dataclass
class SendCheck:
    """Callers send ONLY ``to`` and ``cc`` from here (normalized, validated), never the raw strings.
    On a refusal ``to`` is empty."""
    ok: bool
    audience: Optional[str] = None
    to: list = field(default_factory=list)
    cc: list = field(default_factory=list)
    reasons: list = field(default_factory=list)


def check_send(recipients, settings, to, cc, kind, text, approved=None) -> SendCheck:
    """Decide a send. ``text`` must be the subject, a newline, then the body, so the leak check
    sees the subject too. ``approved`` must match ``<YYYY-MM-DDTHH:MMZ> seat`` or ``... mail:<id>``."""
    reasons = []
    to_n = [(a, normalize_address(a)) for a in (to or [])]
    cc_n = [(a, normalize_address(a)) for a in (cc or [])]
    if not to_n:
        return SendCheck(False, None, [], [], ["no recipient"])
    if kind not in KINDS:
        reasons.append("unknown kind %r" % (kind,))

    audiences, unknown = set(), False
    for orig, n in to_n:
        aud = audience_of(recipients, n) if n else None
        if aud is None:
            unknown = True
            reasons.append("recipient %s is not a known address" % (n or repr(orig)))
        else:
            audiences.add(aud)
    problem = recipients.get("client_senders_problem")
    if problem and ("client" in audiences or unknown):
        # Loud, not silent: a broken sender list would otherwise read as "not a known address".
        reasons.append("%s, so client sends are refused until it is fixed" % problem)
    audience = None
    if len(audiences) > 1:
        reasons.append("recipients span audiences: %s" % ", ".join(
            "%s (%s)" % (n, audience_of(recipients, n)) for _, n in to_n if n and audience_of(recipients, n)))
    elif audiences:
        audience = next(iter(audiences))

    if audience:
        for orig, n in cc_n:
            caud = audience_of(recipients, n) if n else None
            if caud is None:
                reasons.append("cc %s is not a known address" % (n or repr(orig)))
            elif caud not in ("owner", audience):
                reasons.append("cc %s is %s, not owner or %s" % (n, caud, audience))
        if kind in KINDS:
            if kind not in _ALLOWED[audience]:
                reasons.append("kind %r is not allowed for the %s audience" % (kind, audience))
            if kind in _NEEDS_APPROVAL.get(audience, ()) and not (isinstance(approved, str) and _APPROVED.match(approved)):
                reasons.append("a %s %s needs an approval of the form '<UTC minute>Z seat' or "
                               "'<UTC minute>Z mail:<message-id>'" % (audience, kind))
        if audience != "owner":
            for k in leak_findings(text, settings):
                reasons.append("%s text contains %s" % (audience, k))

    final_cc = _dedupe(n for _, n in cc_n if n)
    final_cc = [a for a in final_cc if a not in [n for _, n in to_n]]
    ac = recipients.get("always_cc")
    if ac and ac not in final_cc and ac not in [n for _, n in to_n]:
        final_cc.append(ac)
    to_final = _dedupe(n for _, n in to_n if n) if not reasons else []
    return SendCheck(not reasons, audience, to_final, final_cc, reasons)
