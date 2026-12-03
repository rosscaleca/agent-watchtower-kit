"""Send guard: who a seat may mail, what each audience may receive, and the client leak check.

Stdlib only. ``check_send`` is pure: it decides, it never sends. Refusal reasons name addresses
(the caller already holds them) but name a leak by KIND only, never by the matched value.
"""
import json
import os
import re
import sys
from dataclasses import dataclass, field
from email.utils import parseaddr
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

_DEFAULT_PATTERNS = (
    (re.compile(r"\b\d{6,}\b"), "long number"),
    (re.compile(r"arn:aws:", re.I), "AWS ARN"),
    (re.compile(r"(?:/Users/|/home/|[A-Za-z]:\\)"), "file path"),
)


def is_refused_verb(verb: str) -> bool:
    return verb in REFUSED_VERBS


def normalize_address(s) -> Optional[str]:
    """``"Pat Lee <Pat@Acme.Example>"`` -> ``"pat@acme.example"``; None when it is not one address."""
    if not isinstance(s, str):
        return None
    addr = parseaddr(s)[1].strip().lower()
    if addr.count("@") != 1 or re.search(r"\s", addr) or "," in addr:
        return None
    local, _, domain = addr.partition("@")
    return addr if local and domain else None


def _dedupe(seq) -> list:
    out = []
    for a in seq:
        if a and a not in out:
            out.append(a)
    return out


def senders_allowlist(path: str) -> list:
    """Addresses in the first column of the table under ``## Allowlisted`` in a senders.md.

    Stops at the next ``## `` heading; skips the header row, the separator and HTML-comment
    placeholders; a row whose first cell is not an address is skipped. Missing or unreadable -> [].
    """
    try:
        with open(path, encoding="utf-8") as f:
            lines = f.read().splitlines()
    except (OSError, ValueError):
        return []
    out, inside = [], False
    for line in lines:
        if line.startswith("## "):
            inside = line[3:].strip().lower() == "allowlisted"
            continue
        if not inside or not line.lstrip().startswith("|"):
            continue
        cells = line.strip().strip("|").split("|")
        cell = re.sub(r"<!--.*?-->", "", cells[0]).strip().strip("`*").strip()
        if cell:
            out.append(normalize_address(cell))
    return _dedupe(out)


def load_recipients(seat_dir: str) -> dict:
    """Read ``<seat>/context/recipients.json`` and normalize it. Raises ValueError when it is
    missing or malformed, or when one address sits in two audiences (naming the audiences)."""
    path = os.path.join(seat_dir, "context", "recipients.json")
    try:
        with open(path, encoding="utf-8") as f:
            raw = json.load(f)
    except (OSError, ValueError) as e:
        raise ValueError("recipients.json is missing or unreadable (%s)" % type(e).__name__)
    if not isinstance(raw, dict):
        raise ValueError("recipients.json must be a JSON object")
    rec = {}
    for key, _ in _LIST_KEYS:
        v = raw.get(key, [])
        if not isinstance(v, list):
            raise ValueError("recipients.json: %r must be a list of addresses" % key)
        rec[key] = _dedupe(normalize_address(a) for a in v)
    cc = raw.get("always_cc")
    if cc is not None and not isinstance(cc, str):
        raise ValueError("recipients.json: 'always_cc' must be an address or null")
    rec["always_cc"] = normalize_address(cc) if cc else None
    sms = raw.get("sms_numbers", [])
    if not isinstance(sms, list):
        raise ValueError("recipients.json: 'sms_numbers' must be a list")
    rec["sms_numbers"] = [str(n) for n in sms]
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
    if fname:
        # Allowlisted senders become clients, but never widen or override an explicit audience.
        base = os.path.realpath(seat_dir)
        target = os.path.realpath(os.path.join(seat_dir, fname))
        if target == base or target.startswith(base + os.sep):
            for a in senders_allowlist(target):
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


def leak_findings(text: str, settings: dict) -> list:
    """Distinct KINDS of leak in ``text`` (never the values). IPs and emails use mask.py's broad,
    fail-closed detector; the rest are default patterns plus the config's ``leak_patterns`` and
    ``leak_words`` (words match case-insensitively on word boundaries)."""
    text = text if isinstance(text, str) else str(text)
    settings = settings or {}
    found = list(mask.leak_kinds(text))
    for rx, kind in _DEFAULT_PATTERNS:
        if rx.search(text):
            found.append(kind)
    pats = settings.get("leak_patterns") or []
    for pat in pats if isinstance(pats, list) else []:
        try:
            if re.search(pat, text):
                found.append("configured pattern")
        except (re.error, TypeError):
            found.append("invalid leak pattern in config")
    words = settings.get("leak_words") or []
    for w in words if isinstance(words, list) else []:
        if isinstance(w, str) and w and re.search(r"\b%s\b" % re.escape(w), text, re.I):
            found.append("word %r" % w)
    return _dedupe(found)


@dataclass
class SendCheck:
    ok: bool
    audience: Optional[str] = None
    cc: list = field(default_factory=list)
    reasons: list = field(default_factory=list)


def check_send(recipients, settings, to, cc, kind, text, approved=None) -> SendCheck:
    reasons = []
    to_n = [(a, normalize_address(a)) for a in (to or [])]
    cc_n = [(a, normalize_address(a)) for a in (cc or [])]
    if not to_n:
        return SendCheck(False, None, [], ["no recipient"])
    if kind not in KINDS:
        reasons.append("unknown kind %r" % (kind,))

    audiences = set()
    for orig, n in to_n:
        aud = audience_of(recipients, n) if n else None
        if aud is None:
            reasons.append("recipient %s is not a known address" % (n or repr(orig)))
        else:
            audiences.add(aud)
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
            if kind in _NEEDS_APPROVAL.get(audience, ()) and not (approved and str(approved).strip()):
                reasons.append("a %s %s needs an approval" % (audience, kind))
        if audience == "client":
            for k in leak_findings(text, settings):
                reasons.append("client text contains %s" % k)

    final_cc = _dedupe(n for _, n in cc_n if n)
    final_cc = [a for a in final_cc if a not in [n for _, n in to_n]]
    ac = recipients.get("always_cc")
    if ac and ac not in final_cc and ac not in [n for _, n in to_n]:
        final_cc.append(ac)
    return SendCheck(not reasons, audience, final_cc, reasons)
