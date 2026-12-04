"""Privacy helpers a seat runs over a dashboard snapshot before uploading it.

Stdlib only. ``find_ips`` and ``find_emails`` are also what the notice leak check reuses.
"""
import bisect
import ipaddress
import json
import re

_NOT_ADDR = r'\s@"<>(),;:'
_EMAIL = re.compile(
    r'(?<![^%s])[^%s]+@(?:[^%s.]+\.)+[^%s.]+' % ((_NOT_ADDR,) * 4))
# A quoted local part ("pat lee"@acme.example) is legal, if rare; the class above stops at '"'.
_QUOTED_EMAIL = re.compile(r'"([^"\r\n]{1,64})"@((?:[^%s.]+\.)+[^%s.]+)' % ((_NOT_ADDR,) * 2))
# The user name and password in a URL (https://user:pw@host/); masked whole, never one part of it.
_URL_USERINFO = re.compile(r"(?<=://)[^/?#\s@]+@")
_URL_USERINFO_LEAK = re.compile(r"://(?!\[credentials\]@)[^/?#\s@]+@")
# The lookbehind and lookahead keep a version string such as 10.0.1.2.3 from reading as an IP.
_IPV4 = re.compile(r"(?<!\w)(?<!\d\.)\d{1,3}(?:\.\d{1,3}){3}(?!\.?\d)(?![A-Za-z_])")
_IPV4_BROAD = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")
_V6_RUN = re.compile(r"[0-9A-Fa-f:.]+")
_V6_MAX_TEXT = 45  # the longest textual IPv6 address
_V6_LEAK = re.compile(
    r"[0-9A-Fa-f]::|::[0-9A-Fa-f]|(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}")
_SPLIT = re.compile(r'[\s,;:<>()"\[\]]+')
_NUMBER = re.compile(r"\d+")
# A phone number: 10 to 15 digits, an optional leading "+" (or "(" before the first digit), and
# between digits only spaces, hyphens and parentheses, at most three in a row; and it has the "+" or
# at least one of those separators, so an unbroken run of digits (an account or card number, say)
# is not a phone number: it stays with mask_numbers and the guard's long-number check. Dots never
# separate, so a version string, an IP or a dotted date is not one. The match is always a whole run
# of digits and separators: it never starts or ends inside a longer run, and never touches a letter,
# an underscore, a dotted number or a time ("10:00"), so "2026-12-04 10:00" is a date and a time.
_SEP = r"[ ()\-]"
_PHONE = re.compile(
    r"(?:(?<![\w+])\+"                                   # a "+" starts a number of its own, or
    r"|(?<![\w+])(?<!\d[.:])"                            # a digit (or "(") that starts a run:
    r"(?<!\d" + _SEP + r")(?<!\d" + _SEP + r"{2})(?<!\d" + _SEP + r"{3})"
    r"\(?(?=\d))"
    r"\d(?:" + _SEP + r"{0,3}\d)*"                       # digits, separators between them
    r"(?!\w|[.:]\d|" + _SEP + r"{1,3}\d)")               # and the run ends here
_PHONE_DIGITS = (10, 15)
_PHONE_GAP = re.compile(r"\d" + _SEP + r"+\d")


def _valid(candidate: str):
    try:
        return ipaddress.ip_address(candidate)
    except ValueError:
        return None


def _is_masked_local(local: str) -> bool:
    return len(local) == 4 and local.endswith("***")


def _ipv6_spans(s: str) -> list:
    """(start, end, address) for each valid IPv6 address, found inside runs of hex, colon and dot.

    Candidates start and end only at group boundaries (or within 4 characters of one, so an address
    glued to a longer hex run is still found) and never exceed 45 characters, so the scan is linear.
    """
    spans = []
    for run in _V6_RUN.finditer(s):
        text, base = run.group(), run.start()
        if ":" not in text:
            continue
        starts, ends = set(), set()
        for g in re.finditer(r"[0-9A-Fa-f.]+", text):
            gs, ge = g.span()
            starts.add(gs)
            starts.update(range(max(gs, ge - 4), ge))
            ends.add(ge)
            ends.update(range(gs + 1, min(ge, gs + 4) + 1))
            if text[ge - 1] == ".":
                ends.add(ge - 1)
            for k in (1, 2):
                if text[ge:ge + k] == ":" * k:
                    ends.add(ge + k)
        for m in re.finditer(r"::", text):
            starts.add(m.start())
            ends.add(m.end())
        order = sorted(ends)
        pos = 0
        for i in sorted(starts):
            if i < pos:
                continue
            best = None
            for n in range(bisect.bisect_left(order, i + 2), len(order)):
                j = order[n]
                if j - i > _V6_MAX_TEXT:
                    break
                cand = text[i:j]
                colons = cand.count(":")
                if colons > 7 or cand.count("::") > 1:
                    break
                if ("::" not in cand and colons < 6) or not any(c not in ":." for c in cand):
                    continue
                addr = _valid(cand)
                if addr is not None and addr.version == 6:
                    best = (base + i, base + j, addr)
            if best:
                spans.append(best)
                pos = best[1] - base
    return spans


def _ip_spans(s: str) -> list:
    spans = _ipv6_spans(s)
    for m in _IPV4.finditer(s):
        addr = _valid(m.group())
        if addr is not None and not any(a < m.end() and m.start() < b for a, b, _ in spans):
            spans.append((m.start(), m.end(), addr))
    return sorted(spans, key=lambda t: t[0])


def find_ips(s: str) -> list:
    """Every valid IPv4 or IPv6 address in ``s``, in order."""
    return [s[a:b] for a, b, _ in _ip_spans(s)]


def find_emails(s: str) -> list:
    """Every email address in ``s``, in order. Already-masked ones (``p***@``) do not match."""
    return [m.group() for m in _EMAIL.finditer(s) if not _is_masked_local(m.group().partition("@")[0])]


def mask_email(s: str) -> str:
    """``pat@acme.example`` -> ``p***@acme.example``; a quoted local part too
    (``"pat lee"@acme.example`` -> ``p***@acme.example``)."""
    def one(m):
        local, at, rest = m.group().partition("@")
        return m.group() if _is_masked_local(local) else local[0] + "***" + at + rest
    s = _QUOTED_EMAIL.sub(lambda m: m.group(1)[0] + "***@" + m.group(2), s)
    return _EMAIL.sub(one, s)


def mask_url_credentials(s: str) -> str:
    """``https://pat:pw@host.example/`` -> ``https://[credentials]@host.example/``."""
    return _URL_USERINFO.sub("[credentials]@", s)


def mask_ip(s: str) -> str:
    """IPv4 keeps two octets (``203.0.x.x``); IPv6 keeps two hextets (``2001:db8:x::``)."""
    out, pos = [], 0
    for a, b, addr in _ip_spans(s):
        out.append(s[pos:a])
        if addr.version == 4:
            out.append(".".join(s[a:b].split(".")[:2]) + ".x.x")
        else:
            out.append(":".join(p.lstrip("0") or "0" for p in addr.exploded.split(":")[:2]) + ":x::")
        pos = b
    out.append(s[pos:])
    return "".join(out)


def mask_numbers(s: str, min_digits: int = 5) -> str:
    """Replace digit runs of ``min_digits`` or more with ``[number]``."""
    return _NUMBER.sub(lambda m: "[number]" if len(m.group()) >= min_digits else m.group(), s)


def _is_phone(m) -> bool:
    """10 to 15 digits, and a leading ``+`` or a separator between two digits."""
    g, (lo, hi) = m.group(), _PHONE_DIGITS
    return lo <= sum(c.isdigit() for c in g) <= hi and (g.startswith("+") or bool(_PHONE_GAP.search(g)))


def mask_phones(s: str) -> str:
    """``+1 (555) 010-0123`` -> ``…0123``: a phone number keeps its last four digits, as the
    outbound guard shows one. A run of more than 15 digits is not a phone number (two numbers
    separated by a space alone read as one such run), and neither is an unbroken run with no
    ``+``; ``mask_numbers`` is what is left for those."""
    def one(m):
        if not _is_phone(m):
            return m.group()
        # A "(" with no ")" in the number belongs to the text around it: "(555-010-0123)".
        keep = "(" if m.group().startswith("(") and ")" not in m.group() else ""
        return keep + "…" + "".join(c for c in m.group() if c.isdigit())[-4:]
    return _PHONE.sub(one, s)


def mask_text(s: str) -> str:
    """Emails, then IPs, then credentials in URLs, then long numbers, then phone numbers. Emails
    and IPs hold digits, so they go first; credentials after IPs, so that a masked IP never reads
    as the start of a URL. Long numbers go before phone numbers so that a run of five or more
    digits is masked whole, as it always was (``+15550100123`` -> ``+[number]``); phone masking
    then covers only what that leaves showing, a number written in short groups
    (``555-010-0123`` -> ``…0123``)."""
    return mask_phones(mask_numbers(mask_url_credentials(mask_ip(mask_email(s)))))


def cut_device_name(s: str) -> str:
    """Keep the device tag, drop a trailing `` - owner description``."""
    return s.split(" - ", 1)[0]


def snapshot_meta(generated_at: str, sources: list) -> dict:
    return {"schema": 1, "generated_at": generated_at, "sources": list(sources)}


def _leaks(text: str) -> list:
    """Kinds of leak in ``text``. For IPs and emails, deliberately broader than the maskers, with
    its own heuristics, so they share no blind spot: any IPv4 shape, any IPv6 shape (valid or not),
    any unmasked email shape. Digit runs use the phone masker's pattern, but count whenever they
    hold 10 to 15 digits: formatted ("raw phone") or unbroken ("raw number"), so a snapshot that was
    never masked is refused, while mask_text leaves "…0123" or "[number]" in their place."""
    kinds = []
    if _IPV4_BROAD.search(text) or _V6_LEAK.search(text) or _ipv6_spans(text):
        kinds.append("raw IP")
    for m in _PHONE.finditer(text):
        if _PHONE_DIGITS[0] <= sum(c.isdigit() for c in m.group()) <= _PHONE_DIGITS[1]:
            kind = "raw phone" if _is_phone(m) else "raw number"
            if kind not in kinds:
                kinds.append(kind)
    if _URL_USERINFO_LEAK.search(text):
        kinds.append("raw credentials")
    if _QUOTED_EMAIL.search(text):
        kinds.append("raw email")
    for part in _SPLIT.split(text) if "raw email" not in kinds else ():
        segs = part.split("@")
        for k in range(1, len(segs)):
            local, rest = segs[k - 1], segs[k]
            if local and 0 < rest.find(".") < len(rest) - 1 and not _is_masked_local(local):
                kinds.append("raw email")
                break
        if "raw email" in kinds:
            break
    return kinds


def leak_kinds(text: str) -> list:
    """Distinct kinds of leak the broad detector finds in ``text`` ("IP address", "phone number",
    "long number", "credentials in a URL", "email address"), never the matched values.
    Fail-closed: any IP or email shape counts, valid or not, and any run of 10 to 15 digits."""
    names = {"raw IP": "IP address", "raw phone": "phone number",
             "raw number": "long number", "raw credentials": "credentials in a URL",
             "raw email": "email address"}
    return [names[k] for k in _leaks(text)]


def _walk(obj, path):
    """Yield (path, string, is_key). A key that leaks is reported under a placeholder, never echoed."""
    if isinstance(obj, str):
        yield path, obj, False
    elif isinstance(obj, dict):
        for n, (k, v) in enumerate(obj.items()):
            key = str(k)
            if _leaks(key):
                yield "%s.<key %d>" % (path, n) if path else "<key %d>" % n, key, True
                sub = "%s.<key %d>" % (path, n) if path else "<key %d>" % n
            else:
                sub = "%s.%s" % (path, key) if path else key
            yield from _walk(v, sub)
    elif isinstance(obj, (list, tuple)):
        for i, v in enumerate(obj):
            yield from _walk(v, "%s[%d]" % (path, i))


def check_snapshot(obj, max_bytes: int = 256000) -> list:
    """Problems with a snapshot, as strings naming the path and kind, never the value."""
    problems = []
    for path, text, is_key in _walk(obj, ""):
        for kind in _leaks(text):
            problems.append("%s: %s%s" % (path, kind, " in key" if is_key else ""))
    size = len(json.dumps(obj).encode())
    if size > max_bytes:
        problems.append("snapshot is %d bytes, over the %d limit" % (size, max_bytes))
    return problems
