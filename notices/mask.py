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
# Its domain ends where an address can: never right before "@" or inside a label.
_QUOTED_EMAIL = re.compile(r'(?<![^%s])"([^"\r\n]{1,64})"@((?:[^%s.]+\.)+[^%s.]+)(?![^\s"<>(),;:.])'
                           % ((_NOT_ADDR,) * 3))
_QUOTED_EMAIL_LEAK = re.compile(r'"[^"\r\n]{1,64}"@(?:[^%s.]+\.)+[^%s.]+' % ((_NOT_ADDR,) * 2))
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
# Grouped numbers. A digit group is a run of digits; two groups belong to one CHAIN when only one
# to three spaces, hyphens or parentheses sit between them (never a dot, a colon or a letter), and a
# chain splits into SEGMENTS at each gap that holds a space.
#   * A date segment (2026-12-03, 03-12-2026: hyphens, a year from 1900 to 2099, a month from 01
#     to 12, a day from 01 to 31, no "+" in front) that stands alone is a chain of its own, so
#     "On 2026-12-03 12 checks ran" holds no phone number. It stands alone only when no digit sits
#     right before it (with only spaces, hyphens, slashes or brackets between; a dot ends what
#     comes before, so a numbered line "1. 2026-12-03 412 sign-ins" is fine) and at most one group
#     of one to four digits follows it in its chain, a group that ends the number (no ".", ":" or
#     "/" glues another digit to it). Any other date stays in its chain, fail closed:
#     "2026-12-03 555 0123" and "555 2026-12-03" are read with the date.
#   * A card-like number is a run of two or more groups of three or more digits each, 13 or more
#     digits in all, with no leading "+" (up to 15 digits with one is a phone number): masked whole.
#     Groups of one or two digits break it, so a date next to it is never part of it.
#   * A phone number is a window of whole segments holding 10 to 15 digits, so a date, a time or a
#     version in front of it ("2026-12-04 555-010-0123") never hides it. A window never starts
#     glued to a letter, an underscore, a "+", a dotted number or a time ("1.2", "16:05"), and never
#     ends glued to one, so SHAs, IPs, dates, times and build strings are not phones. A window ends
#     at the first segment that brings it to 10 digits, with a leading "+" or without, so a count
#     after a complete number stays out of it ("+1 555 010 0123 12 texts"). With a leading "+" it
#     is a phone number at 10 to 15 digits; without, at 10 to 12, and needs more than one group (one
#     bare group is a long number); 13 to 15 digits without a "+" are card-like. A window with no
#     "+" and no segment of three or more digits is a list of counts, not a phone number, only when
#     a one-digit group breaks every row of two-digit groups in it before five ("12 15 9 14 20 11");
#     five two-digit groups in a row ("55 50 10 01 23", "12 15 19 14 20") read as a phone number.
#     After a list the search goes on from its second segment, so a number that starts inside it
#     is still found ("3 4 55 50 10 01 23").
#   * A window with no "+" that the rest of its run takes to 13 or more digits is card-like to the
#     end of the run ("1 23 45 67 89 01 23"); a date or a time before it stays outside.
#   * Where a card-like number and a phone window overlap, the two together are masked whole.
_GROUP = re.compile(r"\d+")
_WORD = re.compile(r"\w")
_NOT_ADDR_CHAR = re.compile(r"[%s]" % _NOT_ADDR)
_GAP_CHARS = frozenset(" ()-")
_RUNS_ON = re.compile(r"[ ()\-]{1,3}\d")
_RUNS_IN = re.compile(r"\d[ ()\-]{1,3}\Z")
_MASKED_EMAIL_REST = re.compile(r"\*\*\*@[^\s@]+\.[^\s@.]+")
_YEAR, _MONTH, _DAY = r"(?:19|20)\d\d", r"(?:0[1-9]|1[0-2])", r"(?:0[1-9]|[12]\d|3[01])"
_DATE = re.compile(r"{y}-{m}-{d}|{m}-{d}-{y}|{d}-{m}-{y}".format(y=_YEAR, m=_MONTH, d=_DAY))
_BEFORE_DATE = frozenset(" -/()")   # not ".": "1. 2026-12-03 412 sign-ins" is a numbered line
_LIST_PAIRS = 5   # this many two-digit groups in a row make 10 digits: a phone number, not a list
_PHONE_DIGITS = (10, 15)
_CARD_MIN_DIGITS = 13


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
    # A quoted local part keeps its first letter, but never a digit: "4341066" was a long number.
    s = _QUOTED_EMAIL.sub(
        lambda m: ("*" if m.group(1)[0].isdigit() else m.group(1)[0]) + "***@" + m.group(2), s)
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


def _masked_token(s: str, m) -> bool:
    """Whether the digit group ``m`` is exactly a token the masker itself writes, which never joins
    a chain: the tail of a masked phone number (``…`` and four digits that run on to no other
    digit) or the first letter of a masked address (``5***@acme.example`` where an address starts,
    after no digit). Anything that only resembles one counts as digits."""
    g, a, b = m.group(), m.start(), m.end()
    if len(g) == 4 and a and s[a - 1] == "\u2026":
        return not _RUNS_ON.match(s, b)
    if len(g) == 1 and _MASKED_EMAIL_REST.match(s, b):
        return (a == 0 or bool(_NOT_ADDR_CHAR.match(s[a - 1]))) and not _RUNS_IN.search(s[max(0, a - 4):a])
    return False


def _segments(s: str, chain: list) -> list:
    """``chain`` split into segments at each gap that holds a space."""
    segs = [[chain[0]]]
    for prev, m in zip(chain, chain[1:]):
        if " " in s[prev.end():m.start()]:
            segs.append([m])
        else:
            segs[-1].append(m)
    return segs


def _is_date(s: str, seg: list) -> bool:
    """Whether the segment ``seg`` is a date written with hyphens, with no "+" in front of it."""
    a, b = seg[0].start(), seg[-1].end()
    return bool(_DATE.fullmatch(s, a, b)) and s[a - 1:a] != "+"


def _stands_alone(s: str, segs: list, k: int) -> bool:
    """Whether the date segment ``segs[k]`` stands alone: no digit right before it, with only
    spaces, hyphens, slashes or brackets between, and after it in its chain at most one group
    of one to four digits, one that ends the number. Anything else keeps the date in its chain, so
    no 10 to 15 digit number that crosses it is hidden."""
    i = segs[k][0].start()
    while i > 0 and s[i - 1] in _BEFORE_DATE:
        i -= 1
    if i > 0 and s[i - 1].isdigit():
        return False
    after = []
    for seg in segs[k + 1:]:
        after += seg
        if len(after) > 1:
            return False
    if not after:
        return True
    if len(after[0].group()) > 4:
        return False
    j = after[0].end()
    return not (j + 1 < len(s) and s[j] in ".:/" and s[j + 1].isdigit())


def _split_at_dates(s: str, chain: list) -> list:
    """``chain`` cut so that each date segment that stands alone is a chain of its own."""
    segs = _segments(s, chain)
    out, cur = [], []
    for k, seg in enumerate(segs):
        if _is_date(s, seg) and _stands_alone(s, segs, k):
            out += [cur, seg] if cur else [seg]
            cur = []
        else:
            cur += seg
    return out + [cur] if cur else out


def _chains(s: str) -> list:
    """The digit groups of ``s`` (match objects), as chains; a masker's own token is no group, and
    a date is a chain of its own."""
    chains, cur = [], []
    for m in _GROUP.finditer(s):
        if _masked_token(s, m):
            if cur:
                chains.append(cur)
            cur = []
            continue
        if cur:
            gap = s[cur[-1].end():m.start()]
            if len(gap) <= 3 and all(c in _GAP_CHARS for c in gap):
                cur.append(m)
                continue
            chains.append(cur)
        cur = [m]
    if cur:
        chains.append(cur)
    return [part for chain in chains for part in _split_at_dates(s, chain)]


def _free_before(s: str, i: int) -> bool:
    """Nothing glues position ``i`` to what comes before it."""
    if i == 0:
        return True
    c = s[i - 1]
    return not (_WORD.match(c) or c == "+" or (c in ".:" and i > 1 and s[i - 2].isdigit()))


def _free_before_plus(s: str, i: int) -> bool:
    """A "+" at ``i`` starts a number unless a letter, a digit, an underscore or another "+" is
    glued to it: after a colon or a dot it is still a fresh start ("16:05:+1 555 010 0123")."""
    return i == 0 or not (_WORD.match(s[i - 1]) or s[i - 1] == "+")


def _free_after(s: str, j: int) -> bool:
    """Nothing glues position ``j`` to what comes after it."""
    if j >= len(s):
        return True
    c = s[j]
    return not (_WORD.match(c) or (c in ".:" and j + 1 < len(s) and s[j + 1].isdigit()))


def _card_spans(s: str) -> list:
    """``(start, end)`` of each card-like number."""
    out = []
    for chain in _chains(s):
        runs, run = [], []
        for m in chain:
            if len(m.group()) >= 3:
                run.append(m)
            elif run:
                runs.append(run)
                run = []
        if run:
            runs.append(run)
        for run in runs:
            while run and not (_free_before_plus(s, run[0].start() - 1)
                               if s[run[0].start() - 1:run[0].start()] == "+"
                               else _free_before(s, run[0].start())):
                run = run[1:]
            while run and not _free_after(s, run[-1].end()):
                run = run[:-1]
            n = sum(len(m.group()) for m in run)
            if len(run) < 2 or n < _CARD_MIN_DIGITS:
                continue
            a = run[0].start()
            plus = s[a - 1:a] == "+"
            if plus and n <= _PHONE_DIGITS[1]:
                continue                   # a phone number with its country code
            out.append((a - plus, run[-1].end()))
    return out


def _pair_row(groups: list) -> int:
    """The most two-digit groups that stand in a row in ``groups``."""
    best = run = 0
    for m in groups:
        run = run + 1 if len(m.group()) == 2 else 0
        best = max(best, run)
    return best


def _phone_windows(s: str) -> list:
    """``(start, end, plus, groups, digits, widest group, list, digits after, chain end)`` of each
    window of 10 to 15 digits, left to right; at each segment the shortest window that may end
    there is taken, after a leading "+" too, so a number that follows a complete one is no part of
    it. "List" is true for a row of one- and two-digit numbers that a one-digit group breaks before
    five two-digit groups stand in a row. "Digits after" counts the rest of its chain."""
    out = []
    for chain in _chains(s):
        segs = _segments(s, chain)
        sizes = [sum(len(m.group()) for m in seg) for seg in segs]
        rest = [0] * (len(segs) + 1)                 # rest[k]: digits in segments k and after
        for k in range(len(segs) - 1, -1, -1):
            rest[k] = rest[k + 1] + sizes[k]
        i = 0
        while i < len(segs):
            first = segs[i][0].start()
            before = s[first - 1] if first else ""
            if i > 0:                      # after a space inside the chain: always a fresh start
                start, ok = first - (before == "("), True
            elif before == "+":
                start, ok = first - 1, _free_before_plus(s, first - 1)
            elif before == "(":
                start, ok = (first - 1 if _free_before(s, first - 1) else first), True
            else:
                start, ok = first, _free_before(s, first)
            # The shortest window, with a "+" or without: it stops at the first segment that makes it
            # a whole number, so a count after it ("+1 555 010 0123 12 texts") stays outside.
            plus, taken, n = ok and s[start] == "+", None, 0
            for j in range(i, len(segs)) if ok else ():
                n += sizes[j]
                if n > _PHONE_DIGITS[1]:
                    break
                if n >= _PHONE_DIGITS[0] and (j < len(segs) - 1 or _free_after(s, segs[j][-1].end())):
                    taken = (j, n)
                    break
            if taken is not None:
                j, n = taken
                groups = [m for seg in segs[i:j + 1] for m in seg]
                listed = max(sizes[i:j + 1]) < 3 and _pair_row(groups) < _LIST_PAIRS
                out.append((start, segs[j][-1].end(), plus, len(groups), n,
                            max(len(m.group()) for m in groups), listed, rest[j + 1],
                            segs[-1][-1].end()))
                # A list is no number, so a number may start inside it ("3 4 55 50 10 01 23"):
                # after one, look again from the next segment, not past the whole window.
                i = i + 1 if listed and not plus else j + 1
            else:
                i += 1
    return out


def _number_spans(s: str) -> list:
    """``(start, end, kind, widest group)``, sorted and not overlapping, for every number to mask
    or report: ``card`` (masked whole), ``phone`` (keeps its last four digits) or ``number`` (one
    bare group, left to ``mask_numbers``). Card-like numbers are found first; a phone window that
    overlaps one is merged into it, and the union is a card."""
    spans = [(a, b, "card", 0) for a, b in _card_spans(s)]
    for a, b, plus, groups, n, widest, listed, after, chain_end in _phone_windows(s):
        if not plus and (groups > 1 or after) and n + after >= _CARD_MIN_DIGITS:
            # The window and the rest of its run make 13 or more digits: card-like to the end.
            spans.append((a, chain_end, "card", widest))
            continue
        if not plus and listed:
            continue                       # a list of counts ("12 15 9 14 20 11")
        # Past the lines above, a grouped window with no "+" holds 10 to 12 digits: a phone number.
        kind = "phone" if plus or groups > 1 else "number"
        spans.append((a, b, kind, widest))
    merged = []
    for a, b, kind, widest in sorted(spans):
        if merged and a < merged[-1][1]:
            pa, pb, pkind, pwidest = merged[-1]
            both = {pkind, kind}
            merged[-1] = (pa, max(pb, b), "card" if "card" in both or len(both) > 1 else kind,
                          max(pwidest, widest))
        else:
            merged.append((a, b, kind, widest))
    return merged


def _replace(s: str, spans: list) -> str:
    """``s`` with each ``(start, end, text)`` span (sorted, not overlapping) replaced."""
    out, pos = [], 0
    for a, b, text in spans:
        out.append(s[pos:a])
        out.append(text)
        pos = b
    out.append(s[pos:])
    return "".join(out)


def mask_phones(s: str) -> str:
    """``+1 (555) 010-0123`` -> ``…0123``: a phone number keeps its last four digits, as the
    outbound guard shows one, when every group in it has four digits or fewer; with a longer group
    it becomes ``[number]``, so no digit shows that ``mask_numbers`` would hide. A card-like number
    becomes ``[number]``, keeping no digit, and so does a phone number that more digits follow on
    the same line ("555-010-0123 10:00"). One bare group of digits is left for ``mask_numbers``."""
    spans = []
    for a, b, kind, widest in _number_spans(s):
        if kind == "number":
            continue
        text = s[a:b]
        # "…0123" is skipped as masked only where no digit follows it; elsewhere it would count.
        if kind == "card" or widest > 4 or _RUNS_ON.match(s, b):
            spans.append((a, b, "[number]"))
            continue
        # A "(" with no ")" in the number belongs to the text around it: "(555-010-0123)".
        keep = "(" if text.startswith("(") and ")" not in text else ""
        spans.append((a, b, keep + "\u2026" + "".join(c for c in text if c.isdigit())[-4:]))
    return _replace(s, spans)


def mask_text(s: str) -> str:
    """Emails, then IPs, then credentials in URLs, then phone and card-like numbers, then long
    numbers. Emails and IPs hold digits, so they go first; credentials after IPs, so that a masked
    IP never reads as the start of a URL. A phone number keeps at most its last four digits, and
    only from groups ``mask_numbers`` would leave showing anyway; every other run of five or more
    digits becomes ``[number]``. Phone numbers are masked again after long numbers, since masking a
    long number can unglue a short group next to it (``250:243745`` -> ``250:[number]``)."""
    return mask_phones(mask_numbers(mask_phones(mask_url_credentials(mask_ip(mask_email(s))))))


def cut_device_name(s: str) -> str:
    """Keep the device tag, drop a trailing `` - owner description``."""
    return s.split(" - ", 1)[0]


def snapshot_meta(generated_at: str, sources: list) -> dict:
    return {"schema": 1, "generated_at": generated_at, "sources": list(sources)}


def _leaks(text: str) -> list:
    """Kinds of leak in ``text``. For IPs and emails, deliberately broader than the maskers, with
    its own heuristics, so they share no blind spot: any IPv4 shape, any IPv6 shape (valid or not),
    any unmasked email shape. Digits use the masker's own reading, but every kind counts: a
    card-like number ("raw card"), a phone number ("raw phone") and one bare group of 10 to 15 digits
    ("raw number"), so a snapshot that was never masked is refused, while mask_text leaves "…0123"
    or "[number]" in their place."""
    kinds = []
    if _IPV4_BROAD.search(text) or _V6_LEAK.search(text) or _ipv6_spans(text):
        kinds.append("raw IP")
    found = {kind for _, _, kind, _ in _number_spans(text)}
    kinds += ["raw " + k for k in ("card", "phone", "number") if k in found]
    if _URL_USERINFO_LEAK.search(text):
        kinds.append("raw credentials")
    if _QUOTED_EMAIL_LEAK.search(text):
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
    """Distinct kinds of leak the broad detector finds in ``text`` ("IP address", "card number",
    "phone number", "long number", "credentials in a URL", "email address"), never the matched
    values. Fail-closed: any IP or email shape counts, valid or not, and any window of 10 to 15
    digits, but for a date next to other digits and a short list of one- and two-digit numbers."""
    names = {"raw IP": "IP address", "raw card": "card number", "raw phone": "phone number",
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
