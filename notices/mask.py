"""Privacy helpers a seat runs over a dashboard snapshot before uploading it.

Stdlib only. ``find_ips`` and ``find_emails`` are also what the notice leak check reuses.
"""
import ipaddress
import json
import re

_NOT_ADDR = r'\s@"<>(),;:'
_EMAIL = re.compile(
    r'(?<![^%s])[^%s*]+@(?:[^%s.]+\.)+[^%s.]+' % ((_NOT_ADDR,) * 4))
# The lookbehind and lookahead keep a version string such as 10.0.1.2.3 from reading as an IP.
_IPV4 = re.compile(r"(?<!\w)(?<!\d\.)\d{1,3}(?:\.\d{1,3}){3}(?!\.?\d)(?![A-Za-z_])")
_IPV4_BROAD = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")
_V6_RUN = re.compile(r"[0-9A-Fa-f:.]+")
_V6_MAX_RUN = 200
_NUMBER = re.compile(r"\d+")


def _valid(candidate: str):
    try:
        return ipaddress.ip_address(candidate)
    except ValueError:
        return None


def _ipv6_spans(s: str) -> list:
    """(start, end, address) for each valid IPv6 address, found inside runs of hex, colon and dot."""
    spans = []
    for run in _V6_RUN.finditer(s):
        text, base = run.group(), run.start()
        if ":" not in text or len(text) > _V6_MAX_RUN:
            continue
        i = 0
        while i < len(text):
            found = None
            if text[i] != ":" or text.startswith("::", i):
                for j in range(len(text), i + 1, -1):
                    cand = text[i:j]
                    if ":" in cand and any(c not in ":." for c in cand):
                        addr = _valid(cand)
                        if addr is not None and addr.version == 6:
                            found = (base + i, base + j, addr)
                            break
            if found:
                spans.append(found)
                i = found[1] - base
            else:
                i += 1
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
    return _EMAIL.findall(s)


def mask_email(s: str) -> str:
    """``pat@acme.example`` -> ``p***@acme.example``."""
    return _EMAIL.sub(lambda m: m.group()[0] + "***" + m.group()[m.group().index("@"):], s)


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


def mask_text(s: str) -> str:
    """Emails, then IPs, then long numbers (the order matters: IPs and emails hold digits)."""
    return mask_numbers(mask_ip(mask_email(s)))


def cut_device_name(s: str) -> str:
    """Keep the device tag, drop a trailing `` - owner description``."""
    return s.split(" - ", 1)[0]


def snapshot_meta(generated_at: str, sources: list) -> dict:
    return {"schema": 1, "generated_at": generated_at, "sources": list(sources)}


def _leaks(text: str) -> list:
    """Kinds of leak in ``text``. Deliberately broader than the maskers so they share no blind spot:
    any IPv4-shaped substring, any valid IPv6, any token shaped like an unmasked email."""
    kinds = []
    if _IPV4_BROAD.search(text) or _ipv6_spans(text):
        kinds.append("raw IP")
    for tok in text.split():
        local, at, rest = tok.partition("@")
        dot = rest.find(".")
        if at and local and 0 < dot < len(rest) - 1 and not local.endswith("***"):
            kinds.append("raw email")
            break
    return kinds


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
