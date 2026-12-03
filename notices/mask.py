"""Privacy helpers a seat runs over a dashboard snapshot before uploading it.

Stdlib only. ``find_ips`` and ``find_emails`` are also what the notice leak check reuses.
"""
import ipaddress
import json
import re

_EMAIL = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
_IPV4 = re.compile(r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\w.])")
_IPV6 = re.compile(r"(?<![\w:])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![\w:])")
_NUMBER = re.compile(r"\d+")


def _valid(candidate: str):
    try:
        return ipaddress.ip_address(candidate)
    except ValueError:
        return None


def find_ips(s: str) -> list:
    """Every IPv4 or IPv6 address in ``s``, in order; each candidate is validated."""
    hits = [(m.start(), m.group()) for rx in (_IPV4, _IPV6) for m in rx.finditer(s)
            if _valid(m.group()) is not None]
    return [text for _, text in sorted(hits)]


def find_emails(s: str) -> list:
    """Every email address in ``s``, in order. Already-masked ones (``p***@``) do not match."""
    return _EMAIL.findall(s)


def mask_email(s: str) -> str:
    """``pat@acme.example`` -> ``p***@acme.example``."""
    return _EMAIL.sub(lambda m: m.group()[0] + "***" + m.group()[m.group().index("@"):], s)


def _mask_one_ip(m) -> str:
    addr = _valid(m.group())
    if addr is None:
        return m.group()
    if addr.version == 4:
        return ".".join(m.group().split(".")[:2]) + ".x.x"
    return ":".join(p.lstrip("0") or "0" for p in addr.exploded.split(":")[:2]) + ":x::"


def mask_ip(s: str) -> str:
    """IPv4 keeps two octets (``203.0.x.x``); IPv6 keeps two hextets (``2001:db8:x::``)."""
    return _IPV6.sub(_mask_one_ip, _IPV4.sub(_mask_one_ip, s))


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


def _walk(obj, path):
    if isinstance(obj, str):
        yield path, obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield from _walk(v, "%s.%s" % (path, k) if path else str(k))
    elif isinstance(obj, (list, tuple)):
        for i, v in enumerate(obj):
            yield from _walk(v, "%s[%d]" % (path, i))


def check_snapshot(obj, max_bytes: int = 256000) -> list:
    """Problems with a snapshot, as strings naming the path and kind, never the value."""
    problems = []
    for path, text in _walk(obj, ""):
        if find_ips(text):
            problems.append("%s: raw IP" % path)
        if find_emails(text):
            problems.append("%s: raw email" % path)
    size = len(json.dumps(obj).encode())
    if size > max_bytes:
        problems.append("snapshot is %d bytes, over the %d limit" % (size, max_bytes))
    return problems
