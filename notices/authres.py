"""Inbound DKIM/DMARC alignment from RFC 8601 ``Authentication-Results`` headers.

An agent uses ``check_alignment`` to decide whether a mail really comes from the address in its
From header. Only headers stamped by a receiving server you trust (its authserv-id is in
``trusted_authserv_ids``) count; any other ``Authentication-Results`` header may have been
inserted by the sender. Callers pass header values as strings, TOP FIRST (in the order they
appear in the message): no MIME parsing.

A sender can also forge a header carrying a trusted authserv-id, and not every MTA strips those.
So only the first ``trusted_count`` headers in the list are considered (default 1, the one header
your MTA stamps on top), and each of them must carry a trusted authserv-id or the result is not
ok. Everything below them is ignored, even if it claims a trusted id. A deployment whose MTA adds
more than one Authentication-Results header sets ``trusted_count`` to match.

A header whose quotes or comments are unbalanced is garbage and never contributes a pass.

Rule (fail closed): the mail is ok only when, across the considered headers,
  * at least one ``dkim=pass`` is aligned with the From domain (``header.d``, or the domain of
    ``header.i``, equals it; with ``relaxed=True`` a subdomain of it also qualifies), and
  * at least one ``dmarc=pass`` carries ``header.from`` equal to the From domain, and
  * no trusted ``dmarc`` result for that domain says anything but pass.
A trusted ``dkim=fail`` (or an unaligned pass) beside an aligned pass does not veto it: a mail
can carry several signatures. Unknown, malformed, missing or ambiguous input is not ok, with a
plain reason; nothing here raises.
"""
from dataclasses import dataclass, field
from email.utils import getaddresses

NO_TRUSTED = "no Authentication-Results from a trusted server"
_DOMAIN_PROPS = ("header.d", "header.i", "header.from")


@dataclass
class AuthCheck:
    ok: bool
    domain: str = ""
    reasons: list = field(default_factory=list)


def _strip_comments(s):
    """Drop RFC 5322 comments (nested parentheses), leaving quoted strings intact.

    Raises ValueError if a quote or comment is left open (or a ')' is stray): such a header is
    garbage, and ``parse`` turns that into ``("", [])``."""
    out, depth, quoted, i = [], 0, False, 0
    while i < len(s):
        c = s[i]
        if c == "\\" and i + 1 < len(s):
            if depth == 0:
                out.append(s[i:i + 2])
            i += 2
            continue
        if quoted:
            out.append(c)
            if c == '"':
                quoted = False
        elif c == '"' and depth == 0:
            quoted = True
            out.append(c)
        elif c == "(":
            depth += 1
        elif c == ")":
            if not depth:
                raise ValueError("stray ')'")
            depth -= 1
        elif depth == 0:
            out.append(c)
        i += 1
    if quoted or depth:
        raise ValueError("unbalanced quote or comment")
    return "".join(out)


def _split(s, sep):
    """Split on ``sep`` outside quoted strings; ``sep=None`` splits on whitespace."""
    # Same quoted-string rule as _strip_comments: a backslash escapes the next character.
    parts, cur, quoted, i = [], [], False, 0
    while i < len(s):
        c = s[i]
        if c == "\\" and i + 1 < len(s):
            cur.append(s[i:i + 2])
            i += 2
            continue
        if c == '"':
            quoted = not quoted
        if not quoted and ((c.isspace() and sep is None) or c == sep):
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(c)
        i += 1
    parts.append("".join(cur))
    return [p.strip() for p in parts if p.strip()]


def _unquote(v):
    if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
        v = v[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    return v


def parse(value):
    """Return ``(authserv_id, results)`` for one header value; ``("", [])`` on garbage.

    ``results`` is a list of ``{"method", "result", "props": {key: value}}``. Method, result and
    property keys are lowercased, as are the values of ``header.d``, ``header.i`` and
    ``header.from``. A version number after the authserv-id is ignored.
    """
    try:
        if not isinstance(value, str):
            return "", []
        segments = _split(_strip_comments(value), ";")
        if not segments:
            return "", []
        head = segments[0].split()
        authserv = head[0].lower() if head else ""
        results = []
        for seg in segments[1:]:
            tokens = _split(seg, None)
            if not tokens or "=" not in tokens[0]:
                continue  # "none" or junk
            method, _, result = tokens[0].partition("=")
            method = method.split("/")[0].strip().lower()
            result = _unquote(result.strip()).lower()
            if not method or not result:
                continue
            props = {}
            for tok in tokens[1:]:
                key, eq, val = tok.partition("=")
                if not eq:
                    continue
                key = key.strip().lower()
                val = _unquote(val.strip())
                if key in _DOMAIN_PROPS:
                    val = val.lower()
                props[key] = val
            results.append({"method": method, "result": result, "props": props})
        return authserv, results
    except Exception:
        return "", []


def _from_domain(from_header):
    if not isinstance(from_header, str):
        return "", "From header is missing or not text"
    try:
        addrs = [a for _, a in getaddresses([from_header]) if a]
    except Exception:
        return "", "From header could not be parsed"
    if not addrs:
        return "", "From header has no address"
    if len(addrs) > 1:
        return "", "From header has several addresses"
    local, at, domain = addrs[0].rpartition("@")
    domain = domain.strip().strip(".").lower()
    if not at or not local or not domain:
        return "", "From address has no domain"
    return domain, ""


def _signing_domain(props):
    d = props.get("header.d")
    if d:
        return d.strip(".")
    i = props.get("header.i")
    if i:
        return i.rpartition("@")[2].strip(".")
    return ""


def check_alignment(from_header, authres_headers, trusted_authserv_ids, relaxed=False,
                    trusted_count=1):
    """Decide whether the mail is authenticated as coming from the From header's domain.

    ``authres_headers`` must be top-first; only the first ``trusted_count`` are considered and
    each must carry a trusted authserv-id (see the module docstring).
    """
    domain, problem = _from_domain(from_header)
    if problem:
        return AuthCheck(False, "", [problem])
    if (isinstance(trusted_count, bool) or not isinstance(trusted_count, int)
            or trusted_count < 1):
        return AuthCheck(False, domain, ["trusted_count must be a positive integer"])
    if not isinstance(authres_headers, (list, tuple)):
        return AuthCheck(False, domain, [NO_TRUSTED])
    try:
        trusted = {t.strip().lower() for t in trusted_authserv_ids if isinstance(t, str) and t.strip()}
    except TypeError:
        return AuthCheck(False, domain, [NO_TRUSTED])

    results = []
    window = list(authres_headers[:trusted_count])
    if not window:
        return AuthCheck(False, domain, [NO_TRUSTED])
    for n, h in enumerate(window):
        authserv, res = parse(h)
        if not authserv or authserv not in trusted:
            if n == 0:
                return AuthCheck(False, domain, [NO_TRUSTED])
            return AuthCheck(False, domain, [
                "Authentication-Results header %d is not from a trusted server" % (n + 1)])
        results.extend(res)

    reasons = []
    dkim_ok = False
    seen_dkim_pass = False
    for r in results:
        if r["method"] != "dkim" or r["result"] != "pass":
            continue
        seen_dkim_pass = True
        d = _signing_domain(r["props"])
        if not d:
            reasons.append("dkim=pass has no header.d= or header.i= to align")
        elif d == domain or (relaxed and d.endswith("." + domain)):
            dkim_ok = True
        else:
            reasons.append("dkim=pass signed with d=%s, not aligned with %s" % (d, domain))
    if not dkim_ok:
        if not seen_dkim_pass:
            reasons.append("no trusted dkim=pass")
        return AuthCheck(False, domain, reasons)

    dmarc = [r for r in results if r["method"] == "dmarc" and r["props"].get("header.from") == domain]
    if not any(r["result"] == "pass" for r in dmarc):
        return AuthCheck(False, domain, ["no trusted dmarc=pass for %s" % domain])
    if any(r["result"] != "pass" for r in dmarc):
        return AuthCheck(False, domain, ["conflicting trusted dmarc results for %s" % domain])
    return AuthCheck(True, domain, [])
