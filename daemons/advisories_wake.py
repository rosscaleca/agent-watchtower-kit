#!/usr/bin/env python3
"""Watchtower advisories daemon — new and newly exploited vulnerabilities, matched per profile.

Every other source watches the client's own work. This one watches the world for the client's
STACK: a vulnerability that is newly published, or newly known to be exploited, in something a
profile declares it runs. One daemon serves every profile; a profile with no ``advisories`` block
gets nothing.

Four public, read-only feeds, each fetched ONCE per cycle however many profiles read it:

  kev    CISA's Known Exploited Vulnerabilities catalog (one JSON document). A cveID that was not in
         the catalog at the last look is NEWLY EXPLOITED. Matched by ``vendors`` (glob on
         vendorProject or product), by ``keywords`` (a whole word in vendorProject or product), and,
         for a profile with ``ecosystems``, by the packages GitHub lists for the same CVE.
  ghsa   GitHub's reviewed advisories, per ecosystem, through ``gh api`` (the credential stays inside
         gh, as for the github daemon). An advisory is NEW when it was published or reviewed at or
         after the slice's floor: reviewed advisories are what carry package data, and an advisory
         first published unreviewed becomes matchable the moment GitHub reviews it.
  nvd    NVD's CVE API 2.0, only for a profile with ``keywords``. A keyword matches the vendor or
         product of a CPE NVD marks vulnerable, once it has analysed the CVE (``via=cpe``; a platform
         the product runs on is not a match), else a whole word of its description (``via=text``:
         NVD's backlog leaves most new CVEs without CPE data for days or weeks).
  epss   FIRST's exploit-probability score for every CVE about to be announced. Enrichment only: a
         failure is a ``degraded sub=epss`` line and the score falls back to the one GitHub embeds in
         the advisory, else ``?``. It never holds a line back, except that ``epss_min`` cannot lift a
         below-``min_severity`` item without a score.

A ghsa or nvd match below ``min_severity`` that KEV (exploited) or EPSS (``epss_min``) could still lift,
in a cycle where that feed did not answer, is neither announced nor dropped: its slice keeps its
floor, and the next cycle re-reads from where the match was found (``resume``; for GHSA from the page it
was on, by GitHub's cursor; for an NVD window read in parts, within that part), until the feed answers
and the match is judged. An unknown is never let through: a line is a same-day alert to a client.

Per profile config::

    "advisories": {
      "vendors":    ["Microsoft", "Apple", "Zoom"],                 # KEV only
      "ecosystems": {"composer": ["laravel/framework", "symfony/*"],
                     "maven":    ["org.springframework*", "org.apache.logging.log4j:*"]},
      "keywords":   ["php", "openjdk", "tomcat"],                   # NVD, and KEV vendor/product
      "min_severity": "high",       # ghsa/nvd lines below this are dropped (default "low")
      "kev_alert": true,            # announce KEV matches (default true; never severity-filtered)
      "epss_min": 0.1               # a below-min_severity item at or above this is announced anyway
    }

and, optionally, top-level (one daemon, one NVD key)::

    "advisories": {"nvd_api_key": "PASTE-KEY-HERE"}

The NVD key is read into a request header in-process only, never printed, logged or put in a URL.

A bare string where a list is meant is a list of one. A block that names a vendor, ecosystem or keyword
but none of them valid matches nothing: the daemon says so once per start (``error: advisories: …``)
and keeps the profile's state file fresh, since the watchdog counts that block as configured.

Cadence: the feeds are read hourly (POLL_SECS, plus up to JITTER_SECS so a fleet of hosts does not
arrive on the hour together). A cycle with a hole is retried sooner, after RETRY_SECS doubling back up
to the hourly cadence. The loop itself ticks every TICK_SECS and touches each profile's state file, so
the watchdog, which reads that file's mtime against ``stale_minutes`` (default 10), sees a live
daemon between hourly reads. ``since`` in the file is the last completed feed cycle, so ``just status``
shows how old the last read is.

First look, per slice: a fresh install, a newly added ecosystem or keyword, or a profile turning
``kev_alert`` on (or back on: the look is forgotten while it is off), SEEDS silently: the KEV catalog
as it stands is remembered, and a GHSA or NVD slice starts its window at that moment. Nothing that
existed before it is announced. After that each slice re-reads its last OVERLAP every cycle (the seen
memory absorbs the repeat), so an advisory indexed late is still caught. A GHSA or NVD read cut short
by its page cap keeps its floor and resumes where it stopped next cycle (``resume`` in the slice, and
for GHSA GitHub's own cursor, ``after``), so a burst delays, never drops: GitHub's pages follow its
cursor, so not even a burst of advisories updated in one second is skipped. Dedupe is per profile, in
``seen`` (``_seen``): ``kev:<cve>`` for every catalog entry, ``ghsa:<id>`` and ``cve:<cve>`` for what
was announced. An NVD match on a CVE a KEV or GHSA line already announced is not announced again; a
KEV line and a GHSA line for one CVE are both told (each says something the other does not:
exploited, and which package).

Advisory text is attacker-influenced (a package author, a CVE description). It reaches a line only
after whitespace is collapsed, control and format characters are dropped and it is capped; ids are
checked against their formats. Nothing fetched goes into a shell, and the only fetched values on a
command line are a checked CVE id and a checked GitHub cursor, urlencoded inside gh's one path argument.

Event lines::

  type=advisory src=kev id=CVE-… vendor="…" product="…" exploited=yes ransomware=known|unknown
      added=YYYY-MM-DD epss=0.94 match=vendor|keyword|package [ecosystem=… pkg=…] | <name> ts=…
  type=advisory src=ghsa id=GHSA-… cve=CVE-…|- ecosystem=maven pkg=group:artifact[,…] severity=critical
      exploited=yes|no|? epss=0.02 | <summary> ts=…
  type=advisory src=nvd id=CVE-… keyword="php" via=cpe|text severity=high exploited=no epss=0.01
      | <description> ts=…
  error: advisories: nothing in the block can be matched — <why> ts=…   (once per daemon start)
"""
import fnmatch
import json
import os
import random
import re
import shutil
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import date, datetime, timedelta, timezone

import _build  # sibling module; the daemons dir is sys.path[0] when run as a script
import _degraded  # a cycle that completes with a hole in it must say so
import _fields  # text from outside loses its terminal controls before it reaches an event line
import _seen  # the ordered, per-kind dedup memory the polling daemons share

#: What bytes this process is running, logged on start and saved with the state.
BUILD = _build.describe(__file__)

CONFIG_PATH = os.path.expanduser("~/.config/watchtower/config.json")
STATE_DIR = os.path.expanduser("~/.local/state/watchtower/advisories")
LOG_DIR = os.path.expanduser("~/Library/Logs/watchtower")

#: How often the feeds are read. Advisories are not minute-grade news, and NVD without a key asks
#: for one request every six seconds; hourly is plenty.
POLL_SECS = 3600
#: Up to this much is added to every wait, so hosts that started together do not stay together.
JITTER_SECS = 300
#: A cycle with a hole is retried after this, doubling per consecutive holey cycle, back up to
#: POLL_SECS. So a hole that persists is told as `error: sub-fetch …` after about 70 minutes.
RETRY_SECS = 600
#: The loop's own tick: between feed reads it only touches the state files. Inside the watchdog's
#: default `stale_minutes` (10), as for the stalled daemon.
TICK_SECS = 300
#: How often a long cycle (NVD's six-second gaps) touches the state files while it runs.
BEAT_SECS = 60
#: Each GHSA and NVD window re-reads this much before its floor's last move, for indexing lag.
OVERLAP = timedelta(hours=2)
#: An unseen KEV entry added this many days or more before the last complete look is adopted
#: silently: positive evidence it predates the look, so a partly lost or evicted memory cannot replay
#: the catalog. With the memory intact it never applies (every entry already listed is remembered),
#: so it is wide: a US-date `dateAdded` against a UTC clock, and an entry CISA backdates by days.
KEV_GRACE_DAYS = 7

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
USER_AGENT = "agent-watchtower-advisories/1"
HTTP_TIMEOUT_SECS = 60
#: The KEV catalog is about 2 MB; anything this large is not one of these feeds.
HTTP_MAX_BYTES = 32 * 1024 * 1024

GH_TIMEOUT_SECS = 45
GHSA_PER_PAGE = 100
#: Pages per ecosystem per cycle, each after the last by GitHub's own cursor (`after=`, from the
#: `Link` header), so a burst of advisories updated in one second is paged through like any other. A
#: full last page is not a hole: the slice keeps its floor and stores where the read stopped (`resume`,
#: the read's start, and `after`, the cursor), and the next cycle carries on from there, so a bulk
#: re-touch delays, never drops.
GHSA_MAX_PAGES = 10
#: GitHub's cursor: base64 of its own keyset (`cursor:v2:` and the last advisory's sort key and id).
#: It reaches gh's command line, urlencoded inside the one path argument, only once it matches this.
GH_CURSOR = re.compile(r"^[A-Za-z0-9+/_-]{1,512}={0,2}\Z")    # \Z: not even a trailing newline
#: KEV entries looked up on GitHub by CVE per cycle (for a profile's `ecosystems`). The rest wait,
#: unremembered, for the next cycle. Answers are kept in memory for XREF_TTL_SECS.
XREF_MAX_PER_CYCLE = 25
XREF_TTL_SECS = 6 * 3600

NVD_PER_PAGE = 200
#: Pages per keyword per cycle. As for GHSA, a read cut short here is not a hole: NVD answers in
#: publication order, so the next cycle resumes at the last CVE read (`resume` in the slice), with
#: the same floor. A cut read that is not in that order is a hole, and its window is read in parts
#: instead (`until` in the slice: the end of the part being read): a cut part halves, and a part read
#: whole is followed by one twice as wide, so the read catches up even while new CVEs keep arriving.
#: Parts sustain roughly a quarter to a half of a read's NVD_PER_PAGE * NVD_MAX_PAGES a cycle (a
#: doubled part is often cut and read again): some 250 to 500 CVEs per keyword an hour.
NVD_MAX_PAGES = 5
#: NVD refuses a publication window longer than 120 days.
NVD_MAX_RANGE = timedelta(days=119)
#: NVD's own guidance without a key is one request every six seconds (5 per rolling 30 s).
NVD_GAP_SECS = 6.0
NVD_GAP_KEYED_SECS = 1.0
#: CVEs per EPSS request (one URL holds them all, comma-separated).
EPSS_BATCH = 100

#: A summary or description is cut to this; the session reads the advisory itself.
SUMMARY_CAP = 120
TOKEN_CAP = 100
KEYWORD_CAP = 64

PLACEHOLDERS = (None, "", "PASTE-KEY-HERE")

#: GitHub's advisory ecosystems: the `ecosystem` values its API takes.
ECOSYSTEMS = ("actions", "composer", "erlang", "go", "maven", "npm", "nuget", "other", "pip",
              "pub", "rubygems", "rust", "swift")
SEVERITY_RANK = {"low": 1, "medium": 2, "moderate": 2, "high": 3, "critical": 4}

#: The dedup memory. `kev` holds the whole catalog (1,810 entries at 2026-11-30, growing a few
#: hundred a year), touched every cycle; `ghsa` and `cve` hold what was announced, and need only
#: outlive the OVERLAP they can be returned in. Generous: per profile, a few lines a day.
SEEN_CAPS = {"kev": 8000, "ghsa": 2000, "cve": 4000}

#: The keys that make a block name something to match.
MATCHERS = ("vendors", "ecosystems", "keywords")

os.environ["PATH"] = ":".join([
    os.path.expanduser("/etc/profiles/per-user/%s/bin" % os.environ.get("USER", "")),
    "/opt/homebrew/bin", "/usr/local/bin", os.environ.get("PATH", "")])
GH = shutil.which("gh")

#: A clock for the NVD gap and the beat, by this name so a test that replaces `time` does not move it.
_monotonic = time.monotonic


def note(line):
    try:
        print(line, flush=True)
    except UnicodeEncodeError:
        # As github_wake does: a line the stream cannot encode (a lone surrogate, or
        # non-ASCII on a stream that is not UTF-8) is printed as its ascii(), which every stream can take.
        print(ascii(line), flush=True)


def now_ts():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def emit(profile, line):
    os.makedirs(LOG_DIR, exist_ok=True)
    # errors="replace", as every daemon here does, so a lone surrogate in a field (JSON can carry
    # one) is written as "?" instead of raising and losing the line.
    with open(os.path.join(LOG_DIR, "%s-advisories.log" % profile), "a", errors="replace") as fh:
        fh.write("%s ts=%s\n" % (line, now_ts()))


def _pause(secs):
    """The NVD gap. A name of its own so the tests can skip it."""
    time.sleep(secs)


# --------------------------------------------------------------------------
# untrusted text -> one field of one line
# --------------------------------------------------------------------------

_UNSAFE_TOKEN = re.compile(r"[^A-Za-z0-9._:/@+~-]")
CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,8}$")
GHSA_ID = re.compile(r"^GHSA(?:-[0-9a-z]{4}){3}$")


def text(s, cap=SUMMARY_CAP):
    """Free text (a summary, a description, a vulnerability name) as the tail of one line.

    A number is spelled and any other non-string is empty; a lone surrogate becomes ``?``; every
    run of whitespace, line and paragraph separators included, is one space; control and format
    characters (ESC, the C1 controls, the bidi marks, zero-width spaces) are dropped
    (:func:`_fields.unshown_dropped`); then it is capped. So it can neither end the line nor redraw it.
    """
    if not isinstance(s, str):
        s = str(s) if isinstance(s, (int, float)) and not isinstance(s, bool) else ""
    s = s.encode("utf-8", "replace").decode("utf-8")
    s = _fields.unshown_dropped(re.sub(r"\s+", " ", s)).strip()
    return (s[: cap - 1] + "…") if len(s) > cap else s


def token(s, cap=TOKEN_CAP):
    """A value written bare (a package name, a date): only ``[A-Za-z0-9._:/@+~-]`` survive, so it
    cannot hold a space, a quote, ``=`` or ``|``; ``?`` when nothing is left."""
    s = _UNSAFE_TOKEN.sub("", s if isinstance(s, str) else "")
    if len(s) > cap:
        s = s[: cap - 1] + "…"
    return s or "?"


def quoted(s):
    """A name written in double quotes (a vendor, a product, a keyword): :func:`_fields.who_field`."""
    return '"%s"' % _fields.who_field(s if isinstance(s, str) else "")


def cve_id(raw):
    s = raw.strip().upper() if isinstance(raw, str) else ""
    return s if CVE_ID.match(s) else None


def ghsa_id(raw):
    if not isinstance(raw, str):
        return None
    s = raw.strip()
    s = "GHSA" + s[4:].lower() if s[:4].upper() == "GHSA" else s
    return s if GHSA_ID.match(s) else None


def epss_text(score):
    """``0.94``, ``0.003``, ``0``; ``?`` when there is no score."""
    if score is None:
        return "?"
    return ("%.3f" % score).rstrip("0").rstrip(".") or "0"


def _score(raw):
    """An EPSS value (a string from FIRST, a number from GitHub) as a float in [0, 1], else None."""
    if isinstance(raw, bool):
        return None
    try:
        value = float(raw)
    except (TypeError, ValueError):
        return None
    return value if 0.0 <= value <= 1.0 else None


def iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def nvd_time(dt):
    """NVD's spelling: no zone means UTC."""
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000")


def describe(e):
    """A failure as a short detail. Never a URL or a header, so never a credential."""
    if isinstance(e, urllib.error.HTTPError):
        return "HTTP %d" % e.code
    if isinstance(e, urllib.error.URLError):
        return "unreachable: %s" % text(str(e.reason), 120)
    if isinstance(e, subprocess.TimeoutExpired):
        return "timed out"
    return text("%s: %s" % (type(e).__name__, e), 160)


# --------------------------------------------------------------------------
# the profile's declared stack
# --------------------------------------------------------------------------

class Rules(object):
    """What one profile's ``advisories`` block asks for, validated."""

    def __init__(self, vendors, ecosystems, keywords, min_rank, kev_alert, epss_min):
        self.vendors = vendors          # lower-case globs
        self.ecosystems = ecosystems    # {ecosystem: [normalised globs]}
        self.keywords = keywords        # as written (NVD is asked with them)
        self.min_rank = min_rank
        self.kev_alert = kev_alert
        self.epss_min = epss_min


def _norm_pkg(eco, name):
    name = name.strip().lower()
    if eco == "pip":
        name = re.sub(r"[-_.]+", "-", name)       # PEP 503: Foo_Bar and foo.bar are foo-bar
    return name


def _listed(cfg, key, problems):
    """``cfg[key]`` as a list. A bare string is a list of one, as an ecosystem's globs already are
    (iterated, ``"php"`` would be the keywords ``p`` and ``h``); anything else that is not a list is a
    problem, and nothing."""
    raw = cfg.get(key)
    if not raw:
        return []
    if isinstance(raw, str):
        return [raw]
    if isinstance(raw, list):
        return raw
    problems.append("%s ignored: not a list" % key)
    return []


def rules_of(cfg):
    """``(Rules or None, problems)``. None when there is nothing to match: no block, or one with no
    vendor, ecosystem or keyword left after validation. Each problem is a sentence for the daemon log;
    a bad entry is skipped, the rest still works."""
    problems = []
    if not isinstance(cfg, dict):
        return None, problems
    vendors = []
    for v in _listed(cfg, "vendors", problems):
        if isinstance(v, str) and v.strip():
            vendors.append(v.strip().lower())
        else:
            problems.append("vendor %r ignored: not a non-empty string" % (v,))
    ecosystems = {}
    raw_ecos = cfg.get("ecosystems") or {}
    if not isinstance(raw_ecos, dict):
        problems.append("ecosystems ignored: not an object of ecosystem -> package globs")
        raw_ecos = {}
    for eco, pats in raw_ecos.items():
        e = str(eco).strip().lower()
        if e not in ECOSYSTEMS:
            problems.append("ecosystem %r ignored: not one of %s" % (eco, ", ".join(ECOSYSTEMS)))
            continue
        good = [_norm_pkg(e, p) for p in (pats if isinstance(pats, list) else [pats])
                if isinstance(p, str) and p.strip()]
        if good:
            ecosystems[e] = good
        else:
            problems.append("ecosystem %r ignored: no package globs" % (eco,))
    keywords = []
    for k in _listed(cfg, "keywords", problems):
        if (isinstance(k, str) and k.strip() and len(k.strip()) <= KEYWORD_CAP
                and re.search(r"[A-Za-z0-9]", k)):
            if k.strip().lower() not in [x.lower() for x in keywords]:
                keywords.append(k.strip())
        else:
            problems.append("keyword %r ignored: not a word of at most %d characters" % (k, KEYWORD_CAP))
    raw_sev = cfg.get("min_severity", "low")
    min_rank = SEVERITY_RANK.get(str(raw_sev).strip().lower())
    if min_rank is None:
        problems.append("min_severity %r is not one of low, medium, high, critical: low is used" % (raw_sev,))
        min_rank = 1
    epss_min = None
    if cfg.get("epss_min") is not None:
        epss_min = _score(cfg.get("epss_min"))
        if epss_min is None:
            problems.append("epss_min %r ignored: not a number from 0 to 1" % (cfg.get("epss_min"),))
    if not (vendors or ecosystems or keywords):
        return None, problems
    return Rules(vendors, ecosystems, keywords, min_rank, cfg.get("kev_alert", True) is not False,
                 epss_min), problems


def names_a_matcher(cfg):
    """Does the block name a vendor, ecosystem or keyword, valid or not? The watchdog's own test for a
    configured profile (``SOURCES["advisories"]`` there), so the two agree on which profiles keep a
    state file: one that names only invalid matchers is idle here, not unconfigured."""
    return isinstance(cfg, dict) and any(cfg.get(k) for k in MATCHERS)


def _word(needle, hay):
    """``needle`` as a whole word of ``hay``, case-insensitive: ``php`` is in ``PHP 8.3`` and
    ``php-fpm``, not in ``phpMyAdmin`` or the identifier ``php_swoole_onReceive``."""
    return re.search(r"(?<![a-z0-9_])%s(?![a-z0-9_])" % re.escape(needle.lower()),
                     hay.lower()) is not None


def kev_match(rules, entry):
    """``"vendor"``, ``"keyword"`` or None for one KEV entry."""
    vendor = entry.get("vendorProject") if isinstance(entry.get("vendorProject"), str) else ""
    product = entry.get("product") if isinstance(entry.get("product"), str) else ""
    for pat in rules.vendors:
        if fnmatch.fnmatchcase(vendor.strip().lower(), pat) or fnmatch.fnmatchcase(product.strip().lower(), pat):
            return "vendor"
    for kw in rules.keywords:
        if _word(kw, vendor + " " + product):
            return "keyword"
    return None


def package_matches(rules, vulns):
    """``[(ecosystem, name)]`` of an advisory's affected packages that the profile's globs name."""
    out = []
    for vuln in vulns if isinstance(vulns, list) else []:
        pkg = vuln.get("package") if isinstance(vuln, dict) else None
        if not isinstance(pkg, dict):
            continue
        eco = str(pkg.get("ecosystem") or "").strip().lower()
        name = pkg.get("name")
        if eco not in rules.ecosystems or not isinstance(name, str):
            continue
        norm = _norm_pkg(eco, name)
        if any(fnmatch.fnmatchcase(norm, pat) for pat in rules.ecosystems[eco]) and (eco, name) not in out:
            out.append((eco, name))
    return out


def _cpes(cve):
    """``[(vendor, product)]`` of the CPEs an NVD CVE's configurations mark ``vulnerable``. A
    platform the vulnerable product runs on (``vulnerable: false``: Windows, Linux, Android under a
    third-party app) is context, not the product, so ``windows`` does not match that app."""
    out = []
    for conf in cve.get("configurations") or []:
        for node in (conf.get("nodes") or []) if isinstance(conf, dict) else []:
            for match in (node.get("cpeMatch") or []) if isinstance(node, dict) else []:
                if not isinstance(match, dict) or match.get("vulnerable") is not True:
                    continue
                criteria = match.get("criteria")
                parts = criteria.split(":") if isinstance(criteria, str) else []
                if len(parts) > 4:
                    out.append((parts[3], parts[4]))
    return out


def _description(cve):
    for d in cve.get("descriptions") or []:
        if isinstance(d, dict) and d.get("lang") == "en":
            return d.get("value") if isinstance(d.get("value"), str) else ""
    return ""


def nvd_match(keyword, cve):
    """``"cpe"``, ``"text"`` or None. CPE data, when NVD has analysed the CVE, is authoritative:
    a keyword found only in the description of a CVE whose CPEs name something else does not match
    (an IntelliJ bug that mentions Tomcat is not a Tomcat bug)."""
    cpes = _cpes(cve)
    if cpes:
        for vendor, product in cpes:
            if _word(keyword, ("%s %s" % (vendor, product)).replace("_", " ")):
                return "cpe"
        return None
    return "text" if _word(keyword, _description(cve)) else None


def ghsa_severity(adv):
    s = str(adv.get("severity") or "").strip().lower()
    s = "medium" if s == "moderate" else s
    return s if s in SEVERITY_RANK else "unknown"


def nvd_severity(cve):
    """The newest CVSS version's base severity, NVD's own (Primary) before a CNA's; else unknown."""
    metrics = cve.get("metrics") if isinstance(cve.get("metrics"), dict) else {}
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = [m for m in metrics.get(key) or [] if isinstance(m, dict)]
        entries.sort(key=lambda m: 0 if m.get("type") == "Primary" else 1)
        for m in entries:
            sev = (m.get("cvssData") or {}).get("baseSeverity") or m.get("baseSeverity")
            if isinstance(sev, str) and sev.strip().lower() in SEVERITY_RANK:
                s = sev.strip().lower()
                return "medium" if s == "moderate" else s
    return "unknown"


def passes(rules, severity, score, exploited):
    """Is a ghsa or nvd match worth a line? An exploited CVE always is. An unknown severity is
    (a missing score must not hide a match). Otherwise ``min_severity``, or ``epss_min`` when the
    score is known."""
    if exploited:
        return True
    rank = SEVERITY_RANK.get(severity)
    if rank is None or rank >= rules.min_rank:
        return True
    return rules.epss_min is not None and score is not None and score >= rules.epss_min


# --------------------------------------------------------------------------
# the feeds: fetched once per cycle, whatever the number of profiles
# --------------------------------------------------------------------------

def http_get_json(url, headers=None):
    """One GET of a public JSON feed. ``headers`` carries the NVD key, when there is one, and is
    never printed. It is sent to ``url``'s host only: urllib copies a request's ordinary headers onto
    a redirect, to whatever host and scheme the 3xx names, and an unredirected header stays behind."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    for name, value in (headers or {}).items():
        req.add_unredirected_header(name, value)
    with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT_SECS) as resp:
        body = resp.read(HTTP_MAX_BYTES + 1)
    if len(body) > HTTP_MAX_BYTES:
        raise ValueError("answer larger than %d bytes" % HTTP_MAX_BYTES)
    return json.loads(body.decode("utf-8"))


def gh_api(path, paged=False):
    """One ``gh api`` GET. An argv list, never a shell, and every value in ``path`` was urlencoded
    by the caller from a validated ecosystem, a timestamp this daemon wrote, a checked CVE id or a
    checked GitHub cursor (:data:`GH_CURSOR`); an error names the path without its query.

    ``paged``: ``(answer, cursor)``, where ``cursor`` is the ``after=`` of the next page GitHub's
    ``Link`` header names (None when there is none). gh prints the headers with ``--include`` and
    they are read here, in-process.

    A failure raises a RuntimeError whose ``status`` is the HTTP status gh reported
    (:func:`gh_status`), or None (a timeout raises TimeoutExpired, which has none)."""
    if not GH:
        raise RuntimeError("gh not found on PATH")
    argv = [GH, "api"] + (["--include"] if paged else []) + ["-H", "Accept: application/vnd.github+json", path]
    r = subprocess.run(argv, capture_output=True, text=True, timeout=GH_TIMEOUT_SECS)
    if r.returncode != 0:
        err = RuntimeError("gh api %s failed: %s" % (path.split("?")[0], text(r.stderr, 160)))
        err.status = gh_status(r.stderr)
        raise err
    if not paged:
        return json.loads(r.stdout)
    head, body = _split_included(r.stdout)
    return json.loads(body), next_cursor(head)


def gh_status(stderr):
    """The HTTP status in gh's error output. gh appends it to the message (``Not Found (HTTP 404)``),
    so the last ``(HTTP nnn)`` is it, whatever the message quotes; failing that, the status a line
    starts with (``HTTP 502: Bad Gateway (…)``); else None."""
    s = stderr or ""
    tail = re.findall(r"\(HTTP (\d{3})\)", s)
    if tail:
        return int(tail[-1])
    head = re.search(r"^HTTP (\d{3})\b", s, re.MULTILINE)
    return int(head.group(1)) if head else None


#: One parameter of a Link header's link-value (RFC 8288): `; name`, `; name=token` or
#: `; name="quoted string"`. A quoted value is read whole, so what it quotes is never a parameter.
_LINK_PARAM = re.compile(r'\s*;\s*([!#$%&\'*+.^_`|~0-9A-Za-z-]+)\s*(?:=\s*(?:"((?:[^"\\]|\\.)*)"|([^;,\s]*)))?')


def _links(value):
    """``(url, rel)`` for each link-value of a Link header. ``rel`` is the first ``rel`` parameter's
    value, as RFC 8288 counts it (a later ``rel`` is ignored), or None."""
    i = 0
    while True:
        i = value.find("<", i)
        j = value.find(">", i + 1) if i >= 0 else -1
        if i < 0 or j < 0:
            return
        url, i, rel = value[i + 1:j], j + 1, None
        while True:
            m = _LINK_PARAM.match(value, i)
            if m is None:
                break
            i = m.end()
            if rel is None and m.group(1).lower() == "rel":
                rel = m.group(2) if m.group(2) is not None else (m.group(3) or "")
        yield url, rel


def _split_included(out):
    """gh's ``--include`` output as ``(headers, body)``: the status line, the headers, a blank line,
    then the body as without it."""
    m = re.search(r"\r?\n\r?\n", out)
    if not out.startswith("HTTP/") or m is None:
        raise ValueError("gh api --include printed no header block")
    return out[:m.start()], out[m.end():]


def next_cursor(head):
    """The ``after=`` cursor of the ``rel="next"`` link in a header block, or None when there is no
    next page. ``rel`` may be any of a link's parameters and may list several relations
    (``rel="next last"``); only a link's first ``rel`` counts, and nothing inside a quoted value is
    a parameter (:func:`_links`). A next page whose cursor is missing or is not one
    (:data:`GH_CURSOR`) raises: the read cannot go on, and that is a hole, not the end."""
    for line in head.splitlines()[1:]:
        name, _, value = line.partition(":")
        if name.strip().lower() != "link":
            continue
        for url, rel in _links(value):
            if "next" not in (rel or "").lower().split():
                continue
            for pair in urllib.parse.urlsplit(url).query.split("&"):
                key, _, raw = pair.partition("=")
                if key == "after":
                    cursor = urllib.parse.unquote(raw)
                    if GH_CURSOR.match(cursor):
                        return cursor
            raise ValueError("GitHub named a next page without a readable cursor")
    return None


def ghsa_path(eco, since, after=None, per_page=None):
    return "/advisories?" + urllib.parse.urlencode([
        ("type", "reviewed"), ("ecosystem", eco), ("updated", ">=" + since),
        ("sort", "updated"), ("direction", "asc"), ("per_page", per_page or GHSA_PER_PAGE)]
        + ([("after", after)] if after else []))


def xref_path(cve):
    return "/advisories?" + urllib.parse.urlencode([("type", "reviewed"), ("cve_id", cve),
                                                    ("per_page", GHSA_PER_PAGE)])


def nvd_url(keyword, start, end, index):
    return NVD_URL + "?" + urllib.parse.urlencode([
        ("keywordSearch", keyword), ("pubStartDate", start), ("pubEndDate", end),
        ("resultsPerPage", NVD_PER_PAGE), ("startIndex", index)])


def epss_url(cves):
    """One batch. ``limit`` is the batch's own size: FIRST answers a page of 100 rows unless asked,
    so a batch larger than that would come back cut short, its rest read as "no score yet"."""
    return EPSS_URL + "?" + urllib.parse.urlencode([("cve", ",".join(cves)), ("limit", len(cves))])


#: 4xx statuses that are about the caller, not the request: credentials (401), rate limits (403 and
#: 429; GitHub sends its rate limit as 403, and a 403 that is a permission refusal is about the caller
#: too) and a timeout (408). Any other 4xx refuses the request, and with it the cursor it carried.
NOT_A_REFUSAL = (401, 403, 408, 429)


def refuses_cursor(e):
    """Did GitHub refuse the request itself (a 4xx other than :data:`NOT_A_REFUSAL`)? A network
    error, a 5xx, a timeout or a rate limit says nothing about a cursor the request carried."""
    status = getattr(e, "status", None)
    return isinstance(status, int) and 400 <= status < 500 and status not in NOT_A_REFUSAL


class GhsaRead(object):
    """One ecosystem's GitHub read. ``items`` in GitHub's order; ``complete``; when it is not, where
    the next read starts (``since``, and ``after``, GitHub's cursor for that ``since``, when there is
    one); and ``page_of``, for each advisory, ``(page number, the cursor its page was asked with)``,
    so a match that has to wait can hold the walk at its own page."""

    def __init__(self, items, complete, since=None, after=None, page_of=None):
        self.items, self.complete = items, complete
        self.since, self.after = since, after
        self.page_of = page_of or {}


class Feeds(object):
    """The cycle's reads, memoised: two profiles that ask the same question in one cycle cost one
    request, and a question that failed is not asked twice in that cycle (the failure is handed to
    every profile that asks, so each records its own hole). ``now`` is the cycle's start, shared by
    every profile, so their windows and so their questions coincide."""

    def __init__(self, now, nvd_key=None, beat=None, xref_cache=None):
        self.now = now
        self.nvd_key = nvd_key if nvd_key not in PLACEHOLDERS else None
        self.beat = beat
        self.xref_cache = {} if xref_cache is None else xref_cache
        self.xref_budget = XREF_MAX_PER_CYCLE
        self._memo = {}
        self._epss = {}
        self._nvd_last = None
        self._nvd_blocked = None
        self._last_beat = _monotonic()

    def _after(self):
        """After every request: a long cycle keeps the state files fresh for the watchdog."""
        if self.beat is None or _monotonic() - self._last_beat < BEAT_SECS:
            return
        self._last_beat = _monotonic()
        try:
            self.beat()
        except Exception:
            pass

    def _once(self, key, fetch):
        if key in self._memo:
            ok, value = self._memo[key]
            if ok:
                return value
            raise value
        try:
            value = fetch()
        except Exception as e:
            self._memo[key] = (False, e)
            raise
        self._memo[key] = (True, value)
        return value

    def kev(self):
        """``{cveID: entry}`` for the whole catalog."""
        def fetch():
            doc = http_get_json(KEV_URL)
            self._after()
            vulns = doc.get("vulnerabilities") if isinstance(doc, dict) else None
            if not isinstance(vulns, list):
                raise ValueError("the KEV catalog has no vulnerabilities list")
            catalog = {}
            for entry in vulns:
                cve = cve_id(entry.get("cveID")) if isinstance(entry, dict) else None
                if cve:
                    catalog[cve] = entry
            return catalog
        return self._once(("kev",), fetch)

    def ghsa(self, eco, since, after=None):
        """A :class:`GhsaRead` of the reviewed advisories in ``eco`` updated at or after ``since``,
        oldest update first, from ``after`` (GitHub's cursor, when an earlier read stopped there),
        each page after the last by the cursor GitHub names for it, up to GHSA_MAX_PAGES.

        The cursor is GitHub's own keyset (the advisory's sort key and id), so the read never skips:
        any number of advisories updated in one second are paged through like any others. A failure
        of the first request, when it carried ``after`` and GitHub refused it (:func:`refuses_cursor`),
        is marked ``cursor_refused``; any other failure says nothing about the cursor."""
        def fetch():
            items, ids, cursor, page_of = [], set(), after, {}
            for n in range(GHSA_MAX_PAGES):
                try:
                    page, nxt = gh_api(ghsa_path(eco, since, cursor), paged=True)
                except Exception as e:
                    if n == 0 and after is not None and refuses_cursor(e):
                        e.cursor_refused = True
                    raise
                self._after()
                if not isinstance(page, list):
                    raise ValueError("the advisories answer is not a list")
                for adv in page:
                    gid = adv.get("ghsa_id") if isinstance(adv, dict) else None
                    if isinstance(gid, str) and gid not in ids:
                        ids.add(gid)
                        items.append(adv)
                        page_of[gid] = (n, cursor)
                # GitHub's Link header says whether there is more, not the page's length: a short
                # page it names a next page for is followed. An empty one ends the read, whatever.
                if not page or (nxt is None and len(page) < GHSA_PER_PAGE):
                    return GhsaRead(items, True, page_of=page_of)
                if nxt is None and GHSA_PER_PAGE > 1:
                    # A full page and no next page named: either it is exactly the read's last page,
                    # or the Link header did not come through. Asked again one advisory smaller, the
                    # same page leaves one over, so a header that works names a next page: then the
                    # read goes on by that cursor (and ends on the short page after it).
                    probe, nxt = gh_api(ghsa_path(eco, since, cursor, GHSA_PER_PAGE - 1), paged=True)
                    self._after()
                    if not isinstance(probe, list):
                        raise ValueError("the advisories answer is not a list")
                if nxt is None:
                    # Still no next page: the header is not coming through. Not taken as the end: the
                    # next cycle reads on, by time, from the second of the last advisory read (so
                    # nothing after it can be missed). Inside one second there is no later time to
                    # read on from: that is a hole, and the slice holds, rather than step past what
                    # may be more of that second.
                    last = _seen.parse_ts(page[-1].get("updated_at") if isinstance(page[-1], dict) else None)
                    if last is None:
                        raise ValueError("a full page with no next page and no updated_at")
                    if last <= _seen.parse_ts(since):
                        raise ValueError("a full page of advisories updated at %s and no next page named" % iso(last))
                    return GhsaRead(items, False, since=iso(last), page_of=page_of)
                if not GH_CURSOR.match(nxt):
                    raise ValueError("GitHub named a next page without a readable cursor")
                cursor = nxt
            return GhsaRead(items, False, since=since, after=cursor, page_of=page_of)
        return self._once(("ghsa", eco, since, after), fetch)

    def ghsa_by_cve(self, cve):
        """The ``vulnerabilities`` GitHub lists for ``cve`` (reviewed advisories), or None when this
        cycle's lookup budget is spent. Kept XREF_TTL_SECS: GitHub may review it later."""
        now = self.now.timestamp()
        hit = self.xref_cache.get(cve)
        if hit is not None and now - hit[0] < XREF_TTL_SECS:
            return hit[1]
        if self.xref_budget <= 0:
            return None
        self.xref_budget -= 1
        page = gh_api(xref_path(cve))
        self._after()
        if not isinstance(page, list):
            raise ValueError("the advisories answer is not a list")
        vulns = []
        for adv in page:
            if isinstance(adv, dict) and not adv.get("withdrawn_at") and isinstance(adv.get("vulnerabilities"), list):
                vulns.extend(adv["vulnerabilities"])
        if len(self.xref_cache) > 1000:
            for key in [k for k, (at, _) in self.xref_cache.items() if now - at >= XREF_TTL_SECS]:
                del self.xref_cache[key]
        self.xref_cache[cve] = (now, vulns)
        return vulns

    def nvd(self, keyword, start, end):
        """``(cves, complete, resume)``: NVD's CVEs for ``keyword`` published in [start, end], in
        NVD's order (publication time, oldest first), up to NVD_MAX_PAGES. ``resume`` is where an
        incomplete read stopped: the last CVE's publication time, or None when the CVEs read were not
        in publication order (so no time is safe to resume from). A refusal that means "too fast"
        (403, 429, 503) stops NVD for the rest of the cycle."""
        def fetch():
            if self._nvd_blocked is not None:
                raise RuntimeError("not asked: NVD refused this cycle (%s)" % self._nvd_blocked)
            out, index = [], 0
            headers = {"apiKey": self.nvd_key} if self.nvd_key else None
            for _ in range(NVD_MAX_PAGES):
                gap = NVD_GAP_KEYED_SECS if self.nvd_key else NVD_GAP_SECS
                if self._nvd_last is not None:
                    wait = gap - (_monotonic() - self._nvd_last)
                    if wait > 0:
                        _pause(wait)
                try:
                    doc = http_get_json(nvd_url(keyword, start, end, index), headers=headers)
                except urllib.error.HTTPError as e:
                    if e.code in (403, 429, 503):
                        self._nvd_blocked = "HTTP %d" % e.code
                    raise
                finally:
                    self._nvd_last = _monotonic()
                    self._after()
                vulns = doc.get("vulnerabilities") if isinstance(doc, dict) else None
                total = doc.get("totalResults") if isinstance(doc, dict) else None
                if not isinstance(vulns, list) or not isinstance(total, int):
                    raise ValueError("the NVD answer has no vulnerabilities list")
                out.extend(v["cve"] for v in vulns if isinstance(v, dict) and isinstance(v.get("cve"), dict))
                index += len(vulns)
                if not vulns or index >= total:
                    return out, True, None
            stamps = [_seen.parse_ts(c.get("published")) for c in out]
            if not stamps or None in stamps or stamps != sorted(stamps):
                return out, False, None
            return out, False, stamps[-1]
        return self._once(("nvd", keyword.lower(), start, end), fetch)

    def epss(self, cves):
        """``{cve: score or None}``. Raises on a failed batch; :meth:`epss_known` then has the rest."""
        want = sorted(set(c for c in cves if c not in self._epss))
        for i in range(0, len(want), EPSS_BATCH):
            batch = want[i:i + EPSS_BATCH]

            def fetch(batch=batch):
                doc = http_get_json(epss_url(batch))
                self._after()
                if not isinstance(doc, dict) or str(doc.get("status", "")).upper() != "OK" \
                        or not isinstance(doc.get("data"), list):
                    raise ValueError("the EPSS answer is not OK")
                return doc["data"]
            data = self._once(("epss",) + tuple(batch), fetch)
            for cve in batch:
                self._epss[cve] = None          # FIRST has no score yet for a CVE this new
            for row in data:
                cve = cve_id(row.get("cve")) if isinstance(row, dict) else None
                if cve in self._epss:
                    self._epss[cve] = _score(row.get("epss"))
        return self.epss_known(cves)

    def epss_known(self, cves):
        return dict((c, self._epss.get(c)) for c in cves)

    def epss_answered(self, cve):
        """Did FIRST answer for ``cve`` this cycle? A None score it answered is "no score yet"; one
        from a batch that failed is unknown."""
        return cve in self._epss


# --------------------------------------------------------------------------
# one profile's cycle
# --------------------------------------------------------------------------

class Candidate(object):
    """A match waiting for its EPSS score and the severity gate. ``head`` is a function of the
    score's text and the exploited flag, so no fetched text is ever used as a template. ``where`` is
    the slice a ghsa or nvd match was read in and ``at`` its place in that read (GitHub's
    ``updated_at``, NVD's ``published``), so a match the gate cannot judge can hold its slice there.
    ``page`` (GHSA) is ``(page number, the cursor that page was asked with)`` in that read."""

    def __init__(self, src, ident, cve, head, title, severity=None, fallback=None,
                 dedupe=(), record=(), where=None, at=None, page=None):
        self.src, self.ident, self.cve = src, ident, cve
        self.head, self.title = head, title
        self.severity, self.fallback = severity, fallback
        self.dedupe, self.record = tuple(dedupe), tuple(record)
        self.where, self.at, self.page = where, at, page

    def line(self, score, exploited):
        return self.head(epss_text(score), exploited) + " | " + text(self.title)


def _pkg_fields(pkgs):
    ecos = []
    for eco, _ in pkgs:
        if eco not in ecos:
            ecos.append(eco)
    names = ",".join(token(name) for _, name in pkgs[:3]) + (",+%d" % (len(pkgs) - 3) if len(pkgs) > 3 else "")
    return "ecosystem=%s pkg=%s" % (",".join(ecos), names)


def kev_candidate(cve, entry, how, pkgs):
    added = entry.get("dateAdded")
    ransom = entry.get("knownRansomwareCampaignUse")
    before = "type=advisory src=kev id=%s vendor=%s product=%s exploited=yes ransomware=%s added=%s" % (
        cve, quoted(entry.get("vendorProject")), quoted(entry.get("product")),
        token(ransom.strip().lower() if isinstance(ransom, str) else ""),
        token(added[:10] if isinstance(added, str) else ""))
    after = "match=%s%s" % (how, (" " + _pkg_fields(pkgs)) if pkgs else "")
    # Recorded as cve:<id> too, so an NVD match on the same CVE adds no second line: it says nothing
    # the KEV line does not. A GHSA line still follows (it dedupes on ghsa:<id>): it names the package.
    return Candidate("kev", cve, cve, lambda epss, exploited: "%s epss=%s %s" % (before, epss, after),
                     entry.get("vulnerabilityName"), dedupe=["kev:" + cve], record=["kev:" + cve, "cve:" + cve])


def ghsa_candidate(gid, adv, pkgs, where=None, page=None):
    cve = cve_id(adv.get("cve_id"))
    severity = ghsa_severity(adv)
    embedded = adv.get("epss") if isinstance(adv.get("epss"), dict) else {}
    before = "type=advisory src=ghsa id=%s cve=%s %s severity=%s" % (gid, cve or "-", _pkg_fields(pkgs), severity)
    record = ["ghsa:" + gid] + (["cve:" + cve] if cve else [])
    return Candidate("ghsa", gid, cve,
                     lambda epss, exploited: "%s exploited=%s epss=%s" % (before, exploited, epss),
                     adv.get("summary"), severity=severity, fallback=_score(embedded.get("percentage")),
                     dedupe=["ghsa:" + gid], record=record,
                     where=where, at=_seen.parse_ts(adv.get("updated_at")), page=page)


def nvd_candidate(cid, cve, keyword, via, where=None):
    severity = nvd_severity(cve)
    before = "type=advisory src=nvd id=%s keyword=%s via=%s severity=%s" % (cid, quoted(keyword), via, severity)
    return Candidate("nvd", cid, cid,
                     lambda epss, exploited: "%s exploited=%s epss=%s" % (before, exploited, epss),
                     _description(cve), severity=severity, dedupe=["cve:" + cid], record=["cve:" + cid],
                     where=where, at=_seen.parse_ts(cve.get("published")))


def _waits_on(rules, cand, score, catalog, feeds, holes):
    """The feeds that failed this cycle and could still lift ``cand`` over the severity bar it just
    failed: ``kev`` (unread, so "exploited" is unknown) for a match with a CVE, and ``epss`` when
    ``epss_min`` could lift it, it has no score at all (neither FIRST's nor GitHub's embedded one)
    and FIRST did not answer for its CVE. Empty: the match was judged, and dropping it is the gate."""
    waits = []
    if cand.cve and catalog is None:
        waits.append("kev")
    if (cand.cve and score is None and rules.epss_min is not None and "epss" in holes.failures
            and not feeds.epss_answered(cand.cve)):
        waits.append("epss")
    return waits


def _kev_older(entry, floor):
    """Positive evidence only: the entry's ``dateAdded`` parses and is before ``floor``."""
    added = entry.get("dateAdded")
    try:
        return date.fromisoformat(added[:10]) < floor
    except (TypeError, ValueError):
        return False


def _is_new(adv, floor):
    """Published or reviewed at or after ``floor``. An advisory with neither time readable cannot be
    proven old, so it counts as new: a duplicate wake costs a turn, a swallowed one the event."""
    stamps = [t for t in (_seen.parse_ts(adv.get("published_at")),
                          _seen.parse_ts(adv.get("github_reviewed_at"))) if t is not None]
    return not stamps or max(stamps) >= floor


def poll_profile(profile, cfg, state, feeds=None, now=None):
    """One feed cycle for one profile: match, enrich, gate, emit, then move the windows. Returns the
    cycle's holes (``_degraded.Cycle``) so ``main()`` can retry a holey cycle sooner."""
    rules, _ = rules_of(cfg)
    holes = _degraded.Cycle()
    if rules is None:
        return holes
    if feeds is None:
        feeds = Feeds(now or datetime.now(timezone.utc))
    now = now or feeds.now
    now_iso = iso(now)
    seen = _seen.ordered_seen(state)
    cands, settle, advance = [], [], {}
    reads = {}      # (feed, slice) -> (its floor as saved, this cycle's query start)

    # ---- KEV: the catalog, newly exploited --------------------------------------------------
    catalog = None
    try:
        catalog = feeds.kev()
    except Exception as e:
        holes.record("kev", describe(e))
        note("[%s] note: kev not fetched — %s" % (profile, describe(e)))
    if catalog is not None and rules.kev_alert:
        adopted = deferred = 0
        if state.get("kev_read") is None:
            for cve in catalog:
                seen.setdefault("kev:" + cve, None)
            note("[%s] kev: first look — %d catalog entries remembered, none announced" % (profile, len(catalog)))
        else:
            floor = date.fromisoformat(state["kev_read"]) - timedelta(days=KEV_GRACE_DAYS)
            for cve in sorted(catalog):
                key = "kev:" + cve
                if key in seen:
                    _seen.touch_seen(seen, key)
                    continue
                entry = catalog[cve]
                if _kev_older(entry, floor):
                    settle.append(key)
                    adopted += 1
                    continue
                how, pkgs = kev_match(rules, entry), []
                if how is None and rules.ecosystems:
                    try:
                        vulns = feeds.ghsa_by_cve(cve)
                    except Exception as e:
                        holes.record("ghsa-xref", "%s: %s" % (cve, describe(e)))
                        note("[%s] note: ghsa-xref %s not fetched — %s" % (profile, cve, describe(e)))
                        continue                      # unremembered: asked again next cycle
                    if vulns is None:
                        deferred += 1
                        continue
                    pkgs = package_matches(rules, vulns)
                    how = "package" if pkgs else None
                if how is None:
                    settle.append(key)
                    continue
                cands.append(kev_candidate(cve, entry, how, pkgs))
            if adopted:
                note("[%s] kev: %d unremembered entries added before %s adopted silently"
                     % (profile, adopted, floor.isoformat()))
            if deferred:
                note("[%s] kev: %d entries wait for a GitHub lookup next cycle (budget %d)"
                     % (profile, deferred, XREF_MAX_PER_CYCLE))
        # The look is not complete while an entry still waits for its package match, so the
        # adoption floor holds: an entry kept waiting by a long GitHub outage is judged on its
        # match when GitHub answers, never adopted for having waited.
        if not deferred and "ghsa-xref" not in holes.failures:
            advance["kev_read"] = now.date().isoformat()
    elif not rules.kev_alert:
        # Off: nothing is told, so the look is forgotten. Kept, it would make turning KEV back on
        # tell every entry added while it was off (all newer than kev_read - KEV_GRACE_DAYS); gone,
        # that turn seeds silently, as a first look does.
        advance["kev_read"] = None

    # ---- GHSA: reviewed advisories per ecosystem ---------------------------------------------
    slices = state.setdefault("ghsa", {})
    for eco in sorted(set(slices) - set(rules.ecosystems)):
        del slices[eco]                    # a removed ecosystem, re-added later, seeds afresh
    taken = set()
    for eco in sorted(rules.ecosystems):
        sl = slices.get(eco)
        if sl is None:
            advance[("ghsa", eco)] = {"from": now_iso}
            note("[%s] ghsa %s: first look — announcing what is published or reviewed from %s"
                 % (profile, eco, now_iso))
            continue
        floor = _seen.parse_ts(sl["from"])
        since = sl.get("resume") or sl["from"]
        try:
            read = feeds.ghsa(eco, since, sl.get("after"))
        except Exception as e:
            holes.record("ghsa", "%s: %s" % (eco, describe(e)))
            note("[%s] note: ghsa %s not fetched — %s" % (profile, eco, describe(e)))
            if sl.get("after") and getattr(e, "cursor_refused", False):
                # GitHub refused the stored cursor itself: it must not pin the slice, so the next
                # cycle re-reads from the read's start, by time (seen absorbs the repeat). Any other
                # failure (network, 5xx, timeout, a rate limit) keeps the walk where it is.
                advance[("ghsa", eco)] = dict((k, v) for k, v in sl.items() if k != "after")
            continue
        reads[("ghsa", eco)] = {"from": sl["from"], "start": _seen.parse_ts(since)}
        for adv in read.items:
            gid = ghsa_id(adv.get("ghsa_id"))
            if gid is None:
                note("[%s] ghsa %s: an advisory with an unreadable id skipped: %s"
                     % (profile, eco, text(adv.get("ghsa_id"), 40)))
                continue
            if gid in taken or adv.get("withdrawn_at") or not _is_new(adv, floor):
                continue
            key = "ghsa:" + gid
            if key in seen:
                _seen.touch_seen(seen, key)
                continue
            pkgs = package_matches(rules, adv.get("vulnerabilities"))
            if pkgs:
                taken.add(gid)
                cands.append(ghsa_candidate(gid, adv, pkgs, where=("ghsa", eco), page=read.page_of.get(gid)))
        if read.complete:
            advance[("ghsa", eco)] = {"from": iso(max(floor, now - OVERLAP))}
        elif read.after:
            advance[("ghsa", eco)] = {"from": sl["from"], "resume": read.since, "after": read.after}
            note("[%s] ghsa %s: more than %d advisories read since %s; the next cycle resumes at GitHub's cursor"
                 % (profile, eco, GHSA_PER_PAGE * GHSA_MAX_PAGES, since))
        else:
            advance[("ghsa", eco)] = {"from": sl["from"], "resume": read.since}
            note("[%s] ghsa %s: a full page and no next page named; the next cycle reads on from %s"
                 % (profile, eco, read.since))

    # ---- NVD: CVEs by keyword ----------------------------------------------------------------
    nslices = state.setdefault("nvd", {})
    words = dict((k.lower(), k) for k in rules.keywords)
    for low in sorted(set(nslices) - set(words)):
        del nslices[low]
    named = set()
    for low in sorted(words):
        keyword, sl = words[low], nslices.get(low)
        if sl is None:
            advance[("nvd", low)] = {"from": now_iso}
            note("[%s] nvd %r: first look — announcing CVEs published from %s" % (profile, keyword, now_iso))
            continue
        floor = _seen.parse_ts(sl["from"])
        begin = _seen.parse_ts(sl.get("resume") or sl["from"])
        start = max(begin, now - NVD_MAX_RANGE)
        until = _seen.parse_ts(sl.get("until"))         # set while a window is read in parts
        if until is not None and not start < until < now:
            until = None
        if start > begin:
            # A loss, not a delay (after downtime, or a hold, of more than 119 days): a hole.
            holes.record("nvd", "%s: the window from %s is past NVD's 120-day limit; CVEs published "
                                "before %s are not read" % (text(keyword, 40), iso(begin), iso(start)))
            note("[%s] nvd %r: the window is cut to NVD's 120-day limit; CVEs published before %s are not read"
                 % (profile, keyword, iso(start)))
        end = until or now
        try:
            found, complete, resume = feeds.nvd(keyword, nvd_time(start), nvd_time(end))
        except Exception as e:
            holes.record("nvd", "%s: %s" % (text(keyword, 40), describe(e)))
            note("[%s] note: nvd %r not fetched — %s" % (profile, keyword, describe(e)))
            continue
        reads[("nvd", low)] = {"from": sl["from"], "start": start, "until": until}
        for cve in found:
            cid = cve_id(cve.get("id"))
            if cid is None or cid in named or str(cve.get("vulnStatus") or "").lower() == "rejected":
                continue
            key = "cve:" + cid
            if key in seen:
                _seen.touch_seen(seen, key)
                continue
            via = nvd_match(keyword, cve)
            if via:
                named.add(cid)
                cands.append(nvd_candidate(cid, cve, keyword, via, where=("nvd", low)))
        if complete:
            if until is not None:
                # A part of a halved window is read whole: the next cycle reads on from its end, over
                # twice that part's width (a cut halves it again). Widening step by step, not at once
                # back to now, is what lets the read catch up while new CVEs keep arriving.
                nxt = {"from": sl["from"], "resume": iso(until)}
                wider = until + 2 * (until - start)
                if wider < now:
                    nxt["until"] = iso(wider)
                advance[("nvd", low)] = nxt
            else:
                advance[("nvd", low)] = {"from": iso(max(floor, now - OVERLAP))}
            continue
        # Cut short at NVD_MAX_PAGES: as GHSA does, keep the floor and resume where the read stopped,
        # so a burst (a broad keyword after downtime) delays, never drops.
        cap = NVD_PER_PAGE * NVD_MAX_PAGES
        nxt = {"from": sl["from"]}
        second = start.replace(microsecond=0)
        if resume is None and end - start >= timedelta(seconds=2):
            # Not in publication order, so no time is safe to resume from. Halve the window: the
            # next cycle reads the first half (`until`), then on from its end at twice the width
            # that read whole; a part still too big halves again, so the read always progresses.
            after = start
            nxt["until"] = iso(start + (end - start) // 2)
            holes.record("nvd", "%s: more than %d CVEs in the window, not in publication order; it is "
                                "read in halves, to %s first" % (text(keyword, 40), cap, nxt["until"]))
        elif resume is None or resume.replace(microsecond=0) <= second:
            # More than `cap` CVEs inside one second: step past it, and say so.
            after = second + timedelta(seconds=1)
            holes.record("nvd", "%s: more than %d CVEs published at %s; the rest of that second not read"
                         % (text(keyword, 40), cap, iso(second)))
        else:
            after = resume              # in order: on from here to now, a halved window's end or not
        if after > floor:
            nxt["resume"] = iso(after)
        advance[("nvd", low)] = nxt
        note("[%s] nvd %r: more than %d CVEs published since %s; the next cycle resumes at %s%s"
             % (profile, keyword, cap, iso(start), iso(after),
                (" to %s" % nxt["until"]) if "until" in nxt else ""))

    # ---- EPSS: enrichment only ---------------------------------------------------------------
    want = sorted(set(c.cve for c in cands if c.cve))
    scores = {}
    if want:
        try:
            scores = feeds.epss(want)
        except Exception as e:
            holes.record("epss", describe(e))
            note("[%s] note: epss not fetched — %s" % (profile, describe(e)))
            scores = feeds.epss_known(want)

    # ---- the lines, each recorded only once it is written ------------------------------------
    order = {"kev": 0, "ghsa": 1, "nvd": 2}
    held = {}       # (feed, slice) -> [(a match no failed feed may lift unjudged, what it waits on)]
    for cand in sorted(cands, key=lambda c: (order[c.src], c.ident)):
        if any(k in seen for k in cand.dedupe):
            continue                       # an NVD match on a CVE a KEV or GHSA line just announced
        score = scores.get(cand.cve) if cand.cve else None
        if score is None:
            score = cand.fallback
        if catalog is None:
            exploited = "?"
        else:
            exploited = "yes" if cand.cve in catalog else "no"
        if cand.src != "kev" and not passes(rules, cand.severity, score, exploited == "yes"):
            # Unremembered either way. Judged, it is dropped (within the overlap it is judged
            # again). Not judged, because a feed that could lift it failed, it holds its slice.
            waits = _waits_on(rules, cand, score, catalog, feeds, holes)
            if waits and cand.where in reads:
                held.setdefault(cand.where, []).append((cand, waits))
            continue
        emit(profile, cand.line(score, exploited))
        for key in cand.record:
            seen[key] = None
    for key in settle:
        seen[key] = None

    # ---- a slice with an unjudged match keeps its floor and re-reads from that match ---------
    # Moving the floor past it would lose it for good once the outage outlasts OVERLAP; `seen`
    # absorbs whatever else the longer re-read returns.
    for where, waiting in sorted(held.items(), key=lambda kv: kv[0]):
        info, planned = reads[where], advance[where]
        kept, start = info["from"], info["start"]
        point = _seen.parse_ts(planned.get("resume") or planned["from"])
        for cand, _ in waiting:
            point = min(point, cand.at or start)
        hold = {"from": kept}
        if point > _seen.parse_ts(kept):
            hold["resume"] = iso(point)
        if where[0] == "ghsa" and point == start:
            # The re-read starts where this read did: keep GitHub's walk, from the page of the first
            # match that waits (each page is asked again by the cursor it was asked with), rather
            # than walk again from the read's start, and stall there, for as long as the feed is down.
            pages = [cand.page for cand, _ in waiting]
            if None not in pages:
                first = min(pages, key=lambda p: p[0])
                if first[1]:
                    hold["resume"], hold["after"] = iso(point), first[1]
        elif where[0] == "nvd":
            # A window being read in parts keeps the narrowest end past the match, so the re-read
            # is a part of it, not the whole window again (which would only be cut and halved).
            ends = [e for e in (_seen.parse_ts(planned.get("until")), info["until"]) if e is not None and e > point]
            if ends:
                hold["until"] = iso(min(ends))
        advance[where] = hold
        note("[%s] %s %s: %d match(es) wait for %s, which did not answer; the window keeps %s and "
             "re-reads from %s" % (profile, where[0], where[1], len(waiting),
                                   "/".join(sorted(set(w for _, ws in waiting for w in ws))), kept,
                                   advance[where].get("resume") or kept))

    # ---- the windows move only after their lines are written ---------------------------------
    for key, value in advance.items():
        if key == "kev_read":
            state["kev_read"] = value
        else:
            state[key[0]][key[1]] = value
    state["seen"] = _seen.new_seen(_seen.prune_seen(seen, SEEN_CAPS))
    state["since"] = now_iso
    for emit_line, note_line in _degraded.reconcile(holes, state.setdefault("degraded", {}), now.timestamp()):
        if emit_line:  # a silenced repeat is daemon-log only
            emit(profile, emit_line)
        note("[%s] %s" % (profile, note_line))
    save_state(profile, state)
    return holes


# --------------------------------------------------------------------------
# state
# --------------------------------------------------------------------------

def state_path(profile):
    return os.path.join(STATE_DIR, "%s.json" % profile)


def _slices(raw):
    """Only well-formed slices survive a load; a bad one is dropped and so seeds afresh, silently."""
    out = {}
    for name, sl in (raw.items() if isinstance(raw, dict) else ()):
        if not isinstance(name, str) or not isinstance(sl, dict) or _seen.parse_ts(sl.get("from")) is None:
            continue
        entry = {"from": sl["from"]}
        if isinstance(sl.get("resume"), str) and _seen.parse_ts(sl["resume"]) is not None:
            entry["resume"] = sl["resume"]
            # GitHub's cursor belongs to the read that started at `resume`; without it, or not a
            # cursor, the read starts again from `resume`, by time.
            if isinstance(sl.get("after"), str) and GH_CURSOR.match(sl["after"]):
                entry["after"] = sl["after"]
        if isinstance(sl.get("until"), str) and _seen.parse_ts(sl["until"]) is not None:
            entry["until"] = sl["until"]                 # an NVD window being read in parts
        out[name] = entry
    return out


def _date_or_none(raw):
    try:
        return date.fromisoformat(raw).isoformat() if isinstance(raw, str) else None
    except ValueError:
        return None


def fresh_state():
    return {"since": None, "kev_read": None, "ghsa": {}, "nvd": {}, "seen": _seen.new_seen(), "degraded": {}}


def load_state(profile):
    try:
        with open(state_path(profile)) as fh:
            raw = json.load(fh)
        if not isinstance(raw, dict):
            raise ValueError("not an object")
    except Exception:
        return fresh_state()
    seen = raw.get("seen")
    seen = _seen.new_seen(s for s in seen if isinstance(s, str)) if isinstance(seen, list) else _seen.new_seen()
    kev_read = _date_or_none(raw.get("kev_read"))
    if kev_read is not None and not any(s.startswith("kev:") for s in seen):
        kev_read = None        # the catalog's memory is gone: look again silently, never replay it
    return {"since": raw.get("since") if isinstance(raw.get("since"), str) else None,
            "kev_read": kev_read, "ghsa": _slices(raw.get("ghsa")), "nvd": _slices(raw.get("nvd")),
            "seen": seen, "degraded": raw.get("degraded") if isinstance(raw.get("degraded"), dict) else {}}


def save_state(profile, state):
    os.makedirs(STATE_DIR, exist_ok=True)
    path = state_path(profile)
    tmp = path + ".tmp"
    with open(tmp, "w") as fh:
        json.dump({"since": state.get("since"), "kev_read": state.get("kev_read"),
                   "ghsa": state.get("ghsa", {}), "nvd": state.get("nvd", {}),
                   "seen": list(state.get("seen") or ()), "seen_v": _seen.SEEN_V,
                   "degraded": state.get("degraded", {}), "build": BUILD}, fh)
    os.replace(tmp, path)


def heartbeat(profile, state):
    """Between feed reads: touch the state file, which is what the watchdog reads. Its content (and
    so ``since``) is the last completed cycle's. No file yet: write one."""
    try:
        os.utime(state_path(profile), None)
    except OSError:
        save_state(profile, state)


def adopt_state(profile):
    """A profile's state as this process first loads it, written straight back.

    :func:`save_state` is the only writer of the ``build`` marker, and after a restart the first feed
    cycle can be an hour away while the heartbeat only touches the file. Until then the watchdog
    would compare the LAST process's marker with the bytes on disk and wake every profile with a
    false ``fleet_outdated`` (that a second restart cannot clear). :func:`load_state` normalises, so
    the write keeps everything the next cycle's save would keep."""
    state = load_state(profile)
    try:
        save_state(profile, state)
    except Exception as e:
        note("note: [%s] state not rewritten at load (%s): its build marker waits for the first cycle"
             % (profile, e))
    return state


# --------------------------------------------------------------------------
# the loop
# --------------------------------------------------------------------------

def jitter():
    return random.uniform(0, JITTER_SECS)


def next_delay(retries):
    """Seconds to the next feed cycle: hourly, or after ``retries`` consecutive holey or failed
    cycles RETRY_SECS doubling back up to hourly; plus jitter either way."""
    if retries <= 0:
        return POLL_SECS + jitter()
    return min(POLL_SECS, RETRY_SECS * 2 ** (retries - 1)) + jitter()


def first_due(states, profiles, now):
    """When the first cycle after a start is due: an hour after the oldest profile's last completed
    cycle (so a restart, or a crash loop, does not re-read the feeds), at once for one never polled."""
    due = []
    for profile in profiles:
        since = _seen.parse_ts(states[profile].get("since"))
        if since is None:
            return now
        due.append(since.timestamp() + POLL_SECS)
    return min(due) if due else now


def nvd_key(config):
    block = config.get("advisories") if isinstance(config.get("advisories"), dict) else {}
    key = block.get("nvd_api_key")
    return key if isinstance(key, str) and key not in PLACEHOLDERS else None


def main():
    note("advisories daemon starting build=%s" % _build.render(BUILD))
    if not GH:
        note("note: gh not found on PATH — a profile with \"ecosystems\" reports ghsa as degraded until it is")
    states, warned, attempted, xref_cache = {}, set(), set(), {}
    idle_states, told_unmatchable = {}, set()
    failures, retries, next_poll = 0, 0, None
    while True:
        try:
            with open(CONFIG_PATH) as fh:
                config = json.load(fh)
        except Exception as e:
            note("note: config unreadable (%s) — sleeping" % e)
            time.sleep(300)
            continue

        active, idle = {}, []
        for profile, pcfg in (config.get("profiles") or {}).items():
            cfg = pcfg.get("advisories") if isinstance(pcfg, dict) else None
            rules, problems = rules_of(cfg)
            for problem in problems:
                if (profile, problem) not in warned:
                    note("note: [%s] advisories: %s" % (profile, problem))
                    warned.add((profile, problem))
            if rules is None:
                if names_a_matcher(cfg):
                    # The watchdog counts this profile as configured (it names a vendor, ecosystem
                    # or keyword) but nothing it names is valid. Its state file is kept fresh, so
                    # the watchdog sees the live daemon that read the block, not "missing — no state
                    # file yet" every hour; and the session is told once what is wrong.
                    idle.append(profile)
                    if profile not in idle_states:
                        idle_states[profile] = adopt_state(profile)
                    if profile not in told_unmatchable:
                        try:
                            emit(profile, "error: advisories: nothing in the block can be matched — %s"
                                 % text("; ".join(problems), 300))
                            told_unmatchable.add(profile)
                        except Exception as e:
                            note("note: [%s] could not write to its log: %s" % (profile, e))
                continue
            told_unmatchable.discard(profile)
            idle_states.pop(profile, None)
            active[profile] = cfg
            if profile not in states:
                states[profile] = adopt_state(profile)
                note("[%s] %s" % (profile, "first run — seeding baseline" if not states[profile]["since"]
                                  else "resumed"))

        now = time.time()
        if next_poll is None:
            next_poll = first_due(states, active, now)
        unseeded = [p for p in active if p not in attempted and not states[p].get("since")]
        if active and (now >= next_poll or unseeded):
            def beat(names=tuple(active)):
                for name in names:
                    heartbeat(name, states[name])
            feeds = Feeds(datetime.now(timezone.utc), nvd_key=nvd_key(config), beat=beat,
                          xref_cache=xref_cache)
            failed, holey = None, False
            for profile, cfg in active.items():
                attempted.add(profile)
                try:
                    holey = bool(poll_profile(profile, cfg, states[profile], feeds)) or holey
                except Exception as e:
                    failed = "cycle failed for %s: %s" % (profile, e)
                    note("note: " + failed)
            if failed:
                failures += 1
                if failures == 3:
                    for p in active:
                        emit(p, "error: advisories polling failing repeatedly — last: %s" % text(failed, 400))
            else:
                if failures >= 3:
                    note("note: polling recovered after %d failures" % failures)
                failures = 0
            retries = retries + 1 if (failed or holey) else 0
            next_poll = time.time() + next_delay(retries)
        else:
            for profile in active:
                try:
                    heartbeat(profile, states[profile])
                except Exception as e:
                    note("note: [%s] heartbeat failed: %s" % (profile, e))
        for profile in idle:
            try:
                heartbeat(profile, idle_states[profile])
            except Exception as e:
                note("note: [%s] heartbeat failed: %s" % (profile, e))
        time.sleep(TICK_SECS)


if __name__ == "__main__":
    main()
