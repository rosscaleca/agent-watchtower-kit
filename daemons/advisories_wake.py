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
  nvd    NVD's CVE API 2.0, only for a profile with ``keywords``. A keyword matches a CVE's CPE vendor
         or product when NVD has analysed it (``via=cpe``), else a whole word of its description
         (``via=text``: NVD's backlog leaves most new CVEs without CPE data for days or weeks).
  epss   FIRST's exploit-probability score for every CVE about to be announced. Enrichment only: a
         failure is a ``degraded sub=epss`` line and the score falls back to the one GitHub embeds in
         the advisory, else ``?``. It never holds a line back, except that ``epss_min`` cannot lift a
         below-``min_severity`` item without a score.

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

Cadence: the feeds are read hourly (POLL_SECS, plus up to JITTER_SECS so a fleet of hosts does not
arrive on the hour together). A cycle with a hole is retried sooner, after RETRY_SECS doubling back up
to the hourly cadence. The loop itself ticks every TICK_SECS and touches each profile's state file, so
the watchdog, which reads that file's mtime against ``stale_minutes`` (default 10), sees a live
daemon between hourly reads. ``since`` in the file is the last completed feed cycle, so ``just status``
shows how old the last read is.

First look, per slice: a fresh install, a newly added ecosystem or keyword, or a profile turning
``kev_alert`` on, SEEDS silently: the KEV catalog as it stands is remembered, and a GHSA or NVD slice
starts its window at that moment. Nothing that existed before it is announced. After that each slice
re-reads its last OVERLAP every cycle (the seen memory absorbs the repeat), so an advisory indexed late
is still caught. Dedupe is per profile, in ``seen`` (``_seen``): ``kev:<cve>`` for every catalog entry,
``ghsa:<id>`` and ``cve:<cve>`` for what was announced. An NVD match on a CVE a GHSA line already
announced is not announced again.

Advisory text is attacker-influenced (a package author, a CVE description). It reaches a line only
after whitespace is collapsed, control and format characters are dropped and it is capped; ids are
checked against their formats; nothing fetched is ever put on a command line or into a shell.

Event lines::

  type=advisory src=kev id=CVE-… vendor="…" product="…" exploited=yes ransomware=known|unknown
      added=YYYY-MM-DD epss=0.94 match=vendor|keyword|package [ecosystem=… pkg=…] | <name> ts=…
  type=advisory src=ghsa id=GHSA-… cve=CVE-…|- ecosystem=maven pkg=group:artifact[,…] severity=critical
      exploited=yes|no|? epss=0.02 | <summary> ts=…
  type=advisory src=nvd id=CVE-… keyword="php" via=cpe|text severity=high exploited=no epss=0.01
      | <description> ts=…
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
#: Pages per ecosystem per cycle. A full last page is not a hole: the next cycle resumes where this
#: one stopped (`resume` in the slice), with the same floor, so a bulk re-touch delays, never drops.
GHSA_MAX_PAGES = 10
#: KEV entries looked up on GitHub by CVE per cycle (for a profile's `ecosystems`). The rest wait,
#: unremembered, for the next cycle. Answers are kept in memory for XREF_TTL_SECS.
XREF_MAX_PER_CYCLE = 25
XREF_TTL_SECS = 6 * 3600

NVD_PER_PAGE = 200
NVD_MAX_PAGES = 5
#: NVD refuses a publication window longer than 120 days.
NVD_MAX_RANGE = timedelta(days=119)
#: NVD's own guidance without a key is one request every six seconds (5 per rolling 30 s).
NVD_GAP_SECS = 6.0
NVD_GAP_KEYED_SECS = 1.0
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


def rules_of(cfg):
    """``(Rules or None, problems)``. None when there is nothing to match: no block, or one with no
    vendor, ecosystem or keyword left after validation. Each problem is a sentence for the daemon log;
    a bad entry is skipped, the rest still works."""
    problems = []
    if not isinstance(cfg, dict):
        return None, problems
    vendors = []
    for v in cfg.get("vendors") or []:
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
    for k in cfg.get("keywords") or []:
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
    """``[(vendor, product)]`` from an NVD CVE's configurations."""
    out = []
    for conf in cve.get("configurations") or []:
        for node in (conf.get("nodes") or []) if isinstance(conf, dict) else []:
            for match in (node.get("cpeMatch") or []) if isinstance(node, dict) else []:
                criteria = match.get("criteria") if isinstance(match, dict) else None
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
    never printed."""
    hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    hdrs.update(headers or {})
    req = urllib.request.Request(url, headers=hdrs)
    with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT_SECS) as resp:
        body = resp.read(HTTP_MAX_BYTES + 1)
    if len(body) > HTTP_MAX_BYTES:
        raise ValueError("answer larger than %d bytes" % HTTP_MAX_BYTES)
    return json.loads(body.decode("utf-8"))


def gh_api(path):
    """One ``gh api`` GET. An argv list, never a shell, and every value in ``path`` was urlencoded
    by the caller from a validated ecosystem, a timestamp this daemon wrote or a checked CVE id."""
    if not GH:
        raise RuntimeError("gh not found on PATH")
    r = subprocess.run([GH, "api", "-H", "Accept: application/vnd.github+json", path],
                       capture_output=True, text=True, timeout=GH_TIMEOUT_SECS)
    if r.returncode != 0:
        raise RuntimeError("gh api %s failed: %s" % (path.split("?")[0], text(r.stderr, 160)))
    return json.loads(r.stdout)


def ghsa_path(eco, since):
    return "/advisories?" + urllib.parse.urlencode([
        ("type", "reviewed"), ("ecosystem", eco), ("updated", ">=" + since),
        ("sort", "updated"), ("direction", "asc"), ("per_page", GHSA_PER_PAGE)])


def xref_path(cve):
    return "/advisories?" + urllib.parse.urlencode([("type", "reviewed"), ("cve_id", cve),
                                                    ("per_page", GHSA_PER_PAGE)])


def nvd_url(keyword, start, end, index):
    return NVD_URL + "?" + urllib.parse.urlencode([
        ("keywordSearch", keyword), ("pubStartDate", start), ("pubEndDate", end),
        ("resultsPerPage", NVD_PER_PAGE), ("startIndex", index)])


def epss_url(cves):
    return EPSS_URL + "?" + urllib.parse.urlencode([("cve", ",".join(cves))])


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

    def ghsa(self, eco, since):
        """``(advisories, complete, resume)``: reviewed advisories in ``eco`` updated at or after
        ``since``, oldest update first, paged by keyset on ``updated_at`` up to GHSA_MAX_PAGES.
        ``resume`` is where an incomplete read stopped."""
        def fetch():
            items, ids, q = [], set(), since
            for _ in range(GHSA_MAX_PAGES):
                page = gh_api(ghsa_path(eco, q))
                self._after()
                if not isinstance(page, list):
                    raise ValueError("the advisories answer is not a list")
                for adv in page:
                    gid = adv.get("ghsa_id") if isinstance(adv, dict) else None
                    if isinstance(gid, str) and gid not in ids:
                        ids.add(gid)
                        items.append(adv)
                if len(page) < GHSA_PER_PAGE:
                    return items, True, None
                last = _seen.parse_ts(page[-1].get("updated_at") if isinstance(page[-1], dict) else None)
                if last is None:
                    raise ValueError("a full page whose last advisory has no updated_at")
                floor = _seen.parse_ts(q)
                if floor is not None and last <= floor:
                    # A full page all updated in one second: step past it rather than ask forever.
                    last = floor + timedelta(seconds=1)
                q = iso(last)
            return items, False, q
        return self._once(("ghsa", eco, since), fetch)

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
        """``(cves, complete)``: NVD's CVEs for ``keyword`` published in [start, end]. A refusal
        that means "too fast" (403, 429, 503) stops NVD for the rest of the cycle."""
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
                    return out, True
            return out, False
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


# --------------------------------------------------------------------------
# one profile's cycle
# --------------------------------------------------------------------------

class Candidate(object):
    """A match waiting for its EPSS score and the severity gate. ``head`` is a function of the
    score's text and the exploited flag, so no fetched text is ever used as a template."""

    def __init__(self, src, ident, cve, head, title, severity=None, fallback=None,
                 dedupe=(), record=()):
        self.src, self.ident, self.cve = src, ident, cve
        self.head, self.title = head, title
        self.severity, self.fallback = severity, fallback
        self.dedupe, self.record = tuple(dedupe), tuple(record)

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
    return Candidate("kev", cve, cve, lambda epss, exploited: "%s epss=%s %s" % (before, epss, after),
                     entry.get("vulnerabilityName"), dedupe=["kev:" + cve], record=["kev:" + cve])


def ghsa_candidate(gid, adv, pkgs):
    cve = cve_id(adv.get("cve_id"))
    severity = ghsa_severity(adv)
    embedded = adv.get("epss") if isinstance(adv.get("epss"), dict) else {}
    before = "type=advisory src=ghsa id=%s cve=%s %s severity=%s" % (gid, cve or "-", _pkg_fields(pkgs), severity)
    record = ["ghsa:" + gid] + (["cve:" + cve] if cve else [])
    return Candidate("ghsa", gid, cve,
                     lambda epss, exploited: "%s exploited=%s epss=%s" % (before, exploited, epss),
                     adv.get("summary"), severity=severity, fallback=_score(embedded.get("percentage")),
                     dedupe=["ghsa:" + gid], record=record)


def nvd_candidate(cid, cve, keyword, via):
    severity = nvd_severity(cve)
    before = "type=advisory src=nvd id=%s keyword=%s via=%s severity=%s" % (cid, quoted(keyword), via, severity)
    return Candidate("nvd", cid, cid,
                     lambda epss, exploited: "%s exploited=%s epss=%s" % (before, exploited, epss),
                     _description(cve), severity=severity, dedupe=["cve:" + cid], record=["cve:" + cid])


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
        try:
            items, complete, resume = feeds.ghsa(eco, sl.get("resume") or sl["from"])
        except Exception as e:
            holes.record("ghsa", "%s: %s" % (eco, describe(e)))
            note("[%s] note: ghsa %s not fetched — %s" % (profile, eco, describe(e)))
            continue
        for adv in items:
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
                cands.append(ghsa_candidate(gid, adv, pkgs))
        if complete:
            advance[("ghsa", eco)] = {"from": iso(max(floor, now - OVERLAP))}
        else:
            advance[("ghsa", eco)] = {"from": sl["from"], "resume": resume}
            note("[%s] ghsa %s: more than %d advisories updated since %s; the next cycle resumes at %s"
                 % (profile, eco, GHSA_PER_PAGE * GHSA_MAX_PAGES, sl.get("resume") or sl["from"], resume))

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
        start = max(floor, now - NVD_MAX_RANGE)
        if start > floor:
            note("[%s] nvd %r: the window is cut to NVD's 120-day limit; CVEs published before %s are not read"
                 % (profile, keyword, iso(start)))
        try:
            found, complete = feeds.nvd(keyword, nvd_time(start), nvd_time(now))
        except Exception as e:
            holes.record("nvd", "%s: %s" % (text(keyword, 40), describe(e)))
            note("[%s] note: nvd %r not fetched — %s" % (profile, keyword, describe(e)))
            continue
        if not complete:
            holes.record("nvd", "%s: more than %d CVEs in the window, the rest not read"
                         % (text(keyword, 40), NVD_PER_PAGE * NVD_MAX_PAGES))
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
                cands.append(nvd_candidate(cid, cve, keyword, via))
        advance[("nvd", low)] = {"from": iso(max(floor, now - OVERLAP))}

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
    for cand in sorted(cands, key=lambda c: (order[c.src], c.ident)):
        if any(k in seen for k in cand.dedupe):
            continue                       # an NVD match on a CVE a GHSA line just announced
        score = scores.get(cand.cve) if cand.cve else None
        if score is None:
            score = cand.fallback
        if catalog is None:
            exploited = "?"
        else:
            exploited = "yes" if cand.cve in catalog else "no"
        if cand.src != "kev" and not passes(rules, cand.severity, score, exploited == "yes"):
            continue                       # unremembered: within the overlap it is judged again
        emit(profile, cand.line(score, exploited))
        for key in cand.record:
            seen[key] = None
    for key in settle:
        seen[key] = None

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
    failures, retries, next_poll = 0, 0, None
    while True:
        try:
            with open(CONFIG_PATH) as fh:
                config = json.load(fh)
        except Exception as e:
            note("note: config unreadable (%s) — sleeping" % e)
            time.sleep(300)
            continue

        active = {}
        for profile, pcfg in (config.get("profiles") or {}).items():
            cfg = pcfg.get("advisories") if isinstance(pcfg, dict) else None
            rules, problems = rules_of(cfg)
            for problem in problems:
                if (profile, problem) not in warned:
                    note("note: [%s] advisories: %s" % (profile, problem))
                    warned.add((profile, problem))
            if rules is None:
                continue
            active[profile] = cfg
            if profile not in states:
                states[profile] = load_state(profile)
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
        time.sleep(TICK_SECS)


if __name__ == "__main__":
    main()
