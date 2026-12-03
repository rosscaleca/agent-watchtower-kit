#!/usr/bin/env python3
"""Watchtower status daemon — provider incidents, matched per profile.

The other sources watch the client's own work, and ``advisories`` watches its stack for
vulnerabilities. This one watches the SERVICES a profile depends on: when a provider's public status
page opens an incident in a part the profile names, the profile gets one line; when that incident is
resolved, one more. One daemon serves every profile; a profile with no ``status`` block gets nothing.

Public, read-only feeds, each fetched ONCE per cycle however many profiles read it:

  statuspage   ``/api/v2/incidents.json`` on Cloudflare, Anthropic (status.claude.com), OpenAI, GitHub,
               Tailscale, Zoom, Twilio, ESET, Stripe (www.stripestatus.com) and the Atlassian product
               pages. ``components`` match the incident's component names. OpenAI and Tailscale are
               hosted on incident.io: the same
               document with no ``components`` key at all, and no maintenance or per-incident endpoint
               (404). Maintenances, when a profile asks for them, are
               ``/api/v2/scheduled-maintenances/active.json``: the ones in progress, whatever their
               date (the undated list holds the 50 furthest ahead and misses them). A told incident that
               falls out of the 50 the list holds is looked up by id (``/api/v2/incidents/<id>.json``).
  atlassian    status.atlassian.com has no components and no incident since March 2025, so the
               product pages are read instead (``page``; default Jira, Confluence, Bitbucket). A
               component is named ``<Product>: <component>`` ("Jira: Search"), so ``Jira*`` names a
               product and the page is known from the line.
  slack        ``slack-status.com/api/v2.0.0/current``: only ACTIVE incidents are listed, so an incident
               that leaves the list is resolved. ``components`` match its ``services``.
  google-workspace, gcp
               Google's ``incidents.json`` (one schema): open while ``end`` is empty. ``components`` match
               ``affected_products``; ``regions`` (gcp) match the affected locations.
  aws          ``health.aws.amazon.com/public/currentevents``: JSON in UTF-16, decoded by its BOM or
               charset. Current events only: an event is resolved when its status is 0 or it leaves the
               list. ``regions`` match the event's region (an event in ``global`` matches any),
               ``services`` the service codes (``ec2``, ``s3``), ``components`` the service names.
  azure        ``azure.status.microsoft/en-us/status/feed/`` (RSS): active items only; an item that
               leaves the feed is resolved. ``components`` match whole category names (services AND
               regions: "Central US" is not "South Central US"); ``keywords`` match words of the title
               and description, and one naming a region (a compass word) skips a run that a compass
               word, or a number making it one of AZURE_NUMBERED_REGIONS, extends across whitespace
               ("South Central US", "East US 2", "the East US 2 region"; but "West US, Central US"
               lists two, and "East US 2 hours ago" and "Central US 3 services" are East US and
               Central US). A numbered region not yet listed reads as its base region: a false wake,
               never a silent miss. Its guid is a slug of the
               title, so the id is the guid and the item's start (``pubDate``): a later outage with
               the same title is a new incident.
  datadog      ``history.rss`` per site (``site``: us1, us3, us5, eu, ap1, ap2, us1-fed). One item per
               incident, updated in place: its newest status is the first ``<strong>`` label of the
               description that is a status (an ``Update`` follow-up is not). Datadog's JSON API refuses
               non-browser clients, and that is not worked around.

Per profile config (illustrative values)::

    "status": {
      "providers": {
        "cloudflare": {"components": ["CDN/Cache", "Workers*", "DNS*"]},
        "gcp":        {"regions": ["us-central1", "europe-west1"]},
        "openai":     {"keywords": ["API"]},
        "slack":      {}
      },
      "min_impact": "major",      # none|minor|major|critical; an unknown impact is never dropped
      "maintenance": false        # true: a maintenance is told when it STARTS, not when scheduled
    }

``components`` and ``keywords`` are case-insensitive globs. A component glob matches a whole part
name; where an incident names no parts (incident.io, RSS), it matches a run of whole words of the
title (and description, for RSS). A keyword always matches a run of whole words. ``{}`` means every
incident from that provider. A config problem is named in ``daemon-status.log`` and, once per daemon
start, as ``error: status: …`` in the profile's log. A bad entry is skipped; a filter key that is
unknown (a misspelling) or has no usable entry skips the PROVIDER, since dropping it would widen the
filter to every incident.

Cadence: every POLL_SECS (5 minutes) plus up to JITTER_SECS. A feed that fails is skipped for 1, then
2, then 4 cycles, and holds at 4 until it answers. One that has not answered for DEGRADED_AFTER_SECS
(30 minutes), or whose answer has had rows it cannot read for that long, is told ONCE per outage to
each profile that uses it, as ``type=degraded source=status sub=<feed>``, with ``degraded_recovered``
when it reads again. A fetch is bounded by HTTP_DEADLINE_SECS in all, not only per socket operation.

First look, per slice (a feed, and its maintenances): what is OPEN is remembered silently and never
announced, and neither are its later updates or its resolution. An incident already resolved then
says nothing while it stays resolved; if the provider reopens it later, it is told as new. What
appears after the first look is new. The same holds for a provider, a page, a site or ``maintenance`` that is
new to the profile. One that leaves the profile's config (an edit, a typo, the whole block removed)
keeps its memory for GRACE_SECS (24 hours): back within that, nothing is forgotten and nothing is muted;
gone longer, it is forgotten whole (its seen keys, what it told) and its next look is a first look.
After the first look: an incident that matches is ONE line (``state=new``); one that did not match and
later does (a component added that the profile names, or the impact rising to ``min_impact``) is ONE
``state=update`` line; a told incident that was resolved and is open again (the provider reopened it,
or an absence was a glitch) is one ``state=update`` and starts a new open period (told once its impact
reaches ``min_impact``; an unknown impact always is); a told incident whose
impact rises to a rank at or above ``min_impact`` that its open period has not told is one
``state=update`` (each rank at most once a period, by the new line, a rise or the reopen line). Nothing
else about an open incident is told, a told incident spreading to another part the profile names
included. Its resolution is ONE ``state=resolved`` line, and only to a profile that was told about it.
Dedupe is per profile in ``seen`` (``_seen``), keyed ``<slice>:<id>:<state>``, each slice its own kind.

Feed text is written by whoever runs the status page. It reaches a line only after whitespace is
collapsed, control and format characters are dropped and it is capped; ids are checked against their
formats; no URL is written. TLS is verified, a redirect away from https is refused, compression is
not accepted, a body is capped at HTTP_MAX_BYTES, and an XML feed with a DTD or entity declaration is
refused (stdlib only, so that is the guard against entity expansion).

Event line::

  type=status_incident src=github id=121bhnw0ptrb state=new|update|resolved
      impact=none|minor|major|critical|maintenance|unknown components="Actions; Webhooks" | <title> ts=…
"""
import codecs
import email.utils
import fnmatch
import html
import json
import os
import random
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

import _build  # sibling module; the daemons dir is sys.path[0] when run as a script
import _degraded  # a feed that stays down must say so
import _fields  # text from outside loses its terminal controls before it reaches an event line
import _seen  # the ordered, per-kind dedup memory the polling daemons share

#: What bytes this process is running, logged on start and saved with the state.
BUILD = _build.describe(__file__)

CONFIG_PATH = os.path.expanduser("~/.config/watchtower/config.json")
STATE_DIR = os.path.expanduser("~/.local/state/watchtower/status")
LOG_DIR = os.path.expanduser("~/Library/Logs/watchtower")

#: How often the feeds are read.
POLL_SECS = 300
#: Up to this much is added to every wait, so hosts that started together do not stay together.
JITTER_SECS = 30
#: Between cycles the loop wakes at least this often to touch the state files (the watchdog reads
#: their mtime against its default 10-minute threshold).
TICK_SECS = 60
#: How often a slow cycle touches the state files while it runs.
BEAT_SECS = 60
#: Cycles a failing feed is skipped after its 1st, 2nd, and 3rd-or-later consecutive failure.
BACKOFF_CYCLES = (1, 2, 4)
#: A feed unread (or partly unreadable) for this long is told to the profiles that use it, once per
#: outage.
DEGRADED_AFTER_SECS = 1800
#: A feed that lists only open items (Slack, AWS, Azure, Statuspage's active maintenances): a told
#: item absent from this many consecutive clean reads is resolved.
GONE_READS = 2
#: A provider, page, site or maintenance slice out of a profile's config for this long is forgotten;
#: back sooner, its memory is intact.
GRACE_SECS = 24 * 3600

USER_AGENT = "watchtower-status/1"
#: Per socket operation (connect, each read). DNS resolution has no stdlib timeout of its own.
HTTP_TIMEOUT_SECS = 15
#: The whole read, however slowly the server drips it.
HTTP_DEADLINE_SECS = 30
READ_CHUNK = 64 * 1024
#: The largest of these feeds is about 0.6 MB (Confluence's incidents.json).
HTTP_MAX_BYTES = 8 * 1024 * 1024
#: Told Statuspage incidents missing from the list, looked up by id, per feed per cycle.
LOOKUPS_PER_FEED = 5

TITLE_CAP = 120
#: Matched names shown in ``components=``; the rest are counted as ``+N``.
NAMES_SHOWN = 4
#: A glob or keyword longer than this is not a name.
PATTERN_CAP = 100
#: Text of an RSS description read for matching.
DESCRIPTION_CAP = 4000

#: Per profile and SLICE (a provider's feed, its page or site, its maintenances): the memory is keyed
#: ``<slice>:<id>:<state>``, so each slice is its own ``_seen`` kind with this cap, and forgetting a
#: slice forgets exactly its keys. A few keys per incident; a Statuspage document lists 50.
SEEN_CAP_PER_FEED = 600
#: Told incidents kept for their resolution line, per profile; the oldest told goes first.
TOLD_CAP = 500

# --------------------------------------------------------------------------
# the providers
# --------------------------------------------------------------------------

#: Statuspage-API hosts (verified 2026-12-02). status.anthropic.com redirects to status.claude.com.
#: Stripe's API is on www.stripestatus.com (incidents, active maintenances and incidents by id all
#: answered); status.stripe.com has no API (``/api/v2/incidents.json`` is a 404).
STATUSPAGE_HOSTS = {
    "cloudflare": "www.cloudflarestatus.com",
    "anthropic": "status.claude.com",
    "openai": "status.openai.com",
    "github": "www.githubstatus.com",
    "tailscale": "status.tailscale.com",
    "zoom": "www.zoomstatus.com",
    "twilio": "status.twilio.com",
    "eset": "status.eset.com",
    "stripe": "www.stripestatus.com",
}
#: incident.io-hosted: incidents.json has no components, and the maintenance and per-incident
#: documents are 404s.
INCIDENT_IO = ("openai", "tailscale")
#: Atlassian product pages, ``<page>.status.atlassian.com`` (all answered 2026-12-02), and the
#: product name a component is prefixed with.
ATLASSIAN_PAGES = {
    "jira-software": "Jira",
    "jira-service-management": "Jira Service Management",
    "jira-work-management": "Jira Work Management",
    "jira-product-discovery": "Jira Product Discovery",
    "jira-align": "Jira Align",
    "confluence": "Confluence",
    "bitbucket": "Bitbucket",
    "trello": "Trello",
    "opsgenie": "Opsgenie",
    "compass": "Compass",
    "guard": "Guard",
    "loom": "Loom",
    "rovo": "Rovo",
    "atlas": "Atlas",
    "focus": "Focus",
    "developer": "Developer",
    "support": "Support",
    "admin": "Admin",
}
ATLASSIAN_DEFAULT_PAGES = ("jira-software", "confluence", "bitbucket")
#: Datadog sites and their status hosts (each answered 2026-12-02 with that site's history.rss).
DATADOG_SITES = {
    "us1": "status.datadoghq.com",
    "us3": "status.us3.datadoghq.com",
    "us5": "status.us5.datadoghq.com",
    "eu": "status.datadoghq.eu",
    "ap1": "status.ap1.datadoghq.com",
    "ap2": "status.ap2.datadoghq.com",
    "us1-fed": "status.ddog-gov.com",
}
DATADOG_ALIASES = {"eu1": "eu", "gov": "us1-fed"}
SLACK_URL = "https://slack-status.com/api/v2.0.0/current"
GOOGLE_URLS = {
    "google-workspace": "https://www.google.com/appsstatus/dashboard/incidents.json",
    "gcp": "https://status.cloud.google.com/incidents.json",
}
AWS_URL = "https://health.aws.amazon.com/public/currentevents"
AZURE_URL = "https://azure.status.microsoft/en-us/status/feed/"

#: Every provider and the kind of feed it is.
PROVIDERS = dict([(name, "statuspage") for name in STATUSPAGE_HOSTS] + [
    ("atlassian", "statuspage"), ("slack", "slack"), ("google-workspace", "google"), ("gcp", "google"),
    ("aws", "aws"), ("azure", "azure"), ("datadog", "datadog")])
#: Keys a provider takes beyond ``components`` and ``keywords``.
EXTRA_KEYS = {"aws": ("regions", "services"), "gcp": ("regions",), "atlassian": ("page",), "datadog": ("site",)}
#: Feeds that list only what is open: absence is resolution.
LISTING = ("slack", "aws", "azure")
#: A region that means "anywhere": AWS writes ``global`` in the ARN of a global service's event.
ANYWHERE = ("", "global")

IMPACTS = ("none", "minor", "major", "critical", "maintenance", "unknown")
IMPACT_RANK = {"none": 0, "minor": 1, "major": 2, "critical": 3}
#: The memory kept per incident, oldest first: so when a cap evicts, ``:resolved`` outlives ``:new``,
#: and a told, resolved incident whose memory thins is silent, never told twice.
STATES = (":mute", ":seen", ":new", ":update", ":resolved")
#: The cap of each of a provider's slices.
SEEN_CAPS = dict((name, SEEN_CAP_PER_FEED) for name in PROVIDERS)

#: A clock for deadlines and the beat, by this name so a test that replaces `time` does not move it.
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
    with open(os.path.join(LOG_DIR, "%s-status.log" % profile), "a", errors="replace") as fh:
        fh.write("%s ts=%s\n" % (line, now_ts()))


def iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# --------------------------------------------------------------------------
# untrusted text -> one field of one line
# --------------------------------------------------------------------------

_UNSAFE_TOKEN = re.compile(r"[^A-Za-z0-9._:/@+~-]")
SP_ID = re.compile(r"[A-Za-z0-9]{6,40}")
SLACK_ID = re.compile(r"[0-9]{1,12}")
GOOGLE_ID = re.compile(r"[A-Za-z0-9]{6,40}")
AWS_ARN = re.compile(r"arn:aws:health:[a-z0-9-]{0,40}::event/[A-Za-z0-9_./-]{1,200}")
SLUG_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,239}")
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
#: A key of ``told`` or ``missing``: ``<slice>:<id>``, the slice ``<provider>[/<page|site>][/maintenance]``.
TOLD_KEY = re.compile(r"[a-z0-9-]+(?:/[a-z0-9-]+){0,2}:\S+")


def text(s, cap=TITLE_CAP):
    """Free text (a title) as the tail of one line: a number is spelled and any other non-string is
    empty; a lone surrogate becomes ``?``; every run of whitespace, line and paragraph separators
    included, is one space; control and format characters are dropped (:func:`_fields.unshown_dropped`);
    then it is capped. So it can neither end the line nor redraw it."""
    if not isinstance(s, str):
        s = str(s) if isinstance(s, (int, float)) and not isinstance(s, bool) else ""
    s = s.encode("utf-8", "replace").decode("utf-8")
    s = _fields.unshown_dropped(re.sub(r"\s+", " ", s)).strip()
    return (s[: cap - 1] + "…") if len(s) > cap else s


def token(s, cap=60):
    """A value written bare: only ``[A-Za-z0-9._:/@+~-]`` survive; ``?`` when nothing is left."""
    s = _UNSAFE_TOKEN.sub("", s if isinstance(s, str) else "")
    if len(s) > cap:
        s = s[: cap - 1] + "…"
    return s or "?"


def checked_id(raw, pattern):
    """``raw`` as an id when the WHOLE of it has ``pattern``'s format, else None."""
    if isinstance(raw, int) and not isinstance(raw, bool):
        raw = str(raw)
    if not isinstance(raw, str):
        return None
    s = raw.strip()
    return s if pattern.fullmatch(s) else None


def names_field(names):
    """The matched part names as one double-quoted field: each flattened by
    :func:`_fields.who_field` (whitespace collapsed, controls and format characters dropped, ``"`` to
    ``'``, capped), with ``|`` and ``;`` replaced so neither can split the line or the list; the
    first NAMES_SHOWN, then ``+N``."""
    shown, keys = [], set()
    for name in names:
        f = _fields.who_field(name if isinstance(name, str) else "").replace("|", "/").replace(";", ",")
        if f == "?" or f.lower() in keys:
            continue
        keys.add(f.lower())
        shown.append(f)
    more = len(shown) - NAMES_SHOWN
    return '"%s"' % ("; ".join(shown[:NAMES_SHOWN]) + ("; +%d" % more if more > 0 else ""))


def wake_line(provider, iid, state, impact, names, title):
    """The one line. Every field is a constant, a checked id or flattened text; there is no URL."""
    return "type=status_incident src=%s id=%s state=%s impact=%s components=%s | %s" % (
        provider, iid, state, impact if impact in IMPACTS else "unknown", names_field(names), text(title))


def describe(e):
    """A failure as a short detail. Never a URL."""
    if isinstance(e, urllib.error.HTTPError):
        return "HTTP %d" % e.code
    if isinstance(e, urllib.error.URLError):
        if isinstance(e.reason, (socket.timeout, TimeoutError)):
            return "timed out"
        return "unreachable: %s" % text(str(e.reason), 120)
    if isinstance(e, (socket.timeout, TimeoutError)):
        said = text(str(e), 120)
        return "timed out" + (": " + said if said and said != "timed out" else "")
    return text("%s: %s" % (type(e).__name__, e), 160)


def _shown(value):
    """A config value as the daemon log shows it: its repr, capped."""
    r = repr(value)
    return r if len(r) <= 60 else r[:59] + "…"


def _age(raw, now):
    """Seconds from the stamp ``raw`` to ``now``; 0 when it does not parse."""
    at = _seen.parse_ts(raw)
    return 0 if at is None else (now - at).total_seconds()


# --------------------------------------------------------------------------
# the profile's dependencies
# --------------------------------------------------------------------------

class ProviderRules(object):
    """One provider's filter, validated. Globs are lower-case, whitespace collapsed."""

    def __init__(self, name, components=(), keywords=(), regions=(), services=(), pages=(), sites=()):
        self.name = name
        self.components = list(components)
        self.keywords = list(keywords)
        self.regions = list(regions)
        self.services = list(services)
        self.pages = list(pages)
        self.sites = list(sites)


class Rules(object):
    """What one profile's ``status`` block asks for."""

    def __init__(self, providers, min_rank, maintenance):
        self.providers = providers
        self.min_rank = min_rank
        self.maintenance = maintenance


def _strings(value, what, problems):
    """A list of names, lower-cased and whitespace-collapsed, duplicates dropped. A lone string is
    one name. None when the value is neither, a problem being said."""
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list):
        problems.append("%s ignored: %s is not a list of names" % (what, _shown(value)))
        return None
    out = []
    for v in value:
        s = " ".join(v.split()).lower() if isinstance(v, str) else ""
        if not s or len(s) > PATTERN_CAP:
            problems.append("%s entry %s ignored: not a name of 1 to %d characters" % (what, _shown(v), PATTERN_CAP))
        elif s not in out:
            out.append(s)
    return out


def provider_rules(name, spec, problems):
    """``ProviderRules`` or None (the provider is skipped, and the problem said)."""
    if name not in PROVIDERS:
        problems.append("provider %s ignored: not one of %s" % (_shown(name), ", ".join(sorted(PROVIDERS))))
        return None
    if not isinstance(spec, dict):
        problems.append("provider %s ignored: its filter %s is not an object ({} means every incident)"
                        % (name, _shown(spec)))
        return None
    allowed = ("components", "keywords") + EXTRA_KEYS.get(name, ())
    unknown = sorted(k for k in spec if not (isinstance(k, str) and k.startswith("_")) and k not in allowed)
    if unknown:
        # A misspelled filter key ("component", "region") read as absent would widen the filter.
        problems.append("provider %s ignored: key %s is not one of %s, and a filter it was meant to be "
                        "would otherwise be dropped" % (name, ", ".join(_shown(k) for k in unknown),
                                                        ", ".join(allowed)))
        return None
    got = {}
    for key in ("components", "keywords", "regions", "services", "page", "site"):
        if key not in allowed or key not in spec:
            continue
        values = _strings(spec[key], "provider %s: %s" % (name, key), problems)
        if key == "page":
            for bad in [v for v in values or () if v not in ATLASSIAN_PAGES]:
                problems.append("provider atlassian: page %s ignored: not one of %s"
                                % (_shown(bad), ", ".join(sorted(ATLASSIAN_PAGES))))
            values = [v for v in values or () if v in ATLASSIAN_PAGES]
        if key == "site":
            values = [DATADOG_ALIASES.get(v, v) for v in values or ()]
            for bad in [v for v in values if v not in DATADOG_SITES]:
                problems.append("provider datadog: site %s ignored: not one of %s"
                                % (_shown(bad), ", ".join(sorted(DATADOG_SITES))))
            values = [v for v in values if v in DATADOG_SITES]
        if not values:
            problems.append("provider %s ignored: %s has no usable entry, and without it the filter would "
                            "be wider than the one written" % (name, key))
            return None
        got[key] = values
    pages = got.get("page") or (list(ATLASSIAN_DEFAULT_PAGES) if name == "atlassian" else [])
    sites = got.get("site") or (["us1"] if name == "datadog" else [])
    return ProviderRules(name, got.get("components", ()), got.get("keywords", ()), got.get("regions", ()),
                         got.get("services", ()), pages, sites)


def rules_of(cfg):
    """``(Rules or None, problems)``. None when there is nothing to watch: no block, or one with no
    provider left after validation. Each problem is a sentence for the daemon log and, once per start,
    for the profile's log. The watchdog asks this same function whether a profile's block is
    configured, so the two cannot disagree."""
    problems = []
    if not isinstance(cfg, dict):
        return None, problems
    for key in sorted(k for k in cfg if not (isinstance(k, str) and k.startswith("_"))):
        if key not in ("providers", "min_impact", "maintenance"):
            problems.append("key %s ignored: not one of providers, min_impact, maintenance" % _shown(key))
    raw = cfg.get("providers")
    if raw is not None and not isinstance(raw, dict):
        problems.append("providers ignored: %s is not an object of provider -> filter" % _shown(raw))
        raw = None
    providers, names = [], set()
    for key in sorted((raw or {}), key=str):
        if isinstance(key, str) and key.startswith("_"):
            continue
        name = key.strip().lower() if isinstance(key, str) else key
        if name in names:
            problems.append("provider %s ignored: named twice" % _shown(key))
            continue
        pr = provider_rules(name, raw[key], problems)
        if pr is not None:
            names.add(name)
            providers.append(pr)
    raw_min = cfg.get("min_impact", "minor")
    min_rank = IMPACT_RANK.get(raw_min.strip().lower()) if isinstance(raw_min, str) else None
    if min_rank is None:
        problems.append("min_impact %s is not one of none, minor, major, critical: minor is used" % _shown(raw_min))
        min_rank = IMPACT_RANK["minor"]
    maintenance = cfg.get("maintenance", False)
    if not isinstance(maintenance, bool):
        problems.append("maintenance %s is not true or false: false is used" % _shown(maintenance))
        maintenance = False
    if not providers:
        problems.append("nothing to poll: no valid provider in the block, so this profile is not watched")
        return None, problems
    return Rules(providers, min_rank, maintenance), problems


# --------------------------------------------------------------------------
# matching
# --------------------------------------------------------------------------

_WORD = re.compile(r"[^\W_](?:[\w.&+'/-]*[^\W_])?")


class Part(object):
    """A named part of an incident: shown as ``display``; a component glob is matched against each
    of ``names``; a ``services`` glob (AWS) against ``code``."""

    def __init__(self, display, names=None, code=None):
        self.display = display
        self.names = [" ".join(n.split()).lower() for n in (names or [display]) if isinstance(n, str)]
        self.code = code


class Item(object):
    """One incident or maintenance, as every feed is read into."""

    def __init__(self, iid, title, impact, is_open, resolved, maintenance=False, parts=(), regions=(),
                 texts=(), anywhere=False):
        self.id = iid
        self.title = title
        self.impact = impact if impact in IMPACTS else "unknown"
        self.open = bool(is_open) and not resolved
        self.resolved = bool(resolved)
        self.maintenance = maintenance
        self.parts = list(parts)
        #: Lower-case region names; empty means none known (global, or not said).
        self.regions = [r.lower() for r in regions if isinstance(r, str) and r]
        self.anywhere = anywhere
        self.texts = [t for t in texts if isinstance(t, str) and t]
        self._words = None

    def words(self):
        """Each text with its words: ``(text, [(lower, original, start, end), ...])``. The spans let a
        match see what separates a word from its neighbour (a space, or a comma)."""
        if self._words is None:
            self._words = [(t, [(m.group(0).lower(), m.group(0), m.start(), m.end()) for m in _WORD.finditer(t)])
                           for t in self.texts]
        return self._words


#: Words that extend an Azure region's name: "Central US" is not "South Central US", and "East US" is
#: not "East US 2" (a following number extends it too, into a numbered region: AZURE_NUMBERED_REGIONS).
COMPASS = ("north", "south", "east", "west", "central", "northeast", "northwest", "southeast", "southwest")
#: A wildcard at a pattern's edge: that side is the user's to widen ("East US*" reaches "East US 2").
_WILD = "*?[]"
#: Today's Azure regions whose display name ends in a number, lower case (matched case-insensitively,
#: on the text's words). A number after a region run extends it ONLY into one of these: "East US 2" is
#: not East US, but "Central US 3 services" and "East US 10" are Central US and East US. Early-access
#: variants end in "EUAP", not a number ("East US 2 EUAP" is still East US 2 by its "2"). The China
#: regions belong to Azure operated by 21Vianet, a separate cloud with its own status page, so this
#: feed is not expected to carry them; listed so a "China East" keyword is never taken by "China East
#: 2". The failure direction: a numbered region Azure opens before this list is updated reads as its
#: base region ("<Region> N" matches "<Region>"), a false wake, never a silent miss.
AZURE_NUMBERED_REGIONS = frozenset((
    "east us 2", "west us 2", "west us 3", "australia central 2",
    "china east 2", "china east 3", "china north 2", "china north 3",
))
#: A word after a region's number that makes it a duration, a time or a percentage instead ("East US 2
#: hours ago", "East US 2 percent of calls"): time words, and "percent", since a number before
#: "percent" is never part of a region's name, and reading it as one would turn "East US 2 percent of
#: calls failed" into a silent miss of East US. Any other word, a noun included, leaves the number the
#: region's: "the East US 2 region", "East US 2 services degraded".
UNITS = ("h", "hr", "hrs", "hour", "hours", "m", "min", "mins", "minute", "minutes", "s", "sec", "secs",
         "second", "seconds", "ms", "day", "days", "week", "weeks", "utc", "gmt", "am", "pm", "percent")


def _numbered(run, number):
    """Do the run's last words and ``number`` name a numbered Azure region? ``"East US" + "2"`` does;
    so does ``"Compute East US" + "2"`` (its last two words); ``"Central US" + "3"`` does not."""
    names = [w[0] for w in run] + [number[0]]
    return any(" ".join(names[k:]) in AZURE_NUMBERED_REGIONS for k in range(len(names) - 1))


def _quantity(text, words, j):
    """Is the number ``words[j]`` a time, a duration or a percentage, by what follows it: ":30" or "%"
    at once, or a UNITS word after whitespace alone ("2 hours", "2 percent")?"""
    end = words[j][3]
    if re.match(r":\d|%", text[end:end + 2]):
        return True
    unit = words[j + 1] if j + 1 < len(words) else None
    return unit is not None and unit[0] in UNITS and text[end:unit[2]].isspace()


def _extended(text, words, i, n, before=True, after=True):
    """Is the run ``words[i:i + n]`` of ``text`` part of a longer region name? Only a neighbour joined
    to it by whitespace alone extends it ("West US, Central US, East US" is three regions): a compass
    word before it, or after it a compass word or a number that makes it a numbered Azure region
    ("East US 2"), unless that number is a time ("East US 2:30 UTC"), a duration ("East US 2 hours
    ago") or a percentage ("East US 2 percent", "2%"). Any other number is not a region's ("Central US
    3 services", "East US 10", "Central US 1420 UTC")."""
    if before and i > 0:
        prev = words[i - 1]
        if prev[0] in COMPASS and text[prev[3]:words[i][2]].isspace():
            return True
    if after and i + n < len(words):
        nxt = words[i + n]
        if text[words[i + n - 1][3]:nxt[2]].isspace():
            if nxt[0] in COMPASS:
                return True
            if _numbered(words[i:i + n], nxt) and not _quantity(text, words, i + n):
                return True
    return False


def words_match(pattern, item, bounded=False):
    """The words of ``item`` that ``pattern`` names, or None. The pattern is a run of globs, one per
    word ("central us", "jira*"), matched against a run of whole words of one text. ``bounded``
    (Azure) and a pattern naming a compass word ("Central US", "East US"): a run that a neighbouring
    compass word, or a following number into a numbered region, extends is a different region, and
    does not match; a
    wildcard at the pattern's edge leaves that side unbounded. Any other pattern ("Front Door",
    "HTTP") is a plain whole-word match."""
    globs = pattern.split()
    if not globs:
        return None
    # A pattern names a region when one of its words, its * edges stripped, still matches a compass word
    # as a glob: "*Central US", "E*t US", "[e]ast US" and "eas? US" do; a bare "*", "S*", "N*" or "*e*"
    # (nothing left but a letter) does not, so "Compute *" and "S* Accounts" stay plain word matches.
    region = bounded and any(fnmatch.fnmatchcase(c, g.strip("*")) for g in globs for c in COMPASS)
    before = region and globs[0][0] not in _WILD
    after = region and globs[-1][-1] not in _WILD
    n = len(globs)
    for text_, words in item.words():
        for i in range(len(words) - n + 1):
            if all(fnmatch.fnmatchcase(words[i + j][0], g) for j, g in enumerate(globs)) and \
                    not _extended(text_, words, i, n, before, after):
                return " ".join(w[1] for w in words[i:i + n])
    return None


def judge(prules, rules, item):
    """``(matches, names)``: does ``item`` pass this provider's filter and the profile's impact bar,
    and which of its parts (or words) made it."""
    names = []
    what = bool(prules.components or prules.keywords or prules.services)
    for part in item.parts:
        if any(fnmatch.fnmatchcase(n, g) for g in prules.components for n in part.names) or \
                (part.code and any(fnmatch.fnmatchcase(part.code, g) for g in prules.services)):
            names.append(part.display)
    bounded = PROVIDERS[prules.name] == "azure"
    if not item.parts:
        # No part names to match (incident.io, Datadog, a Statuspage incident or Azure item that lists
        # none): a component glob is matched against the words of the text. An item WITH parts is
        # matched on whole part names only, so "Central US" never names "South Central US".
        names += [w for w in (words_match(g, item, bounded) for g in prules.components) if w]
    names += [w for w in (words_match(g, item, bounded) for g in prules.keywords) if w]
    if not what:
        names = [part.display for part in item.parts]
    elif not names:
        return False, []
    if prules.regions and item.regions and not item.anywhere:
        if not any(fnmatch.fnmatchcase(r, g) for g in prules.regions for r in item.regions):
            return False, []
    rank = IMPACT_RANK.get(item.impact)
    if rank is not None and rank < rules.min_rank:
        return False, names
    return True, names


# --------------------------------------------------------------------------
# reading a feed
# --------------------------------------------------------------------------

class _HttpsOnlyRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect is followed only to another https URL."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlsplit(newurl).scheme.lower() != "https":
            try:
                fp.close()
            except Exception:
                pass
            # Not an HTTPError: from 3.14 one built without a body opens a temporary file.
            raise ValueError("HTTP %d redirect away from https refused" % code)
        return urllib.request.HTTPRedirectHandler.redirect_request(self, req, fp, code, msg, headers, newurl)


#: Verified TLS: the system's CA store, hostname checked.
TLS = ssl.create_default_context()
_OPENER = urllib.request.build_opener(urllib.request.HTTPSHandler(context=TLS), _HttpsOnlyRedirect())


def http_get(url):
    """One GET of a public feed: ``(body, content_type)``. Uncompressed only, at most HTTP_MAX_BYTES,
    and within HTTP_DEADLINE_SECS in all: the body is read a chunk at a time (``read1`` returns what
    has arrived), so a server that drips its answer is cut off, not waited on per byte."""
    req = urllib.request.Request(url, headers={
        "User-Agent": USER_AGENT, "Accept-Encoding": "identity",
        "Accept": "application/json, application/rss+xml, application/xml;q=0.9, */*;q=0.5"})
    deadline = _monotonic() + HTTP_DEADLINE_SECS
    with _OPENER.open(req, timeout=HTTP_TIMEOUT_SECS) as resp:
        encoding = (resp.headers.get("Content-Encoding") or "identity").strip().lower()
        if encoding not in ("", "identity"):
            raise ValueError("the answer is %s-encoded, though identity was asked for" % token(encoding))
        chunks, size = [], 0
        while True:
            chunk = resp.read1(READ_CHUNK)
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
            if size > HTTP_MAX_BYTES:
                raise ValueError("answer larger than %d bytes" % HTTP_MAX_BYTES)
            if _monotonic() > deadline:
                raise TimeoutError("no whole answer in %d s" % HTTP_DEADLINE_SECS)
        ctype = resp.headers.get("Content-Type") or ""
    return b"".join(chunks), ctype


def decode_body(body, ctype):
    """Text from bytes: a BOM first (AWS serves UTF-16 with one), then the Content-Type charset, then
    UTF-8. UTF-16 without a BOM is big-endian, as RFC 2781 says. A bad byte becomes U+FFFD."""
    if body.startswith(codecs.BOM_UTF8):
        return body[3:].decode("utf-8", "replace")
    if body.startswith(codecs.BOM_UTF16_BE) or body.startswith(codecs.BOM_UTF16_LE):
        return body.decode("utf-16", "replace")
    m = re.search(r"charset\s*=\s*\"?([A-Za-z0-9._-]+)", ctype or "", re.I)
    charset = m.group(1).lower() if m else "utf-8"
    if charset in ("utf-16", "utf16"):
        charset = "utf-16-be"
    try:
        codecs.lookup(charset)
    except LookupError:
        raise ValueError("unknown charset %s" % token(charset))
    return body.decode(charset, "replace")


def parse_xml(raw):
    """An RSS document. A DTD or an entity declaration is refused outright: no feed here needs one,
    and without one there is nothing to expand (billion laughs) or to fetch (external entities)."""
    if re.search(r"<!\s*(DOCTYPE|ENTITY)", raw, re.I):
        raise ValueError("the feed declares a DTD or an entity, which is refused")
    raw = re.sub(r"^\s*<\?xml[^>]*\?>", "", raw, count=1)
    return ET.fromstring(raw)


#: A numeric character reference with more digits than any code point has (U+10FFFF is 7 decimal
#: digits): ``html.unescape`` would run int() over all of them, quadratic on 3.9 and a ValueError past
#: 4,300 digits on 3.14, which would drop the item.
_LONG_REF = re.compile(r"&#(?:[xX][0-9a-fA-F]{8,}|[0-9]{8,});?")
#: A numeric reference's zero padding ("&#0000000065;" is "A"). 3.14's int() limit counts leading zeros
#: too, so the padding goes first and only the significant digits meet _LONG_REF.
_ZERO_PAD = re.compile(r"&#(?:([xX])0+(?=[0-9a-fA-F])|0+(?=[0-9]))")


def html_text(s):
    """Markup as plain text: tags to spaces, entities decoded. ``[^<>]`` keeps it linear: with
    ``[^>]``, every unclosed ``<`` in feed text would scan to the end of the string (an 8 MiB body
    of them is hours). A numeric reference loses its zero padding, and one still longer than any
    code point becomes a space, before anything is decoded. The callers cut the raw text first
    (:func:`cut_markup`)."""
    s = re.sub(r"<[^<>]*>", " ", s or "")
    return html.unescape(_LONG_REF.sub(" ", _ZERO_PAD.sub(r"&#\1", s)))


#: An unclosed tag at the end of a description: "<" then a letter, "/", "!" or "?". A bare "<" ("a < b",
#: "Latency < 5 ms") is text, not a tag.
_TAG_TAIL = re.compile(r"<[A-Za-z/!?][^<>]*$")


def cut_markup(raw):
    """An RSS description's markup, cut to DESCRIPTION_CAP BEFORE it is read: so markup counts toward
    the cap and no stripping sees more than it. An unclosed tag at the end, whether the cut split it
    or the feed truncated it, is dropped, so its attribute text is never read as words; a bare "<" and
    what follows it is text and is kept."""
    return _TAG_TAIL.sub("", (raw or "")[:DESCRIPTION_CAP])


def _str(value):
    return value if isinstance(value, str) else ""


def _rows(rows, parse, feed, now):
    """``(items, unreadable)``: each row read by ``parse``. A row that is not what the feed documents
    (not an object, an id without its format, a list that is a number) is counted, not read, and the
    rest of the feed still is."""
    items, bad = [], 0
    for row in rows:
        try:
            item = parse(row, feed, now)
        except (TypeError, ValueError, AttributeError, KeyError):
            item = None
        if item is None:
            bad += 1
        else:
            items.append(item)
    return items, bad


SP_DONE = ("resolved", "postmortem", "completed")


def statuspage_row(inc, feed, now):
    """One Statuspage incident (incidents.json, incidents/<id>.json) or active maintenance."""
    iid = checked_id(inc.get("id"), SP_ID)
    if iid is None:
        return None
    status = _str(inc.get("status")).strip().lower()
    comps = [c.get("name") for c in inc.get("components") or [] if isinstance(c, dict)]
    comps = [c for c in comps if isinstance(c, str) and c.strip()]
    if feed.label:
        parts = [Part("%s: %s" % (feed.label, c), ["%s: %s" % (feed.label, c), c]) for c in comps]
        texts = ["%s: %s" % (feed.label, _str(inc.get("name")))]
    else:
        parts = [Part(c) for c in comps]
        texts = [_str(inc.get("name"))]
    if feed.maintenance:
        # active.json lists the maintenances in progress (or verifying): listed is started.
        resolved = status in SP_DONE
        return Item(iid, inc.get("name"), "maintenance", True, resolved, maintenance=True, parts=parts,
                    texts=texts)
    resolved = status in SP_DONE or (status not in ("investigating", "identified", "monitoring")
                                     and bool(inc.get("resolved_at")))
    return Item(iid, inc.get("name"), _str(inc.get("impact")).strip().lower(), True, resolved,
                parts=parts, texts=texts)


def read_statuspage(doc, feed, now):
    """Statuspage (and incident.io) incidents.json, or scheduled-maintenances/active.json for
    ``feed.maintenance``. ``(items, unreadable rows)``."""
    key = "scheduled_maintenances" if feed.maintenance else "incidents"
    rows = doc.get(key) if isinstance(doc, dict) else None
    if not isinstance(rows, list):
        raise ValueError("the answer has no %s list" % key)
    return _rows(rows, statuspage_row, feed, now)


#: Slack's ``type``: an outage is Slack unavailable, an incident is Slack having trouble, a notice
#: is information.
SLACK_IMPACT = {"outage": "major", "incident": "minor", "notice": "none"}


def slack_row(inc, feed, now):
    iid = checked_id(inc.get("id"), SLACK_ID)
    if iid is None:
        return None
    kind = _str(inc.get("type")).strip().lower()
    status = _str(inc.get("status")).strip().lower()
    maintenance = kind == "maintenance" or status in ("scheduled", "completed")
    resolved = status in ("resolved", "completed")
    services = [s for s in inc.get("services") or [] if isinstance(s, str) and s.strip()]
    return Item(iid, inc.get("title"), "maintenance" if maintenance else SLACK_IMPACT.get(kind, "unknown"),
                status != "scheduled", resolved, maintenance=maintenance,
                parts=[Part(s) for s in services], texts=[_str(inc.get("title"))])


def read_slack(doc, feed, now):
    rows = doc.get("active_incidents") if isinstance(doc, dict) else None
    if not isinstance(rows, list):
        raise ValueError("the answer has no active_incidents list")
    return _rows(rows, slack_row, feed, now)


GOOGLE_IMPACT = {"service_information": "minor", "service_disruption": "major", "service_outage": "critical"}
GOOGLE_SEVERITY = {"low": "minor", "medium": "major", "high": "critical"}


def google_title(desc):
    """The first words of ``external_desc``: its markdown bold and a leading "Summary:" or "Title:"
    label removed."""
    s = re.sub(r"\*\*", "", _str(desc)).strip()
    return re.sub(r"^(summary|title)\s*:\s*", "", s, flags=re.I)


def google_row(inc, feed, now):
    iid = checked_id(inc.get("id"), GOOGLE_ID)
    if iid is None:
        return None
    impact = GOOGLE_IMPACT.get(_str(inc.get("status_impact")).strip().lower()) or \
        GOOGLE_SEVERITY.get(_str(inc.get("severity")).strip().lower(), "unknown")
    parts = []
    for p in inc.get("affected_products") or []:
        if isinstance(p, dict) and _str(p.get("title")).strip():
            parts.append(Part(p["title"], [p["title"], _str(p.get("current_title"))]))
    regions = []
    for key in ("currently_affected_locations", "previously_affected_locations"):
        for loc in inc.get(key) or []:
            if isinstance(loc, dict):
                regions += [_str(loc.get("id")), _str(loc.get("title"))]
    title = google_title(inc.get("external_desc"))
    resolved = bool(inc.get("end"))
    return Item(iid, title, impact, True, resolved, parts=parts, regions=regions, texts=[title],
                anywhere="global" in [r.lower() for r in regions])


def read_google(doc, feed, now):
    if not isinstance(doc, list):
        raise ValueError("the answer is not a list of incidents")
    return _rows(doc, google_row, feed, now)


AWS_IMPACT = {1: "minor", 2: "major", 3: "critical"}


def _aws_status(raw):
    try:
        return int(raw)
    except (TypeError, ValueError):
        return None


def aws_row(ev, feed, now):
    arn = checked_id(ev.get("arn"), AWS_ARN)
    if arn is None:
        return None
    region = arn.split(":")[3].lower()
    status = _aws_status(ev.get("status"))
    log = [e for e in ev.get("event_log") or [] if isinstance(e, dict)]
    latest = log[-1] if log else {}
    if _aws_status(latest.get("status")) == 0:
        status = 0
    services = [(_str(ev.get("service")), _str(ev.get("service_name")))]
    impacted = ev.get("impacted_services") or {}
    for key in sorted(impacted, key=str):
        val = impacted[key] if isinstance(impacted[key], dict) else {}
        services.append((_str(key), _str(val.get("service_name"))))
    anywhere = region in ANYWHERE
    shown = "global" if anywhere else region
    parts, codes = [], set()
    for key, name in services:
        code = key.strip().lower()
        for suffix in ("-" + region, "-global") if region else ("-global",):
            if code.endswith(suffix):
                code = code[:-len(suffix)]
        if not code or code in codes:
            continue
        codes.add(code)
        parts.append(Part("%s/%s" % (shown, code), [name] if name else [code], code))
    title = ": ".join(s for s in (_str(ev.get("service_name")).strip(), _str(ev.get("summary")).strip()) if s)
    return Item(arn, title, AWS_IMPACT.get(status, "unknown"), status != 0, status == 0, parts=parts,
                regions=[] if anywhere else [region], texts=[title, _str(latest.get("summary"))],
                anywhere=anywhere)


def read_aws(doc, feed, now):
    if not isinstance(doc, list):
        raise ValueError("the answer is not a list of events")
    return _rows(doc, aws_row, feed, now)


def _rss_items(root):
    chan = root.find("channel") if root.tag == "rss" else None
    if chan is None:
        raise ValueError("the feed has no RSS channel")
    return chan.findall("item")


def _rfc822(raw):
    try:
        return email.utils.parsedate_to_datetime(raw.strip()).astimezone(timezone.utc)
    except (TypeError, ValueError, AttributeError, IndexError):
        return None


def azure_row(it, feed, now):
    """Azure lists active items only. Its ``guid`` is a slug of the title, so a later outage with the
    same title has the same guid: the id adds the item's start (``pubDate``, which stayed put while the
    archived items were updated), so that outage is a new incident."""
    slug = checked_id(it.findtext("guid"), SLUG_ID)
    if slug is None:
        return None
    start = _rfc822(it.findtext("pubDate"))
    iid = "%s.%s" % (slug, start.strftime("%Y%m%dT%H%MZ")) if start is not None else slug
    title = it.findtext("title") or ""
    cats = [c.text for c in it.findall("category") if isinstance(c.text, str) and c.text.strip()]
    desc = html_text(cut_markup(it.findtext("description")))
    # Not seen live (2026-12-02): kept in case Azure ever marks an ended item instead of dropping it.
    resolved = re.match(r"\s*(mitigated|resolved)\b", title, re.I) is not None
    return Item(iid, title, "unknown", True, resolved, parts=[Part(c) for c in cats], texts=[title, desc])


def read_azure(raw, feed, now):
    return _rows(_rss_items(parse_xml(raw)), azure_row, feed, now)


DD_DONE = ("resolved", "completed", "postmortem")
DD_MAINTENANCE = ("scheduled", "in progress", "verifying", "completed")
#: Labels Statuspage (which serves Datadog's status pages) gives an entry that is not a status of its
#: own: "Update" is a follow-up posted without a status change, even after "Resolved". The item's
#: status is the nearest real label below it.
DD_NOT_STATUS = ("update",)
#: An entry's label: the text of a <strong>, whitespace trimmed after the match. The pattern has no
#: open-ended run before a literal, so over a whole (uncut) description each <strong> costs at most
#: 200 characters: linear. A label longer than DD_LABEL_MAX is bold prose, not a status.
DD_LABEL = re.compile(r"<strong>([^<]{1,200})</strong>")
DD_LABEL_MAX = 40


def datadog_row(it, feed, now):
    """Datadog's history.rss: one item per incident, updated in place; the newest update first."""
    guid = (it.findtext("guid") or it.findtext("link") or "").strip()
    m = UUID.search(guid)
    iid = m.group(0) if m else checked_id(guid.rstrip("/").rsplit("/", 1)[-1], SLUG_ID)
    if iid is None:
        return None
    title = it.findtext("title") or ""
    # The newest update is first, so its status is the first <strong> that is a status (an "Update"
    # follow-up is not). Read over the WHOLE description, so a long Update cannot push the real status
    # past the cut (DD_LABEL is bounded and the scan stops at the first status: linear); only the
    # text matched against is cut.
    whole = it.findtext("description") or ""
    status = ""
    for m in DD_LABEL.finditer(whole):
        label = " ".join(m.group(1).split()).lower()
        if label and len(label) <= DD_LABEL_MAX and label not in DD_NOT_STATUS:
            status = label
            break
    desc_raw = cut_markup(whole)
    maintenance = (it.findtext("category") or "").strip().lower() == "maintenance" or status in DD_MAINTENANCE
    resolved = status in DD_DONE
    return Item(iid, title, "maintenance" if maintenance else "unknown", status != "scheduled", resolved,
                maintenance=maintenance, texts=[title, html_text(desc_raw)])


def read_datadog(raw, feed, now):
    return _rows(_rss_items(parse_xml(raw)), datadog_row, feed, now)


READERS = {"statuspage": read_statuspage, "slack": read_slack, "google": read_google, "aws": read_aws,
           "azure": read_azure, "datadog": read_datadog}
XML_KINDS = ("azure", "datadog")


class Feed(object):
    """One URL. ``key`` names it (memo, backoff, the degraded ``sub``); ``base`` is the
    provider[/page|site] its items are keyed under; ``slices`` are the first-look slices this
    profile reads from it: ``base`` for incidents and ``base/maintenance`` for maintenances.
    ``listing``: it lists only what is open, so absence is resolution. ``host``: a Statuspage host
    that answers ``incidents/<id>.json``, for a told incident the list no longer holds."""

    def __init__(self, key, base, provider, kind, url, slices, maintenance=False, label=None, host=None):
        self.key, self.base, self.provider, self.kind, self.url = key, base, provider, kind, url
        self.slices = list(slices)
        self.maintenance = maintenance
        self.label = label
        self.host = host
        self.listing = provider in LISTING or maintenance


def feeds_for(prules, maintenance):
    """The feeds one provider's filter reads, for a profile that does or does not want maintenances."""
    name, kind = prules.name, PROVIDERS[prules.name]
    out = []
    if kind == "statuspage":
        if name == "atlassian":
            targets = [("atlassian/" + p, "%s.status.atlassian.com" % p, ATLASSIAN_PAGES[p]) for p in prules.pages]
        else:
            targets = [(name, STATUSPAGE_HOSTS[name], None)]
        for base, host, label in targets:
            out.append(Feed(base, base, name, kind, "https://%s/api/v2/incidents.json" % host, [base], label=label,
                            host=None if name in INCIDENT_IO else host))
            if maintenance and name not in INCIDENT_IO:
                out.append(Feed(base + "/maintenance", base, name, kind,
                                "https://%s/api/v2/scheduled-maintenances/active.json" % host,
                                [base + "/maintenance"], maintenance=True, label=label))
        return out
    if kind == "datadog":
        bases = [("datadog/" + s, "https://%s/history.rss" % DATADOG_SITES[s]) for s in prules.sites]
    else:
        url = {"slack": SLACK_URL, "aws": AWS_URL, "azure": AZURE_URL}.get(kind) or GOOGLE_URLS[name]
        bases = [(name, url)]
    for base, url in bases:
        out.append(Feed(base, base, name, kind, url, [base] + ([base + "/maintenance"] if maintenance else [])))
    return out


class Read(object):
    """What a feed gave this cycle: its items, how many rows could not be read, or why not at all;
    and since when it has been failing, or partly unreadable."""

    def __init__(self, ok, items=None, detail=None, since=None, bad=0):
        self.ok, self.items, self.detail, self.since, self.bad = ok, items or [], detail, since, bad


class Feeds(object):
    """The cycle's reads, memoised by feed key: two profiles that read one feed in a cycle cost one
    request. ``backoff`` and ``partial`` outlive the cycle (``main()`` keeps them): a feed that failed
    is skipped for BACKOFF_CYCLES, and ``since`` is when its failing, or its unreadable rows, began."""

    def __init__(self, now, backoff=None, partial=None, beat=None):
        self.now = now
        self.backoff = {} if backoff is None else backoff
        self.partial = {} if partial is None else partial
        self.beat = beat
        self._memo = {}
        self._lookups = {}
        self._budget = {}
        self._last_beat = _monotonic()

    def _after(self):
        if self.beat is None or _monotonic() - self._last_beat < BEAT_SECS:
            return
        self._last_beat = _monotonic()
        try:
            self.beat()
        except Exception:
            pass

    def _fetch(self, url, kind, feed):
        body, ctype = http_get(url)
        raw = decode_body(body, ctype)
        doc = raw if kind in XML_KINDS else json.loads(raw)
        return READERS[kind](doc, feed, self.now)

    def get(self, feed):
        if feed.key in self._memo:
            return self._memo[feed.key]
        rec = self.backoff.get(feed.key)
        if rec is not None and rec["wait"] > 0:
            rec["wait"] -= 1
            result = Read(False, detail="not asked, backing off after %d failures: %s" % (rec["fails"], rec["detail"]),
                          since=rec["since"])
        else:
            try:
                items, bad = self._fetch(feed.url, feed.kind, feed)
            except Exception as e:
                detail = describe(e)
                if isinstance(e, urllib.error.HTTPError):
                    e.close()              # it holds the response (and from 3.12 is a temp-file wrapper)
                fails = (rec["fails"] if rec else 0) + 1
                wait = BACKOFF_CYCLES[min(fails, len(BACKOFF_CYCLES)) - 1]
                since = rec["since"] if rec else self.now.timestamp()
                self.backoff[feed.key] = {"fails": fails, "wait": wait, "since": since, "detail": detail}
                note("note: %s not read — %s; skipping it for %d cycle(s)" % (feed.key, detail, wait))
                result = Read(False, detail=detail, since=since)
            else:
                if rec is not None:
                    note("note: %s read again after %d failure(s)" % (feed.key, rec["fails"]))
                    del self.backoff[feed.key]
                if bad:
                    since = self.partial.setdefault(feed.key, self.now.timestamp())
                    note("note: %s: %d row(s) not readable (an id without its format, or a malformed row) "
                         "skipped; until they are, nothing is resolved by its absence here" % (feed.key, bad))
                else:
                    since = self.partial.pop(feed.key, None)
                    if since is not None:
                        note("note: %s reads whole again" % feed.key)
                    since = None
                result = Read(True, items=items, bad=bad, since=since)
            self._after()
        self._memo[feed.key] = result
        return result

    def lookup(self, feed, iid):
        """A told Statuspage incident the list no longer holds, read by its id: the ``Item``, ``"gone"``
        (a 404), or None (this cycle's lookups for the feed are spent, or the read failed). At most
        LOOKUPS_PER_FEED per feed per cycle, shared by every profile."""
        if (feed.key, iid) in self._lookups:
            return self._lookups[(feed.key, iid)]
        if self._budget.get(feed.key, 0) >= LOOKUPS_PER_FEED:
            return None
        self._budget[feed.key] = self._budget.get(feed.key, 0) + 1
        result = None
        try:
            body, ctype = http_get("https://%s/api/v2/incidents/%s.json" % (feed.host, iid))
            doc = json.loads(decode_body(body, ctype))
            inc = doc.get("incident") if isinstance(doc, dict) else None
            items, _ = _rows([inc], statuspage_row, feed, self.now)
            result = items[0] if items and items[0].id == iid else None
        except urllib.error.HTTPError as e:
            e.close()
            result = "gone" if e.code == 404 else None
            if result is None:
                note("note: %s: incident %s not looked up — %s" % (feed.key, iid, describe(e)))
        except Exception as e:
            note("note: %s: incident %s not looked up — %s" % (feed.key, iid, describe(e)))
        self._after()
        self._lookups[(feed.key, iid)] = result
        return result


# --------------------------------------------------------------------------
# one profile's cycle
# --------------------------------------------------------------------------

def _told(seen, key):
    return key + ":new" in seen or key + ":update" in seen


def _outage_told(state, sub):
    """Is ``sub``'s degraded episode open and already announced? ``_degraded._record`` decides what an
    episode is (older shapes included), so this cannot drift from ``reconcile``."""
    episodes = state.get("degraded")
    rec = _degraded._record(episodes.get(sub)) if isinstance(episodes, dict) else None
    return bool(rec and rec["open"] and rec["announced"])


def _sourced(line):
    """A degraded pair names this source: ``type=degraded source=status sub=…``."""
    return re.sub(r"^type=(degraded(?:_recovered)?) ", r"type=\1 source=status ", line, count=1)


def _rank(impact):
    rank = IMPACT_RANK.get(impact)
    return -1 if rank is None else rank


def _hole(state, holes, sub, since, detail, now):
    """A feed not read, or read with rows it cannot read. Under half an hour it is held, neither failed
    nor recovered. Past it, it is a hole, and once that hole has been told it is held again:
    `reconcile` would repeat an open episode every renotify window, and an outage is told once."""
    if now.timestamp() - since >= DEGRADED_AFTER_SECS and not _outage_told(state, sub):
        holes.record(sub, detail)
    else:
        holes.skip(sub, detail)


def park_state(state, now_iso):
    """The profile's whole block is gone (or invalid): every slice is out of the config from now,
    as a provider removed from the block would be. Back within GRACE_SECS nothing is forgotten.
    True when it changed anything."""
    dropped = state.setdefault("dropped", {})
    changed = False
    for sl in state.get("slices") or {}:
        if sl not in dropped:
            dropped[sl] = now_iso
            changed = True
    return changed


def poll_profile(profile, cfg, state, feeds=None, now=None):
    """One cycle for one profile: read its feeds (shared through ``feeds``), seed what is new to it,
    emit, then save. Returns the cycle's holes (``_degraded.Cycle``)."""
    rules, _ = rules_of(cfg)
    holes = _degraded.Cycle()
    if rules is None:
        return holes
    if feeds is None:
        feeds = Feeds(now or datetime.now(timezone.utc))
    now = now or feeds.now
    now_iso = iso(now)
    seen = _seen.ordered_seen(state)
    slices = state.setdefault("slices", {})
    dropped = state.setdefault("dropped", {})
    told = state.setdefault("told", {})
    missing = state.setdefault("missing", {})
    episodes = state.setdefault("degraded", {})
    plan = [(prules, feed) for prules in rules.providers for feed in feeds_for(prules, rules.maintenance)]
    wanted = set(sl for _, feed in plan for sl in feed.slices)
    planned = set(feed.key for _, feed in plan)

    # ---- what left the config: kept GRACE_SECS, then forgotten ------------------------------
    # Aged out FIRST: a whole block parked by main() comes back with every slice wanted again, and
    # one away longer than the grace must be forgotten, as a provider away as long would have been.
    for sl in sorted(s for s, at in dropped.items() if s in slices and _age(at, now) >= GRACE_SECS):
        # Forgotten whole: its seen keys (each slice is its own kind) and what it told go now, before
        # any feed is read, so a feed it shares (Slack's, with its maintenances) cannot resolve one of
        # them by absence this cycle; its absence counts follow at the end of the cycle. Adding it again
        # is a first look like any other.
        del slices[sl]
        for mid in [k for k in seen if _seen.id_kind(k) == sl]:
            del seen[mid]
        for key in [k for k in told if k.split(":", 1)[0] == sl]:
            del told[key]
        note("[%s] %s: out of the config for %d h, forgotten; added again, it seeds afresh"
             % (profile, sl, GRACE_SECS // 3600))
    for sl in slices:
        if sl not in wanted:
            dropped.setdefault(sl, now_iso)
    for sl in [s for s in dropped if s in wanted or s not in slices]:
        del dropped[sl]                    # back within the grace (or forgotten): nothing marked
    for sub in sorted(set(episodes) - planned):
        # A feed not read this cycle is neither failed nor recovered: held while its slice is in the
        # grace, forgotten (silently) with it.
        if sub in slices:
            holes.skip(sub, "not in the config")
        else:
            del episodes[sub]

    for prules, feed in plan:
        read = feeds.get(feed)
        if not read.ok:
            _hole(state, holes, feed.key, read.since, read.detail, now)
            continue
        if read.bad:
            _hole(state, holes, feed.key, read.since, "%d row(s) not readable" % read.bad, now)
        # A first look needs the whole feed: with rows it cannot read, the slice waits to be seeded.
        seeding = [sl for sl in feed.slices if sl not in slices] if not read.bad else []
        present, muted = set(), dict.fromkeys(seeding, 0)
        mine = []
        for item in read.items:
            present.add(item.id)
            sl = feed.base + ("/maintenance" if item.maintenance else "")
            if sl in feed.slices and (sl in slices or sl in seeding):
                mine.append((item, sl))
        # The memory is LRU per slice. Open items are touched LAST, so a cap evicts what is resolved
        # and still listed before what is open (which would otherwise be told again).
        for item, sl in sorted(mine, key=lambda pair: pair[0].open):
            for suffix in STATES:
                _seen.touch_seen(seen, "%s:%s%s" % (sl, item.id, suffix))
        for item, sl in mine:
            key = "%s:%s" % (sl, item.id)
            if sl in seeding:
                # A first look mutes what is OPEN then, for good. One already resolved is left alone: it
                # says nothing while it stays resolved, and if the provider reopens it later that is new
                # trouble, told as new (and from then on an incident like any other).
                if item.open:
                    seen[key + ":mute"] = None
                    muted[sl] += 1
                continue
            if key + ":mute" in seen:
                continue
            was_told = _told(seen, key)
            if item.resolved:
                missing.pop(key, None)
                if was_told and key + ":resolved" not in seen:
                    _, names = judge(prules, rules, item)
                    emit(profile, wake_line(prules.name, item.id, "resolved", item.impact,
                                            names or (told.get(key) or {}).get("c") or [], item.title))
                    seen[key + ":resolved"] = None
                told.pop(key, None)
                continue
            if not item.open:
                continue                   # a Slack or Datadog maintenance not yet started
            ok, names = judge(prules, rules, item)
            if was_told:
                missing.pop(key, None)
                if key + ":resolved" in seen:
                    # Told resolved and open again: the provider reopened it, or its absence from a
                    # listing feed was a glitch. Said once; its real resolution is told later. A new
                    # open period: its ladder starts again at the impact this line tells. Below
                    # min_impact the reopening says nothing yet: it is told (as this line, starting
                    # the period) once its impact reaches min_impact, and if it resolves first nothing
                    # was said to retract. An unknown impact is never held back.
                    if item.impact in IMPACT_RANK and _rank(item.impact) < rules.min_rank:
                        continue
                    emit(profile, wake_line(prules.name, item.id, "update", item.impact,
                                            names or (told.get(key) or {}).get("c") or [], item.title))
                    del seen[key + ":resolved"]
                    told.pop(key, None)
                    told[key] = {"f": feed.key, "s": sl, "t": text(item.title), "i": item.impact,
                                 "c": names[:8], "r": _rank(item.impact)}
                    continue
                info = told.get(key)
                if info is not None:
                    rank = _rank(item.impact)
                    # Its impact rose to a rank above any told this open period and at or above
                    # min_impact: sessions decide same-day notices on impact. `unknown` ranks below
                    # `none`, so unknown -> none is a rise only for a profile with min_impact none.
                    # `r` is the highest rank told in this open period, by the new line, a rise or the
                    # reopen line, so each rank is told at most once a period: a fall and a rise back
                    # say nothing. A reopen starts a new period (above), where a rank told before is
                    # told again.
                    if rank > info["r"] and rank >= rules.min_rank and item.impact in IMPACT_RANK:
                        emit(profile, wake_line(prules.name, item.id, "update", item.impact,
                                                names or info["c"], item.title))
                        info["r"] = rank
                    info.update({"t": text(item.title), "i": item.impact, "c": (names or info["c"])[:8]})
                continue
            if not ok:
                seen[key + ":seen"] = None     # a later change that makes it match is an update
                continue
            word = "update" if key + ":seen" in seen else "new"
            emit(profile, wake_line(prules.name, item.id, word, item.impact, names, item.title))
            seen[key + ":" + word] = None
            told[key] = {"f": feed.key, "s": sl, "t": text(item.title), "i": item.impact, "c": names[:8],
                         "r": _rank(item.impact)}
        # A read with rows it could not read is not clean: a told item missing from it may be one of
        # them, so nothing is resolved by its absence, nor looked up by id.
        gone = [] if read.bad else sorted(k for k, info in told.items()
                                           if info.get("f") == feed.key and k.split(":", 1)[1] not in present)
        if feed.listing:
            # Slack, AWS, Azure and active maintenances list only what is open: a told item gone from
            # GONE_READS clean reads in a row is resolved.
            for key in gone:
                missing[key] = missing.get(key, 0) + 1
                if missing[key] >= GONE_READS:
                    _resolve_absent(profile, prules, key, told, missing, seen)
        elif feed.host and not feed.maintenance:
            # The list holds the 50 newest: a told incident pushed out of it is read by its id.
            for key in gone:
                found = feeds.lookup(feed, key.split(":", 1)[1])
                if found is None:
                    continue
                if found == "gone":
                    missing[key] = missing.get(key, 0) + 1
                    if missing[key] >= GONE_READS:
                        _resolve_absent(profile, prules, key, told, missing, seen)
                    continue
                missing.pop(key, None)
                if found.resolved and key + ":resolved" not in seen:
                    _, names = judge(prules, rules, found)
                    emit(profile, wake_line(prules.name, found.id, "resolved", found.impact,
                                            names or told[key]["c"], found.title))
                    seen[key + ":resolved"] = None
                    del told[key]
        for sl in seeding:
            slices[sl] = now_iso
            note("[%s] %s: first look — %d open remembered, none announced" % (profile, sl, muted[sl]))

    # Each slice is its own kind with its own cap, so a provider reading three pages keeps three
    # times the memory. A key of no slice in the state (none is left once one is forgotten) shares
    # _seen's small bucket.
    caps = dict((sl, SEEN_CAPS.get(sl.split("/", 1)[0], SEEN_CAP_PER_FEED)) for sl in set(slices) | wanted)
    state["seen"] = seen = _seen.new_seen(_seen.prune_seen(seen, caps))
    for key in [k for k in told if not _told(seen, k)]:
        del told[key]                      # its memory aged out: nothing left to resolve against
    for key in list(told)[:max(0, len(told) - TOLD_CAP)]:
        del told[key]                      # oldest told first
    for key in [k for k in missing if k not in told]:
        del missing[key]
    state["since"] = now_iso
    for emit_line, note_line in _degraded.reconcile(holes, episodes, now.timestamp(), promote_after=None):
        if emit_line:  # a silenced repeat is daemon-log only
            emit(profile, _sourced(emit_line))
        note("[%s] %s" % (profile, note_line))
    save_state(profile, state)
    return holes


def _resolve_absent(profile, prules, key, told, missing, seen):
    """A told item gone from its listing (or 404 by id) GONE_READS times in a row: resolved, told from
    what was last known of it. ``:resolved`` stays in ``seen``, so if it comes back open it is
    reopened (an ``update``) rather than lost."""
    info = told.pop(key)
    missing.pop(key, None)
    if key + ":resolved" not in seen:
        emit(profile, wake_line(prules.name, key.split(":", 1)[1], "resolved", info.get("i"),
                                info.get("c") or [], info.get("t")))
        seen[key + ":resolved"] = None


# --------------------------------------------------------------------------
# state
# --------------------------------------------------------------------------

def state_path(profile):
    return os.path.join(STATE_DIR, "%s.json" % profile)


def fresh_state():
    return {"since": None, "slices": {}, "dropped": {}, "seen": _seen.new_seen(), "told": {}, "missing": {},
            "degraded": {}}


def _told_entry(raw):
    if not isinstance(raw, dict) or not isinstance(raw.get("f"), str):
        return None
    names = raw.get("c") if isinstance(raw.get("c"), list) else []
    impact = raw.get("i") if raw.get("i") in IMPACTS else "unknown"
    rank = raw.get("r")
    return {"f": raw["f"], "s": raw.get("s") if isinstance(raw.get("s"), str) else raw["f"],
            "t": raw.get("t") if isinstance(raw.get("t"), str) else "", "i": impact,
            "c": [n for n in names if isinstance(n, str)][:8],
            "r": rank if isinstance(rank, int) and not isinstance(rank, bool) else _rank(impact)}


def _key_ok(key):
    """``<slice>:<id>``, its slice one of a known provider's."""
    return isinstance(key, str) and TOLD_KEY.fullmatch(key) is not None and \
        key.split(":", 1)[0].split("/", 1)[0] in PROVIDERS


def _slice_ok(kind):
    """Is ``kind`` a slice's name: ``<provider>`` or ``<provider>/maintenance``, and for Atlassian and
    Datadog ``atlassian/<page>`` or ``datadog/<site>`` (then optionally ``/maintenance``)? A bare
    ``atlassian`` or ``datadog`` is never one: it is an earlier build's ``<provider>:`` key."""
    parts = kind.split("/") if isinstance(kind, str) else []
    if not parts or parts[0] not in PROVIDERS:
        return False
    rest = parts[1:]
    if parts[0] in ("atlassian", "datadog"):
        names = ATLASSIAN_PAGES if parts[0] == "atlassian" else DATADOG_SITES
        return len(rest) in (1, 2) and rest[0] in names and rest[1:] in ([], ["maintenance"])
    return rest in ([], ["maintenance"])


def _rekeyed(seen, told):
    """Providers whose memory an earlier build of this branch wrote as ``<provider>:<id>`` (before each
    slice had its own kind): a seen key whose kind is no slice (a bare ``atlassian:`` or ``datadog:``),
    or a told key whose prefix is not the slice it records (a maintenance told as ``zoom:<id>``). Such
    a memory cannot be read by slice, so those providers are forgotten and seed afresh, silently, rather
    than tell again what they had muted or told."""
    stale = set()
    for mid in seen:
        kind = _seen.id_kind(mid)
        if kind is not None and not _slice_ok(kind) and kind.split("/", 1)[0] in PROVIDERS:
            stale.add(kind.split("/", 1)[0])
    for key, entry in told.items():                     # keys already checked: a known provider's
        if key.split(":", 1)[0] != entry["s"]:
            stale.add(key.split(":", 1)[0].split("/", 1)[0])
    return stale


def _stamps(raw):
    return dict((k, v) for k, v in raw.items() if isinstance(k, str) and _seen.parse_ts(v) is not None) \
        if isinstance(raw, dict) else {}


def load_state(profile):
    """The saved state, normalised: anything malformed is dropped (a slice so dropped seeds afresh,
    silently). No file is a fresh state. A file that is not a JSON object is moved aside as
    ``<file>.corrupt-<stamp>``, and the fresh state carries ``corrupt`` (in memory only) so the caller
    can say so. A file that exists but cannot be read raises OSError: the caller keeps it and retries,
    and never overwrites it."""
    path = state_path(profile)
    try:
        with open(path, encoding="utf-8") as fh:
            body = fh.read()
    except FileNotFoundError:
        return fresh_state()
    try:
        raw = json.loads(body)
        if not isinstance(raw, dict):
            raise ValueError("not a JSON object")
    except ValueError as e:
        aside = "%s.corrupt-%s" % (path, datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
        try:
            os.replace(path, aside)
        except OSError:
            aside = None
        state = fresh_state()
        state["corrupt"] = "the state file was not a JSON object (%s); %s, and this profile starts again " \
                           "with a silent first look" % (text(str(e), 80), "moved aside as %s" % os.path.basename(aside)
                                                         if aside else "it could not be moved aside")
        return state
    seen = raw.get("seen")
    seen = _seen.new_seen(s for s in seen if isinstance(s, str)) if isinstance(seen, list) else _seen.new_seen()
    told = {}
    for key, value in (raw.get("told").items() if isinstance(raw.get("told"), dict) else ()):
        entry = _told_entry(value)
        if _key_ok(key) and entry is not None:
            told[key] = entry
    missing = dict((k, v) for k, v in (raw.get("missing") or {}).items()
                   if _key_ok(k) and isinstance(v, int) and not isinstance(v, bool) and v > 0) \
        if isinstance(raw.get("missing"), dict) else {}
    slices = _stamps(raw.get("slices"))
    stale = _rekeyed(seen, told)
    if stale:
        def theirs(name):
            return name.split(":", 1)[0].split("/", 1)[0] in stale
        seen = _seen.new_seen(s for s in seen if not theirs(s))
        told = dict((k, v) for k, v in told.items() if not theirs(k))
        missing = dict((k, v) for k, v in missing.items() if not theirs(k))
        slices = dict((k, v) for k, v in slices.items() if not theirs(k))
    state = {"since": raw.get("since") if isinstance(raw.get("since"), str) else None, "slices": slices,
             "dropped": dict((k, v) for k, v in _stamps(raw.get("dropped")).items() if k in slices),
             "seen": seen, "told": told, "missing": missing,
             "degraded": raw.get("degraded") if isinstance(raw.get("degraded"), dict) else {}}
    if stale:
        state["rekeyed"] = sorted(stale)       # in memory only: main() says so in the daemon log
    return state


def save_state(profile, state):
    os.makedirs(STATE_DIR, exist_ok=True)
    path = state_path(profile)
    tmp = path + ".tmp"
    with open(tmp, "w") as fh:
        json.dump({"since": state.get("since"), "slices": state.get("slices", {}),
                   "dropped": state.get("dropped", {}),
                   "seen": list(state.get("seen") or ()), "seen_v": _seen.SEEN_V,
                   "told": state.get("told", {}), "missing": state.get("missing", {}),
                   "degraded": state.get("degraded", {}), "build": BUILD}, fh)
    os.replace(tmp, path)


def heartbeat(profile, state):
    """Between cycles: touch the state file, which is what the watchdog reads. Its content (and so
    ``since``) is the last completed cycle's. No file yet: write one."""
    try:
        os.utime(state_path(profile), None)
    except OSError:
        save_state(profile, state)


# --------------------------------------------------------------------------
# the loop
# --------------------------------------------------------------------------

def jitter():
    return random.uniform(0, JITTER_SECS)


def next_delay():
    return POLL_SECS + jitter()


def first_due(states, profiles, now):
    """When the first cycle after a start is due: POLL_SECS after the oldest profile's last completed
    cycle (so a crash loop does not hammer the status pages), at once for one never polled."""
    due = []
    for profile in profiles:
        since = _seen.parse_ts(states[profile].get("since"))
        if since is None:
            return now
        due.append(since.timestamp() + POLL_SECS)
    return min(due) if due else now


def _say(profile, line):
    """An ``error:`` line for the profile's log; a failure to write it is daemon-log only."""
    try:
        emit(profile, line)
    except Exception as e:
        note("note: [%s] could not write to its log: %s" % (profile, e))


def main():
    note("status daemon starting build=%s" % _build.render(BUILD))
    states, warned, attempted, parked = {}, set(), set(), set()
    backoff, partial = {}, {}
    failures, next_poll = 0, None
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
            cfg = pcfg.get("status") if isinstance(pcfg, dict) else None
            rules, problems = rules_of(cfg)
            for problem in problems:
                if (profile, problem) not in warned:
                    # Once per (profile, problem) per start, in the daemon log and the profile's: a
                    # misspelled provider is otherwise silence.
                    warned.add((profile, problem))
                    note("note: [%s] status: %s" % (profile, problem))
                    _say(profile, "error: status: %s" % text(problem, 300))
            if rules is None:
                if profile not in parked:
                    # The block is gone or invalid: what it had seeded is out of the config from now,
                    # and kept GRACE_SECS, as for a provider removed from a block.
                    try:
                        state = states.pop(profile, None)
                        if state is None and os.path.exists(state_path(profile)):
                            state = load_state(profile)
                            state.pop("corrupt", None)
                            state.pop("rekeyed", None)
                        if state is not None and park_state(state, iso(datetime.now(timezone.utc))):
                            save_state(profile, state)
                        parked.add(profile)
                    except OSError as e:
                        note("note: [%s] state not parked (%s); trying again next tick" % (profile, e))
                continue
            parked.discard(profile)
            if profile not in states:
                try:
                    state = load_state(profile)
                except OSError as e:
                    note("note: [%s] state file unreadable (%s); kept as it is, trying again next tick"
                         % (profile, e))
                    continue
                corrupt = state.pop("corrupt", None)
                if corrupt:
                    note("note: [%s] %s" % (profile, corrupt))
                    _say(profile, "error: status: %s" % text(corrupt, 300))
                rekeyed = state.pop("rekeyed", None)
                if rekeyed:
                    note("note: [%s] state written by an earlier build (keys by provider, not slice): %s "
                         "forgotten, and seeding afresh silently" % (profile, ", ".join(rekeyed)))
                states[profile] = state
                note("[%s] %s" % (profile, "first run — seeding baseline" if not state["since"] else "resumed"))
                # The file carries THIS build from the start, not from the
                # first cycle, so `just fleet` never reads a restarted daemon by its old marker.
                try:
                    save_state(profile, state)
                except Exception as e:
                    note("note: [%s] state not written at start: %s" % (profile, e))
            active[profile] = cfg

        now = time.time()
        if next_poll is None:
            next_poll = first_due(states, active, now)
        unseeded = [p for p in active if p not in attempted and not states[p].get("since")]
        if active and (now >= next_poll or unseeded):
            def beat(names=tuple(active)):
                for name in names:
                    heartbeat(name, states[name])
            feeds = Feeds(datetime.now(timezone.utc), backoff=backoff, partial=partial, beat=beat)
            failed = None
            for profile, cfg in active.items():
                attempted.add(profile)
                try:
                    poll_profile(profile, cfg, states[profile], feeds)
                except Exception as e:
                    failed = "cycle failed for %s: %s" % (profile, e)
                    note("note: " + failed)
            if failed:
                failures += 1
                if failures == 3:
                    for p in active:
                        _say(p, "error: status polling failing repeatedly — last: %s" % text(failed, 400))
            else:
                if failures >= 3:
                    note("note: polling recovered after %d failures" % failures)
                failures = 0
            next_poll = time.time() + next_delay()
        else:
            for profile in active:
                try:
                    heartbeat(profile, states[profile])
                except Exception as e:
                    note("note: [%s] heartbeat failed: %s" % (profile, e))
        time.sleep(max(1, min(TICK_SECS, next_poll - time.time())))


if __name__ == "__main__":
    main()
