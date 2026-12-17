#!/usr/bin/env python3
"""Watchtower darkseat — mails the operator when a seat stops handling its wakes.

Every other daemon here writes into a profile's own logs, and the watchdog's warnings land there
too. That covers a dead DAEMON. It cannot cover a dead SEAT: a session that is signed out, has
crashed, or sits blocked on a prompt stops reading its logs, Watchtower keeps queuing every wake
for it, and nothing tells the operator, because the one place every warning goes is the log of the
session that has stopped reading. Relaying the alarm through ANOTHER seat does not close the gap: a
host-wide cause, such as a Claude sign-out on the host, takes every seat dark at the same moment.
This daemon involves no Claude session at all: it mails the operator directly.

What it measures, per profile with a ``darkseat`` block: the oldest UNACTIONED event, which means
exactly what ``just unactioned`` (``hooks/wt_acted.py --list``) lists, read through the same
function (``wt_acted.read_unactioned``), so the alarm and the listing a seat clears from cannot
disagree. Its age is read from the event line's own ``ts=``, which every daemon's ``emit`` appends
last. The profile is DARK when that age is at or above ``after_minutes`` (default 120). Sources in
``ignore_sources`` are neither aged nor counted. A profile with no acted cursor yet
(``<state>/<profile>/acted.json`` missing) is FRESH, not dark: nothing is judged and nothing is
sent. An unreadable cursor reads as empty, exactly as the listing reads it, and the mail says so.

What it sends, through the Inbox API (``POST {api_url}/v1/inboxes/{inbox_id}/messages``, Bearer
key, ``Idempotency-Key``): one ``dark`` notice per episode, a ``reminder`` every
``renotify_minutes`` (default 360) while it stays dark, and one ``recovered`` notice when no
unactioned event is older than the threshold. Plain text, ``[Watchtower]`` subject prefix. A mail
carries the source, type, ``name`` and timestamps of events, and counts — never any other text
from an event line, which can be attacker-influenced (a mail subject, a PR title).

Delivery is idempotent and retried:

- The episode's ``onset`` (the epoch of the cycle that first found it dark) is saved the cycle it
  is found, before anything is sent. Every notice of the episode is keyed
  ``wt-darkseat-<profile>-<onset>-<kind><n>``, ``n`` its number within the episode.
- A notice is built ONCE: its payload is saved with the state before the first attempt and every
  retry sends those exact bytes, because the API replays a key's answer only for an identical body
  (the same key with another body is a 409 conflict). A same-key retry, after a restart or a lost
  answer, therefore never sends a second mail by itself. A notice can still go twice: when the
  API's own send fails after the mail provider took the mail, it answers the 502 marked
  ``outcome: unknown`` (below), which spends the key, and the notice is built again under a new
  key; a key in flight past the bound, and a disk that refuses writes, can do the same.
- One request per address. The API refuses a whole send when any one address in it is suppressed,
  and it suppresses an address by itself after a hard bounce or a complaint, so one request to every
  address would let one refused address silence the alarm for all of them, with no config change.
  Each address of a notice gets its own request and key: with one address the notice's own key (a
  notice saved by an older build, as one request, finishes under its key and bytes), with more the
  notice's key and ``-<tag>``, the first 10 hex digits of the SHA-256 of the address in lower case
  (``address_tag``; never the address). The rules below apply to each address's key, and each
  address has its own wait. An address that has the notice is never sent it again; only the others
  retry. A notice counts as delivered (the episode advances) once any address has it; the rest keep
  trying until it no longer fits or the next notice is due, which goes to every address. A recovery
  that reached any address closes the episode, which is kept only while the rest still have the
  recovery to get, or until the profile is dark again (a new episode). An address that keeps
  failing is named, in the logs and ``just status``, by its position in ``to``
  (``recipient 2 of 2``), never by address.
- What the Inbox API does with a key, which the rules below rely on: the same key with the same
  body replays the first request's answer; the same key with a different body is a 409
  ``idempotency_conflict``; a retry that lands while the first request with the key is still
  running is a 409 ``idempotency_in_flight``. After a failed send, a refusal the API knows sent
  nothing (a list block, 422, or a provider refusal it recognizes) RELEASES the key, so a same-key
  retry is a real retry; a send failure whose outcome it cannot know (the mail provider may have
  taken the mail) STORES its 502 on the key, marked ``error.details.outcome: "unknown"``, and
  REPLAYS it to every retry with the key for as long as it keeps the key.
- The episode advances (``sent``, ``last_kind``, ``last_sent``) only on a 2xx (to any address). A
  failure is noted (no secret). The third failed attempt in a row (a cycle with a failed request is
  one attempt, however many addresses failed in it; a 2xx in the same cycle ends the streak before,
  so that cycle starts a new one at 1) is told ONCE per streak as an ``error: darkseat:`` line in
  ``<profile>-darkseat.log``, which the seat's queue and ``just unactioned`` carry; the streak is the
  episode's, so a notice built again does not restart it, and only a 2xx ends it.
  ``just status`` shows an open episode and a notice not yet delivered, so the operator's own glance
  sees a failing send path too.
- No answer (a timeout): the same key next cycle, the safe way to learn what became of a request
  that may have reached the API. A hung API costs up to ``SEND_TIMEOUT_SECS`` (20 s) per address per
  profile each cycle.
- A 5xx: a 502 marked ``outcome: unknown``, or a second 5xx on one key, spends the key, and the
  notice is built again under the next number; a first unmarked 5xx gets one same-key retry, even
  after a timeout (only unknown-outcome failures are stored and marked, so an unmarked 5xx is never
  a replay). Either way the next attempt waits, doubling from ``BACKOFF_FIRST_SECS`` to
  ``BACKOFF_5XX_MAX_SECS``, and no answer, an in-flight 409, a 408 or a 425 in between leaves that
  wait in place. A stored 502 retried on its own key would be replayed forever, and the alarm would
  never go out.
- A 409 is read by its ``error.code``. ``idempotency_in_flight``: the first request with this key is
  still running, so the notice is kept and the same key goes again next cycle (a new key could send
  the mail twice), unless it stays in flight past ``IN_FLIGHT_STUCK_SECS`` (a safety net: on the API
  above no key stays in flight for long), when the notice is built again. A 422 restarts that clock:
  the key was released, so a later in-flight answer is a new request. ``idempotency_conflict``, or a
  409 with no readable code: the key is held for another body, so the notice is built again under a
  new number.
- A refusal that retrying cannot fix (a 4xx but 408, 409, 425) and a 429 wait before the next
  attempt: the answer's ``Retry-After`` when it gives one, else a wait doubling from
  ``BACKOFF_FIRST_SECS`` (never less); either held to ``BACKOFF_MAX_SECS``, so the alarm always tries
  again. A corrected address or a new key or URL is tried at once. A wait, after a refusal or a 5xx,
  holds for the next notice of any kind and keeps doubling across a flapping seat's flips; only the
  recovery notice skips a dark or reminder notice's wait. The wait is kept in memory only.
- A notice built and retried for hours keeps its bytes, so its age is the age when it was built
  (its "as of" line says when). A disk that refuses writes still sends (an alarm beats a dedupe):
  nothing the daemon writes before a send (its own log, the state, the profile's log) can end the
  cycle, since ``note`` swallows a refused write (were the print to raise OSError on a full disk,
  the daemon would exit before the mail went). After a restart on such a disk a notice can go
  again: under its key, which the API answers from its record, or under a new onset.
- A notice that no longer fits is dropped unsent: a dark or reminder notice once the profile has
  cleared, a recovery once it is dark again. A notice whose ``to`` or ``from_display_name`` the
  config has since changed is built again under the next number (so a corrected address is used at
  once), for every address that does not have it yet. A notice always takes the next number, so a
  key is never reused for another body. A recovery states the time the profile was first found
  clear (``cleared``, saved with the episode), however late it is built: one built again days later
  for a corrected address would otherwise report the days between as dark.

Keys: ``darkseat.api_key``, else the per-inbox key for ``darkseat.inbox_id`` in the profile's
``inbox`` block, else that block's ``api_key`` (the ``inbox_wake`` order); ``api_url`` defaults to
the inbox block's. ``darkseat.api_url`` goes only with ``darkseat.api_key``: a key from the inbox
block only ever goes to the inbox block's URL, and an own URL without an own key parks. A missing
or placeholder key PARKS the profile: a note, no state file and no network call, and the watchdog
classifies it parked from the same function (``parked_reason``). A key is read into one request
header in-process: never printed, logged, saved or put on a command line, and only ever sent to an
``https://`` URL, with redirects refused (urllib would carry the ``Authorization`` header to
wherever a redirect points).

State, ``~/.local/state/watchtower/darkseat/<profile>.json``: the episode (onset, oldest event
stamp at onset, notice numbers, sent count, last notice kind and time, the pending notice with each
address's request and the state of its key) plus ``since`` and ``build``. It is rewritten every
completed cycle, so it is also this source's watermark: the watchdog covers a dead or wedged
darkseat daemon like any other source. The state is held in memory between cycles and loaded from
disk only when a profile is first seen, so a disk that refuses writes costs a restart's memory,
never a mail every cycle.

Config (per profile)::

    "darkseat": {
      "to": ["operator@acme.example"],
      "inbox_id": "<uuid of the sending inbox>",
      "after_minutes": 120,
      "renotify_minutes": 360,
      "ignore_sources": [],
      "from_display_name": "Watchtower"
    }
"""
import collections
import email.utils
import hashlib
import json
import math
import os
import re
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

import _build  # sibling module; the daemons dir is sys.path[0] when run as a script

DAEMONS_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_DIR = os.path.dirname(DAEMONS_DIR)
#: hooks/ holds the definition of "unactioned". Imported, not copied (see the module docstring).
#: Appended, so nothing in it can shadow a standard module.
HOOKS_DIR = os.path.join(REPO_DIR, "hooks")
if HOOKS_DIR not in sys.path:
    sys.path.append(HOOKS_DIR)
import wt_acted  # noqa: E402

#: What bytes this process is running, logged on start and saved with the state.
BUILD = _build.describe(__file__)

CONFIG_PATH = os.path.expanduser("~/.config/watchtower/config.json")
#: The state root holds the seats' acted cursors (``<root>/<profile>/acted.json``), read only.
STATE_ROOT = os.path.expanduser("~/.local/state/watchtower")
STATE_DIR = os.path.join(STATE_ROOT, "darkseat")
LOG_DIR = os.path.expanduser("~/Library/Logs/watchtower")
POLL_SECS = 60
DEFAULT_AFTER_MIN = 120
DEFAULT_RENOTIFY_MIN = 360
SEND_TIMEOUT_SECS = 20
#: The failed attempts of one notice after which it is told on the profile log, once — the same
#: three the other daemons promote a failing poll at.
FAILURES_TOLD_AT = 3
PLACEHOLDERS = (None, "", "PASTE-KEY-HERE", "PASTE-TOKEN-HERE")
#: The wait after a refusal (a 4xx but 408, 409, 425) or a 429, and after a 5xx: doubled each time
#: from BACKOFF_FIRST_SECS, never less, and held at its cap, so the alarm always tries again. A
#: Retry-After the API sends is used instead, held to the same cap. Kept in memory: a restart tries
#: at once.
BACKOFF_FIRST_SECS = 120
BACKOFF_MAX_SECS = 1800
#: The cap after a 5xx. After a marked 502 or a second 5xx on one key, the wait is followed by a
#: send under a NEW key, so while the mail provider fails it is the gap between real attempts at the
#: mail; after a first unmarked 5xx it is followed by the one same-key retry. A Retry-After on a 5xx
#: is never taken below BACKOFF_FIRST_SECS: a marked 502 with ``Retry-After: 5`` would otherwise make
#: a new key, a possible mail, every cycle.
BACKOFF_5XX_MAX_SECS = 900
#: The API answers 409 ``idempotency_in_flight`` while the first request with a key is still running.
#: At a 60 s cycle that is, in steady state, an attempt that timed out still running a minute or more
#: later, and the same key is retried next cycle. The API as the module docstring describes it leaves
#: no key in flight for long: a failed send either releases its key or stores a 502 on it. This bound
#: is the safety net for one that does stay in flight (an API without that behavior, a request that
#: died mid-flight): past it, counted from the key's first in-flight answer and reset only by a 422
#: (the key was released: a later in-flight answer is a new request), the notice is built again
#: under a new key, and a duplicate mail beats a day with no alarm.
IN_FLIGHT_STUCK_SECS = 900
_ERROR_CODE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
#: ``Retry-After`` delta-seconds: ASCII digits, at most nine (31 years; the wait is capped anyway).
#: ``str.isdigit`` alone takes ``²`` and other digits ``int`` rejects, and on 3.11+ a 4301-digit
#: value passes it and then hits the int-string limit.
_RETRY_AFTER_DIGITS = re.compile(r"^[0-9]{1,9}$")

#: Every daemon's ``emit`` ends a line with `` ts=<UTC second>Z``; text before it can be anyone's.
_TS = re.compile(r"\sts=(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ)$")
#: The type is the line's first token, written by the daemon. Lower-case words only: no dot, no
#: slash, no colon, so nothing that reaches a mail through it can be a link.
_TYPE = re.compile(r"type=([a-z][a-z0-9_]{0,39})(?=\s|$)")
#: ``name=`` only as the token straight after the type (``type=cron name=…``, the schedule
#: daemon's line, whose names come from the config), so a ``name=`` inside a title is never read.
_NAME = re.compile(r"type=[a-z][a-z0-9_]{0,39} name=([A-Za-z0-9_-]{1,64})(?=\s|$)")
_SOURCE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
_CLIENT_ID_UNSAFE = re.compile(r"[^A-Za-z0-9._-]")
_SAFE_TOKEN = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")

Oldest = collections.namedtuple("Oldest", "epoch source type name ts")
#: ``cursor``: ``missing`` | ``ok`` | ``unreadable``. ``counts``: source -> open events.
#: ``firsts``: source -> the oldest stamp among them. ``undated``: open events with no readable
#: ``ts=`` (counted, never aged). ``oldest``: an ``Oldest``, or None.
Survey = collections.namedtuple("Survey", "cursor counts firsts undated oldest")
Settings = collections.namedtuple("Settings", "to after renotify ignore display")


def note(line):
    """A line on the daemon log (stdout). Never raises: the log is on the same disk as the state, and on
    a full disk the print raises OSError, which would end the cycle and the daemon before the mail
    went. A disk that refuses writes still sends."""
    try:
        try:
            print(line, flush=True)
        except UnicodeEncodeError:
            # As every daemon here does: a line the stream cannot encode is printed as its ascii().
            print(ascii(line), flush=True)
    except (OSError, ValueError):
        # A full disk (OSError), or a closed stream (ValueError): the line is lost, the alarm is not.
        pass


def now_ts():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def emit(profile, line):
    """An ``error:`` line on the profile's own log — the seat's queue, read when it comes back."""
    os.makedirs(LOG_DIR, exist_ok=True)
    # errors="replace", as every daemon's emit, so a lone surrogate costs a "?", not the line.
    with open(os.path.join(LOG_DIR, "%s-darkseat.log" % profile), "a", errors="replace") as fh:
        fh.write("%s ts=%s\n" % (line, now_ts()))


def host():
    return socket.gethostname()


def iso(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def span(secs):
    """``Xh Ym``: hours past 24 stay hours, so one unit reads at a glance."""
    minutes = max(0, int(secs)) // 60
    return "%dh %dm" % (minutes // 60, minutes % 60)


# --------------------------------------------------------------------------
# config
# --------------------------------------------------------------------------

def recipients(block):
    """``to`` as a list of non-empty strings; a single string is one recipient. An address named twice
    (in any case) is kept once: each address gets its own request, keyed by the address in lower case."""
    if not isinstance(block, dict):
        return []
    to = block.get("to")
    if isinstance(to, str):
        to = [to]
    if not isinstance(to, list):
        return []
    out, seen = [], set()
    for a in to:
        if isinstance(a, str) and a.strip() and a.strip().lower() not in seen:
            seen.add(a.strip().lower())
            out.append(a.strip())
    return out


def configured(block):
    """Is this ``darkseat`` block one the daemon watches? Asked by the watchdog too."""
    return bool(recipients(block))


def _finite_minutes(value):
    """A number of minutes, at least 1, whose seconds are a finite float. ``json.load`` reads NaN
    and Infinity, and either one (or a number whose seconds overflow) would make every cycle raise."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    try:
        secs = float(value) * 60
    except OverflowError:
        return False
    return math.isfinite(secs) and value >= 1


def _minutes(block, key, default, problems):
    value = block.get(key, default)
    if not _finite_minutes(value):
        problems.append("%s=%r is not a finite number of minutes >= 1; using %d" % (key, value, default))
        return default * 60
    return int(value * 60)


def settings(block):
    """``(Settings, problems)``. A bad value falls back to its default and is reported, so a typo
    never silences the alarm."""
    problems = []
    after = _minutes(block, "after_minutes", DEFAULT_AFTER_MIN, problems)
    renotify = _minutes(block, "renotify_minutes", DEFAULT_RENOTIFY_MIN, problems)
    ignore = block.get("ignore_sources") or []
    if not isinstance(ignore, list) or not all(isinstance(s, str) for s in ignore):
        problems.append("ignore_sources is not a list of source names; ignoring nothing")
        ignore = []
    display = block.get("from_display_name")
    if display is not None and not (isinstance(display, str) and display.strip()):
        problems.append("from_display_name is not a non-empty string; the inbox's own name is used")
        display = None
    return Settings(recipients(block), after, renotify, frozenset(ignore),
                    display.strip() if display else None), problems


class Parked(Exception):
    """No usable send target: the profile is parked with a note. The message never holds a key."""


class Target(object):
    """Where a notice goes, and the key it goes with. Its repr withholds the key."""

    __slots__ = ("url", "key")

    def __init__(self, url, key):
        self.url, self.key = url, key

    def __repr__(self):
        return "Target(%r, key=<withheld>)" % self.url


def _usable(key):
    return key not in PLACEHOLDERS and not (isinstance(key, str) and not key.strip())


def send_target(pcfg):
    """The profile's ``Target``, or ``Parked``. Key order: ``darkseat.api_key``; the per-inbox key
    for ``darkseat.inbox_id`` in the profile's ``inbox`` block; that block's ``api_key``. A level
    that is absent or a placeholder falls through to the next (lenient, as ``inbox_wake``).

    The key and the URL are chosen TOGETHER: ``darkseat.api_url`` is used only with
    ``darkseat.api_key``, and a key from the inbox block only ever goes to ``inbox.api_url``, the
    URL it was set up for. An own URL without an own key parks, rather than hand the inbox block's
    key to another host."""
    block = pcfg.get("darkseat") if isinstance(pcfg.get("darkseat"), dict) else {}
    inbox = pcfg.get("inbox") if isinstance(pcfg.get("inbox"), dict) else {}
    inbox_id = block.get("inbox_id")
    if not isinstance(inbox_id, str) or not inbox_id.strip():
        raise Parked("darkseat.inbox_id is not set")
    inbox_id = inbox_id.strip()
    key = block.get("api_key")
    if block.get("api_url") not in (None, ""):
        if not _usable(key):
            raise Parked("darkseat.api_url is set without a usable darkseat.api_key; the inbox block's "
                         "key is only ever sent to inbox.api_url, so set both, or neither")
        api_url = block.get("api_url")
    else:
        if not _usable(key):
            entry = (inbox.get("inboxes") or {}).get(inbox_id) if isinstance(inbox.get("inboxes"), dict) else None
            key = entry.get("api_key") if isinstance(entry, dict) else None
        if not _usable(key):
            key = inbox.get("api_key")
        if not _usable(key):
            raise Parked("no usable api_key: darkseat.api_key, the inbox block's key for darkseat.inbox_id "
                         "and inbox.api_key are each missing or a placeholder")
        api_url = inbox.get("api_url")
    if not isinstance(key, str) or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in key):
        # http.client names a bad header VALUE in its error, so such a key would reach a log.
        raise Parked("the api_key is not one line of printable text")
    if not isinstance(api_url, str) or not api_url.strip():
        raise Parked("no api_url: set the profile's inbox.api_url, or darkseat.api_url with darkseat.api_key")
    api_url = api_url.strip().rstrip("/")
    if not api_url.lower().startswith("https://"):
        raise Parked("api_url is not https://, and the key is only ever sent over TLS")
    return Target("%s/v1/inboxes/%s/messages" % (api_url, urllib.parse.quote(inbox_id, safe="")), key)


def parked_reason(pcfg):
    """Why this profile cannot send, or None. The watchdog's credential question, asked of the
    daemon's own resolution so the two cannot disagree. Never returns or names a key."""
    try:
        send_target(pcfg)
    except Parked as why:
        return str(why)
    return None


# --------------------------------------------------------------------------
# the seat's queue
# --------------------------------------------------------------------------

def _stamp_of(text):
    m = _TS.search(text)
    if not m:
        return None, None
    try:
        when = datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None, None
    return when.timestamp(), m.group(1)


def _type_and_name(event):
    if event.kind == "error":
        return "error", None
    t = _TYPE.match(event.text)
    n = _NAME.match(event.text)
    return (t.group(1) if t else "?"), (n.group(1) if n else None)


def survey(profile, ignore=frozenset()):
    """What the seat has left open, as ``just unactioned`` lists it, reduced to stamps and counts."""
    _cursor, cstate, _view, shown = wt_acted.read_unactioned(LOG_DIR, STATE_ROOT, profile)
    counts, firsts, undated, oldest = {}, {}, 0, None
    for source in sorted(shown):
        if source in ignore:
            continue
        label = source if _SOURCE.fullmatch(source) else "?"
        for event in shown[source]:
            counts[label] = counts.get(label, 0) + 1
            epoch, ts = _stamp_of(event.text)
            if epoch is None:
                undated += 1
                continue
            if label not in firsts or epoch < firsts[label][0]:
                firsts[label] = (epoch, ts)
            if oldest is None or epoch < oldest.epoch:
                etype, name = _type_and_name(event)
                oldest = Oldest(epoch, label, etype, name, ts)
    return Survey(cstate, counts, {s: ts for s, (_e, ts) in firsts.items()}, undated, oldest)


def judge(sv, now, after):
    """``fresh`` (no cursor yet: not judged), ``dark`` (oldest open event at or past the
    threshold), or ``clear``."""
    if sv.cursor == "missing":
        return "fresh"
    if sv.oldest is not None and now - sv.oldest.epoch >= after:
        return "dark"
    return "clear"


# --------------------------------------------------------------------------
# the notices
# --------------------------------------------------------------------------

def client_id(profile, onset, kind, n):
    return "wt-darkseat-%s-%d-%s%d" % (_CLIENT_ID_UNSAFE.sub("_", profile), onset, kind, n)


def _event(o):
    return "%s type=%s%s, stamped %s" % (o.source, o.type, " name=%s" % o.name if o.name else "", o.ts)


def _counts(sv, s):
    total = sum(sv.counts.values())
    out = ["Unactioned events per source (%d in all):" % total]
    width = max([len(src) for src in sv.counts] or [0])
    for src in sorted(sv.counts):
        out.append("  %-*s %4d  oldest %s" % (width, src, sv.counts[src], sv.firsts.get(src) or "undated"))
    if sv.undated:
        out.append("  (%d without a readable timestamp: counted, not aged)" % sv.undated)
    if s.ignore:
        out.append("Not counted (ignore_sources): %s" % ", ".join(sorted(s.ignore)))
    return out


def _cursor_line(sv):
    if sv.cursor == "unreadable":
        return ("Acted cursor: UNREADABLE, so every event in the logs reads as open and `just acted` "
                "refuses until it is repaired or removed.")
    return "Acted cursor: ok"


def render(kind, profile, sv, s, ep, now, here):
    """``(subject, text)`` for one notice. Built from stamps, counts and config only."""
    after_min = s.after // 60
    checks = ["Checks, on %s:" % here,
              "  tmux ls",
              "  cd %s && just unactioned %s" % (REPO_DIR, profile),
              "  Then look at the session: is it signed out (/login), crashed, or blocked on a prompt?"]
    footer = ["",
              "Watchtower darkseat on %s, as of %s. This mail carries the source, type, name and "
              "timestamps of events and counts only, never their text." % (here, iso(now))]
    if kind in ("dark", "reminder"):
        age = span(now - sv.oldest.epoch)
        subject = "[Watchtower] %s: wakes %sunhandled for %s" % (
            profile, "still " if kind == "reminder" else "", age)
        lead = ("The Watchtower profile %s has a wake nobody has handled for %s (the threshold is "
                "%d min). Its session may be signed out (/login), crashed, or blocked on a prompt."
                % (profile, age, after_min))
        if kind == "reminder":
            lead = ("Reminder %d: the Watchtower profile %s is still dark. Its oldest unhandled wake is "
                    "%s old (the threshold is %d min)." % (ep["sent"], profile, age, after_min))
        text = [lead, "",
                "Host: %s" % here,
                "Oldest unactioned: %s" % _event(sv.oldest),
                _cursor_line(sv), ""] + _counts(sv, s) + [""] + checks + [
                "",
                "First found dark at %s. A reminder follows every %d min while it stays dark, and one "
                "notice when it clears." % (iso(ep["onset"]), s.renotify // 60)] + footer
    else:
        # The outage ends when the profile was first found clear (``cleared``), not when this notice is
        # built: a recovery built again days later, for an address corrected then, would otherwise
        # report the days between as dark (a 10-minute outage would read as 72 hours). Only a state
        # with no clear time (none to read, see ``_clean_episode``) uses ``now``.
        clear_at = ep.get("cleared")
        if clear_at is None:
            clear_at = now
        dark_for = span(clear_at - ep["onset"])
        subject = "[Watchtower] %s: wakes handled again after %s" % (profile, dark_for)
        text = ["The Watchtower profile %s is handling its wakes again: no unactioned wake is older "
                "than %d min." % (profile, after_min), "",
                "Host: %s" % here,
                "Dark for %s: first found dark at %s, found clear at %s." % (
                    dark_for, iso(ep["onset"]), iso(clear_at)),
                "Its oldest unhandled wake then was stamped %s." % (ep.get("oldest") or "?"),
                "Notices this episode before this one: %d." % ep["sent"],
                _cursor_line(sv), ""] + _counts(sv, s) + footer
    return subject, "\n".join(text) + "\n"


def build_payload(kind, profile, sv, s, ep, now):
    """The notice as built, to every recipient. It is never sent as it is: each address gets its own
    request (``request_body``)."""
    subject, text = render(kind, profile, sv, s, ep, now, host())
    payload = {"to": list(s.to), "subject": subject, "text": text,
               "client_id": client_id(profile, ep["onset"], kind, ep["seq"])}
    if s.display:
        payload["from_display_name"] = s.display
    return payload


def address_tag(address):
    """A short stable tag for one address: the first 10 hex digits of the SHA-256 of the address in
    lower case. It names the address in a key, which is a request header and is logged, so the address
    itself never is. An address that is not valid Unicode (a lone surrogate, which JSON can carry) is
    hashed as it stands (``surrogatepass``): a strict encoding would raise, and one such address
    would stop the notice to every address."""
    return hashlib.sha256(address.strip().lower().encode("utf-8", "surrogatepass")).hexdigest()[:10]


def request_body(payload, i):
    """The request to the ``i``-th address of a notice: the notice with that one address in ``to``,
    under its own key (the API refuses a whole send when any one address in it is suppressed, and it
    suppresses an address by itself after a hard bounce or a complaint, so one request to every
    address would let one refused address silence the alarm for all of them).

    With one address the key is the notice's own, exactly as before per-address sends, so a notice
    saved by an older build finishes under its key and bytes. With more, it is the notice's key and the
    address's tag (``address_tag``), so each address's key is stable across restarts and distinct."""
    to = payload["to"]
    body = dict(payload)
    body["to"] = [to[i]]
    if len(to) > 1:
        body["client_id"] = "%s-%s" % (payload["client_id"], address_tag(to[i]))
    return body


def _fresh_send(payload, i):
    """One address's delivery of a notice: its request, kept so that every retry sends those bytes,
    whether it is ``done`` (a 2xx) or ``spent`` (its key can no longer deliver), and the state of its
    key (the rules of the module docstring, per key)."""
    return {"body": request_body(payload, i), "done": False, "spent": False, "attempts": 0,
            "last_error": None, "in_flight_since": None, "fivexx": 0}


def _to(i, n):
    """`` to recipient i of n`` for a note about one address of several; nothing when there is one,
    so a one-address profile's lines read as they always did. A position, never the address."""
    return "" if n == 1 else " to recipient %d of %d" % (i + 1, n)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect. urllib's handler carries the request's headers, ``Authorization``
    included, to whatever host a redirect names; refused, the 3xx is raised as an ``HTTPError``."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


OPENER = urllib.request.build_opener(_NoRedirect)


def _detail(response_body):
    """``id=… status=…`` from a send's answer, for the daemon log: safe tokens only."""
    try:
        body = json.loads(response_body.decode("utf-8"))
    except Exception:
        return ""
    if not isinstance(body, dict):
        return ""
    parts = []
    for k in ("id", "status"):
        v = body.get(k)
        if isinstance(v, str) and _SAFE_TOKEN.fullmatch(v):
            parts.append("%s=%s" % (k, v))
    return " ".join(parts)


#: What one send came back with. ``status``: the HTTP code, or None when no answer came. ``code``:
#: the API's ``error.code`` (``idempotency_in_flight``, ``idempotency_conflict``, ``rate_limited``,
#: …) when the answer carried a readable one, else None. ``retry_after``: seconds the answer asked
#: for (its ``Retry-After``, else ``error.details.retry_after_seconds``), else None. ``outcome``:
#: ``error.details.outcome`` when it is a plain token: ``unknown`` marks the 502 the API stores on a
#: key when it cannot know whether the mail went, and replays to every retry. ``detail``: the line
#: for the daemon log, which never holds a key.
Answer = collections.namedtuple("Answer", "status code retry_after outcome detail")


def _error_body(raw):
    """The ``error`` object of an API error body, or {}. The body is the API's, read only for its
    code and its retry hint, both checked before use."""
    try:
        body = json.loads(raw.decode("utf-8"))
    except Exception:
        return {}
    err = body.get("error") if isinstance(body, dict) else None
    return err if isinstance(err, dict) else {}


def _retry_after(headers, err):
    """Seconds to wait, from ``Retry-After`` (delta-seconds or an HTTP date) or the body's
    ``details.retry_after_seconds``; None when neither says, or says something unreadable. Never
    raises: it runs inside ``deliver``, which promises not to, and a raise there would escape
    before the attempt was counted, so the cycle would fail every minute with nothing told."""
    try:
        return _read_retry_after(headers, err)
    except Exception:
        return None


def _read_retry_after(headers, err):
    value = None
    try:
        value = headers.get("Retry-After") if headers is not None else None
    except Exception:
        value = None
    if isinstance(value, str) and value.strip():
        value = value.strip()
        if _RETRY_AFTER_DIGITS.fullmatch(value):
            return int(value)
        try:
            when = email.utils.parsedate_to_datetime(value)
        except Exception:
            when = None
        if when is not None and when.tzinfo is not None:
            return max(0, int(when.timestamp() - time.time()))
        return None
    details = err.get("details") if isinstance(err.get("details"), dict) else {}
    hint = details.get("retry_after_seconds")
    if isinstance(hint, (int, float)) and not isinstance(hint, bool) and math.isfinite(hint) and hint >= 0:
        return int(min(hint, 10 ** 9))
    return None


def _token(value):
    # fullmatch: ``^…$`` with match lets a trailing newline through, and a newline in a code would
    # split the profile log's error line in two.
    return value if isinstance(value, str) and _ERROR_CODE.fullmatch(value) else None


def deliver(target, payload):
    """POST one notice; an ``Answer``. Never raises, and its ``detail`` never holds the key: an
    unexpected error is named by its type alone, since some (http.client's bad header value) quote
    what they were given."""
    req = urllib.request.Request(
        target.url, data=json.dumps(payload).encode("utf-8"), method="POST",
        headers={"Authorization": "Bearer " + target.key,
                 "Idempotency-Key": payload["client_id"],
                 "Content-Type": "application/json",
                 "Accept": "application/json"})
    try:
        with OPENER.open(req, timeout=SEND_TIMEOUT_SECS) as resp:
            status = getattr(resp, "status", None) or resp.getcode()
            body = resp.read(65536)
    except urllib.error.HTTPError as e:
        try:
            raw = e.read(65536)
        except Exception:
            raw = b""
        try:
            e.close()
        except Exception:
            pass
        try:
            err = _error_body(raw)
            code = _token(err.get("code"))
            details = err.get("details") if isinstance(err.get("details"), dict) else {}
            outcome = _token(details.get("outcome"))
            return Answer(e.code, code, _retry_after(getattr(e, "headers", None), err), outcome,
                          "HTTP %d%s%s" % (e.code, " " + code if code else "",
                                           " outcome=" + outcome if outcome else ""))
        except Exception:
            return Answer(e.code, None, None, None, "HTTP %d" % e.code)   # an answer, read no further
    except urllib.error.URLError as e:
        reason = e.reason
        return Answer(None, None, None, None, "network error (%s%s)" % (
            type(reason).__name__, ": %s" % reason if isinstance(reason, (str, OSError)) else ""))
    except Exception as e:
        return Answer(None, None, None, None, "send error (%s)" % type(e).__name__)
    return Answer(status, None, None, None, ("HTTP %d %s" % (status, _detail(body))).strip())


# --------------------------------------------------------------------------
# state
# --------------------------------------------------------------------------

def state_path(profile):
    return os.path.join(STATE_DIR, "%s.json" % profile)


def _int(v):
    return v if isinstance(v, int) and not isinstance(v, bool) else None


def _clean_send(x, address):
    """One address's delivery as saved, or None. Its request must be to that address alone."""
    if not isinstance(x, dict):
        return None
    body = x.get("body")
    if not (isinstance(body, dict) and isinstance(body.get("client_id"), str)
            and isinstance(body.get("subject"), str) and isinstance(body.get("text"), str)
            and isinstance(body.get("to"), list) and len(body["to"]) == 1
            and isinstance(body["to"][0], str) and body["to"][0].lower() == address.lower()):
        return None
    return {"body": body, "done": x.get("done") is True, "spent": x.get("spent") is True,
            "attempts": _int(x.get("attempts")) or 0,
            "last_error": x.get("last_error") if isinstance(x.get("last_error"), str) else None,
            "in_flight_since": _int(x.get("in_flight_since")),
            # The 5xx answers this key has had, for the one same-key retry after an unmarked one.
            "fivexx": _int(x.get("fivexx")) or 0}


def _legacy_many(p):
    """Is this a pending notice saved by an older build, before per-address sends, to more than one
    address? Such a notice went as ONE request to every address, under the notice's own key."""
    payload = p.get("payload") if isinstance(p, dict) else None
    return (isinstance(payload, dict) and "sends" not in p and isinstance(payload.get("to"), list)
            and len(payload["to"]) > 1)


def _clean_pending(p):
    if not isinstance(p, dict) or p.get("kind") not in ("dark", "reminder", "recovered"):
        return None
    payload = p.get("payload")
    if not (isinstance(payload, dict) and isinstance(payload.get("client_id"), str)
            and isinstance(payload.get("subject"), str) and isinstance(payload.get("text"), str)
            and isinstance(payload.get("to"), list) and payload["to"]
            and all(isinstance(a, str) and a for a in payload["to"])):
        return None
    to = payload["to"]
    sends = p.get("sends")
    if sends is None:
        # Saved before per-address sends: one request, the notice's payload, under its own key, and the
        # key's state on the notice. To one address that request IS its per-address send (``request_body``
        # gives the same key and bytes), so it finishes under them. To more, it is dropped, and built
        # again per address under the next number (``load_state`` says so).
        if len(to) != 1:
            return None
        sends = [dict(p, body=payload)]
    if not isinstance(sends, list) or len(sends) != len(to):
        return None
    sends = [_clean_send(x, a) for x, a in zip(sends, to)]
    if any(x is None for x in sends):
        return None
    return {"kind": p["kind"], "seq": _int(p.get("seq")) or 0, "payload": payload,
            # Delivered to at least one address, so the episode has advanced for it.
            "counted": p.get("counted") is True or any(x["done"] for x in sends),
            "sends": sends}


#: The clear time as a recovery notice states it (``render``).
_FOUND_CLEAR = re.compile(r"found clear at (\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ)\.")


def _cleared_from(raw):
    """For a state saved by an older build, before ``cleared`` was kept: when the profile was found
    clear, as the pending recovery notice says it, which was built on that cycle. None when there is
    no recovery notice to read; the clear time is then that of the next clear cycle."""
    payload = raw.get("payload") if isinstance(raw, dict) and raw.get("kind") == "recovered" else None
    text = payload.get("text") if isinstance(payload, dict) else None
    m = _FOUND_CLEAR.search(text) if isinstance(text, str) else None
    if m is None:
        return None
    try:
        return int(datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp())
    except ValueError:
        return None


def _clean_reasons(r):
    """Each address's last failure, by its tag (``address_tag``), never by address."""
    if not isinstance(r, dict):
        return {}
    return {k: v for k, v in r.items() if isinstance(k, str) and isinstance(v, str)}


def _clean_failure(f):
    """The episode's last failure, ``{"kind", "detail"}``, or None."""
    if isinstance(f, dict) and f.get("kind") in ("dark", "reminder", "recovered") \
            and isinstance(f.get("detail"), str):
        return {"kind": f["kind"], "detail": f["detail"]}
    return None


def _clean_episode(ep):
    """An episode as saved, or None. A shape this code never writes is dropped whole: at worst an
    episode is announced again, never silenced."""
    if not isinstance(ep, dict) or _int(ep.get("onset")) is None:
        return None
    seq, sent = _int(ep.get("seq")) or 0, _int(ep.get("sent")) or 0
    raw = ep.get("pending")
    # The number of a pending notice that is dropped here is still never reused.
    raw_seq = (_int(raw.get("seq")) if isinstance(raw, dict) else None) or 0
    pending = _clean_pending(raw)
    closed = ep.get("closed") is True
    if closed and (pending is None or pending["kind"] != "recovered"):
        # A closed episode is kept only for what is left of its recovery notice.
        return None
    cleared = _int(ep.get("cleared"))
    if cleared is None:
        cleared = _cleared_from(raw)
    return {"onset": ep["onset"],
            "oldest": ep.get("oldest") if isinstance(ep.get("oldest"), str) else None,
            "seq": max(seq, sent, raw_seq), "sent": sent,
            "last_kind": ep.get("last_kind") if ep.get("last_kind") in ("dark", "reminder") else None,
            "last_sent": _int(ep.get("last_sent")),
            "failing": _int(ep.get("failing")) or 0, "failing_told": ep.get("failing_told") is True,
            "last_failure": _clean_failure(ep.get("last_failure")),
            # Each address's own last failure, for the status row, which would otherwise give every
            # failing address the last one's reason.
            "reasons": _clean_reasons(ep.get("reasons")),
            # The recovery notice reached at least one address: the episode is over, and is kept only
            # until the rest of its recipients have the recovery too, or the profile is dark again.
            "closed": closed,
            # When the profile was first found clear, while it stays clear: the end of the outage that
            # every recovery notice of the episode states, however late it is built.
            "cleared": cleared,
            "pending": pending}


def load_state(profile):
    """The saved state, or a fresh one. A file that is missing is a first run; one that cannot be
    read (truncated by a full disk, not JSON) starts fresh and says so by the error's type alone.
    Fresh is the safe direction: an episode is announced again, never silenced."""
    try:
        with open(state_path(profile)) as fh:
            raw = json.load(fh)
    except FileNotFoundError:
        return {"episode": None}
    except Exception as e:
        note("[%s] state unreadable (%s): starting fresh" % (profile, type(e).__name__))
        return {"episode": None}
    if not isinstance(raw, dict):
        return {"episode": None}
    ep = raw.get("episode")
    if isinstance(ep, dict) and _legacy_many(ep.get("pending")):
        note("[%s] a notice saved before per-address sends, to %d recipients as one request, is built "
             "again under the next number, one request per address; if its first request did go out, "
             "this sends it twice" % (profile, len(ep["pending"]["payload"]["to"])))
    return {"episode": _clean_episode(ep)}


def _in_flight(detail):
    return isinstance(detail, str) and detail.startswith("HTTP 409 idempotency_in_flight")


def _not_yet(detail):
    """How a notice not yet delivered is named: one whose last answer was in flight may be
    delivering right now, so it is not confirmed rather than not delivered."""
    return "in flight, not confirmed" if _in_flight(detail) else "NOT delivered"


def status_line(path):
    """What ``just status`` adds to a darkseat watermark row: an open episode, and a notice not yet
    delivered. Empty when there is neither. The operator's glance at the host is the one channel
    left when the send path itself is failing, which only the dark seat's own log would say."""
    try:
        with open(path) as fh:
            raw = json.load(fh)
    except Exception:
        return ""
    ep = _clean_episode(raw.get("episode")) if isinstance(raw, dict) else None
    if ep is None:
        return ""
    p = ep["pending"]
    # Read at EPISODE level: a spent key leaves no pending notice, and the rebuilt one waits with no
    # attempts of its own, so a row read from the notice would say nothing through the very outage
    # that spends keys. The streak and its last failure are the episode's, and survive the rebuild.
    last = ep["last_failure"]
    failing = ("%s (%d failed in a row, last: %s)" % (_not_yet(last["detail"]), ep["failing"], _last(p, ep))
               ) if ep["failing"] and last else None
    kind = p["kind"] if p else (last["kind"] if last else None)
    partial = _partly(p, ep) if p is not None and p["counted"] else None
    if kind == "recovered":
        # The profile is clear again, and only the notice saying so is outstanding.
        return "clear again; %s; was dark since %s, %d notice(s) delivered" % (
            partial or "recovery notice %s" % (failing or "not yet sent"), iso(ep["onset"]), ep["sent"])
    out = "DARK since %s, %d notice(s) delivered" % (iso(ep["onset"]), ep["sent"])
    if partial:
        out += "; " + partial
    elif failing:
        out += "; %s notice %s" % (last["kind"], failing)
    return out


def _partly(p, ep):
    """A notice delivered to some of its recipients and not yet to the rest: which ones, by position in
    ``to``, never by address."""
    sends = p["sends"]
    rest = [str(i + 1) for i, x in enumerate(sends) if not x["done"]]
    if not rest:
        return None
    head = "%s notice delivered to %d of %d recipients" % (
        "recovery" if p["kind"] == "recovered" else p["kind"], len(sends) - len(rest), len(sends))
    who = "recipient%s %s" % ("s" if len(rest) > 1 else "", ", ".join(rest))
    last = ep["last_failure"]
    if ep["failing"] and last:
        return "%s, %s to %s (%d failed in a row, last: %s)" % (
            head, "not confirmed" if _in_flight(last["detail"]) else "NOT", who, ep["failing"], _last(p, ep))
    return "%s, not yet to %s" % (head, who)


def _by_recipient(details):
    """``(position, detail)`` pairs as one reason, or, when they differ, each one's by position:
    ``recipient 2: HTTP 422 …; recipient 3: HTTP 503``. None when there are none."""
    if not details:
        return None
    if len(set(d for _i, d in details)) == 1:
        return details[0][1]
    return "; ".join("recipient %d: %s" % (i + 1, d) for i, d in details)


def _last(p, ep):
    """The last failure as the status row gives it: the episode's, or, when the addresses still owed
    the notice last failed for different reasons, each one's, rather than every failing address the
    last one's reason."""
    detail = ep["last_failure"]["detail"]
    if p is None or len(p["sends"]) < 2:
        return detail
    owed = [(i, ep["reasons"].get(address_tag(x["body"]["to"][0]))) for i, x in enumerate(p["sends"])
            if not x["done"]]
    mine = [(i, r) for i, r in owed if r]
    return _by_recipient(mine) if len(set(r for _i, r in mine)) > 1 else detail


def save_state(profile, state, now):
    """The episode, ``since`` (this cycle, for `just status`) and ``build`` (for `just fleet`). Its
    mtime is the watchdog's watermark for this source. True when written."""
    try:
        os.makedirs(STATE_DIR, exist_ok=True)
        path = state_path(profile)
        tmp = path + ".tmp"
        with open(tmp, "w") as fh:
            json.dump({"since": iso(now), "episode": state.get("episode"), "build": BUILD}, fh)
        os.replace(tmp, path)
        return True
    except OSError as e:
        note("[%s] note: state not saved (%s)" % (profile, e))
        return False


# --------------------------------------------------------------------------
# one profile, one cycle
# --------------------------------------------------------------------------

class Memory(object):
    """What one process keeps between cycles: each profile's state as last decided (the disk is
    read only when a profile is first seen), and which standing notes it has already said."""

    def __init__(self):
        self.states = {}
        self.parked = {}
        self.said = set()
        #: (profile, address in lower case) -> the wait after a refusal or a 5xx on that address's
        #: request: ``{"mark", "kind", "notice", "until", "delay", "reason", "said"}``; ``notice`` is the
        #: kind of the notice whose failure set it (see ``_wait_mark`` for what it holds for,
        #: ``_waiting`` for its one exception, ``_set_wait`` for its length). One address's wait never
        #: holds another's request. In memory only, so a restart tries at once.
        self.backoff = {}

    def say_once(self, profile, line):
        if (profile, line) not in self.said:
            self.said.add((profile, line))
            note("[%s] %s" % (profile, line))


def _fits(pending, verdict):
    """Does a built notice still say something true?"""
    if pending["kind"] == "recovered":
        return verdict == "clear"
    return verdict == "dark"


def _same_recipients(pending, s):
    """Was the notice built for the recipients and sender name the config names now?"""
    p = pending["payload"]
    return p.get("to") == list(s.to) and p.get("from_display_name") == s.display


def _give_up(profile, pending, why):
    """A notice that no longer fits, or that the next notice replaces, is not sent again."""
    sends = pending["sends"]
    done = sum(1 for x in sends if x["done"])
    if done:
        note("[%s] %s notice %s, delivered to %d of %d recipients, goes no further: %s"
             % (profile, pending["kind"], pending["payload"]["client_id"], done, len(sends), why))
    else:
        note("[%s] %s notice %s dropped unsent: %s" % (profile, pending["kind"], pending["payload"]["client_id"], why))


def _build_notice(kind, profile, sv, s, ep, now, keep=None, counted=False):
    """Build a notice under the episode's next number, as the pending one: each address's request from
    this build, except where ``keep`` (address in lower case -> a send of an earlier build of the same
    notice) has one to keep: an address that already has the notice keeps its delivery, never sent it
    twice, and one still alive on its key keeps its key and bytes."""
    ep["seq"] += 1
    payload = build_payload(kind, profile, sv, s, ep, now)
    keep = keep or {}
    tags = set(address_tag(a) for a in payload["to"])
    ep["reasons"] = {t: r for t, r in ep["reasons"].items() if t in tags}   # addresses still named
    ep["pending"] = {"kind": kind, "seq": ep["seq"], "counted": counted, "payload": payload,
                     "sends": [keep.get(a.lower()) or _fresh_send(payload, i) for i, a in enumerate(payload["to"])]}


def _settle(state, ep):
    """A notice every address has is complete: a recovery closes the episode, any other kind leaves
    it waiting for the next notice due. The episode as it now stands, or None."""
    pending = ep["pending"]
    if pending is not None and all(x["done"] for x in pending["sends"]):
        if pending["kind"] == "recovered":
            state["episode"] = None
            return None
        ep["pending"] = None
    return ep


def _due(ep, verdict, now, renotify):
    if verdict == "dark":
        if ep["sent"] == 0:
            return "dark"
        if ep["last_sent"] is None or now - ep["last_sent"] >= renotify:
            return "reminder"
        return None
    if verdict == "clear":
        return "recovered" if ep["sent"] else "drop"
    return None


def check_profile(profile, pcfg, target, state, now, memory):
    """Judge one profile and send what is due; ``state`` is changed in place and saved."""
    s, problems = settings(pcfg["darkseat"])
    for problem in problems:
        memory.say_once(profile, "config: " + problem)
    sv = survey(profile, s.ignore)
    verdict = judge(sv, now, s.after)
    if verdict == "fresh":
        memory.say_once(profile, "no acted cursor yet (%s): not judged — a fresh profile is not dark"
                        % os.path.join(STATE_ROOT, profile, "acted.json"))
    ep = state.get("episode")

    if ep is not None and ep["closed"] and verdict == "dark":
        # The recovery notice reached at least one address, so the episode is over: dark again is a
        # new episode, whose dark notice goes to every address, and the rest of the
        # recovery gives way to it.
        _give_up(profile, ep["pending"], "the profile is dark again, a new episode")
        state["episode"] = ep = None

    if verdict == "dark" and ep is None:
        ep = state["episode"] = {"onset": int(now), "oldest": sv.oldest.ts, "seq": 0, "sent": 0,
                                 "last_kind": None, "last_sent": None, "failing": 0,
                                 "failing_told": False, "last_failure": None, "reasons": {},
                                 "closed": False, "cleared": None, "pending": None}
        note("[%s] dark: oldest unactioned wake %s old (%s); episode %d opened"
             % (profile, span(now - sv.oldest.epoch), _event(sv.oldest), ep["onset"]))
        save_state(profile, state, now)  # the onset names every notice of the episode: saved first

    if ep is not None and verdict != "fresh":
        # A recovery's failure on a seat dark again: with no notice pending, the status row takes its
        # kind from the last failure, so a seat dark again after a failed recovery would read "clear
        # again" for up to the renotify window. Retagged as the reminder's (not cleared: a revoked key
        # on a flapping seat must still show a failing send), the row reads DARK and says the send
        # path is failing. A recovery exists only once the dark notice was delivered, so the dark
        # side's next notice is always a reminder.
        last = ep.get("last_failure")
        if verdict == "dark" and last and last["kind"] == "recovered":
            ep["last_failure"] = dict(last, kind="reminder")
        # The end of the outage: the first cycle that finds the profile clear, kept while it stays
        # clear, and forgotten when it is dark again before the episode closed (its recovery then no
        # longer fits). A recovery built later (a spent key, a corrected address) states this time.
        if verdict == "clear":
            if ep["cleared"] is None:
                ep["cleared"] = int(now)
        else:
            ep["cleared"] = None
        pending = ep["pending"]
        if pending is not None and not _fits(pending, verdict):
            _give_up(profile, pending, "the profile is %s now" % verdict)
            ep["pending"] = pending = None
        elif pending is not None and pending["counted"] and verdict == "dark" and _due(ep, verdict, now, s.renotify):
            # Delivered to some addresses, not yet to the rest, and the next notice is due: it goes to
            # every address, so the rest of this one gives way to it.
            _give_up(profile, pending, "the next notice is due, to every recipient")
            ep["pending"] = pending = None
        if pending is not None:
            same = _same_recipients(pending, s)
            if not same or any(x["spent"] and not x["done"] for x in pending["sends"]):
                # Built again under the next number. Changed recipients or sender name (a corrected
                # address is used at once): every address that does not have the notice gets the new
                # build. A spent key (see ``_failed``): only its address does, and another address's
                # key still alive is kept. Either way an address that has it is never sent it again.
                if not same:
                    note("[%s] %s notice %s is built again: its recipients or sender name changed"
                         % (profile, pending["kind"], pending["payload"]["client_id"]))
                keep = {x["body"]["to"][0].lower(): x for x in pending["sends"]
                        if x["done"] or (same and not x["spent"])}
                _build_notice(pending["kind"], profile, sv, s, ep, now, keep, pending["counted"])
                if all(x["done"] for x in ep["pending"]["sends"]):
                    # Every address the config names now has it (the failing one was removed), so
                    # nothing is failing any more.
                    ep.update(failing=0, failing_told=False, last_failure=None)
                ep = _settle(state, ep)
                save_state(profile, state, now)  # built once: every retry sends these bytes
        if ep is not None and ep["pending"] is None:
            kind = _due(ep, verdict, now, s.renotify)
            if kind == "drop":
                note("[%s] clear before any notice was delivered: episode %d closed, nothing to recover"
                     % (profile, ep["onset"]))
                state["episode"] = ep = None
            elif kind:
                _build_notice(kind, profile, sv, s, ep, now)
                save_state(profile, state, now)  # built once: every retry sends these bytes
        if ep is not None and ep["pending"] is not None:
            _send_all(profile, target, state, ep, now, memory)

    save_state(profile, state, now)


def _wait_mark(target, body):
    """What a wait holds for, as a digest: the key and URL, and the request's address and sender name. A
    changed key or URL, or a corrected address, ends a wait. A notice built again under a new number,
    of whatever kind, does not, so a wait after a 5xx still holds (and doubles) across the rebuild that
    follows it, and across a flapping seat's flips (with the kind in the mark, every flip would drop
    the other kind's notice, delete the wait, and start the doubling again at 120 s: 120 new keys in
    2 h of a 60 s flip). Which notice kind set a wait is kept beside it, for the one exception, in
    ``_waiting``. Memory only."""
    return hashlib.sha256(json.dumps([target.url, target.key, body.get("to"),
                                      body.get("from_display_name")]).encode("utf-8")).hexdigest()


def _slot(profile, send):
    """Where one address's wait is kept: per profile and address (in lower case), so a wait on one
    address never holds another's request."""
    return (profile, send["body"]["to"][0].lower())


def _refused(status):
    """A refusal a retry cannot fix (a 4xx but 408, 409, 425), or a 429."""
    return status == 429 or (status is not None and 400 <= status < 500 and status not in (408, 409, 425))


def _waiting(profile, target, pending, i, now, memory):
    """Is this address's request inside a wait a refusal or a 5xx set? See ``_wait_mark`` for what ends
    one."""
    send = pending["sends"][i]
    slot = _slot(profile, send)
    wait = memory.backoff.get(slot)
    if wait is None:
        return False
    if wait["mark"] != _wait_mark(target, send["body"]):
        del memory.backoff[slot]
        return False
    if now >= wait["until"]:
        return False
    if pending["kind"] == "recovered" and wait["notice"] != "recovered":
        # The one exception: the notice that the seat is clear again never waits behind a dark or
        # reminder notice's wait. The wait is kept: its delay still doubles on the next 5xx.
        return False
    if not wait["said"]:
        # The reason is the wait's own: a notice built again after a 5xx has no error of its own yet,
        # and the note would read "after None".
        note("[%s] backing off%s until %s after %s (%ds); the notice is kept"
             % (profile, _to(i, len(pending["sends"])), iso(wait["until"]), wait["reason"], wait["delay"]))
        wait["said"] = True
    return True


def _set_wait(profile, target, pending, i, answer, now, memory):
    """After a failed send: how long before the next attempt.

    - A refusal (``_refused``) or a 5xx waits: the answer's Retry-After when it gave one, else a
      wait doubling from BACKOFF_FIRST_SECS, never less, so a Retry-After of 0 cannot stick. A
      refusal is held to BACKOFF_MAX_SECS, a 5xx to BACKOFF_5XX_MAX_SECS, and a 5xx's Retry-After
      is never taken below BACKOFF_FIRST_SECS. The doubling runs within one kind: a 5xx between two
      refusals starts the refusal wait again.
    - No answer, an in-flight 409, a 408 and a 425 leave any wait as it was (an in-flight answer
      between two 5xx answers would otherwise restart the doubling, and a hanging provider would get
      a new key, a possible mail, every 260 s for hours). A 409 conflict and any other answer end
      it: the next attempt is the next cycle. (A 2xx ends it in ``_send_all``.)

    All of it per address: the wait is the ``i``-th address's, and holds no other.
    """
    status = answer.status
    if status is None or status in (408, 425) or (status == 409 and answer.code == "idempotency_in_flight"):
        return
    send = pending["sends"][i]
    slot = _slot(profile, send)
    if _refused(status):
        kind, cap = "refusal", BACKOFF_MAX_SECS
    elif 500 <= status < 600:
        kind, cap = "server", BACKOFF_5XX_MAX_SECS
    else:
        memory.backoff.pop(slot, None)
        return
    mark = _wait_mark(target, send["body"])
    previous = memory.backoff.get(slot)
    if answer.retry_after is not None:
        delay = min(max(answer.retry_after, BACKOFF_FIRST_SECS) if kind == "server" else answer.retry_after, cap)
    elif previous is not None and previous["mark"] == mark and previous["kind"] == kind:
        delay = min(max(previous["delay"] * 2, BACKOFF_FIRST_SECS), cap)
    else:
        delay = BACKOFF_FIRST_SECS
    memory.backoff[slot] = {"mark": mark, "kind": kind, "notice": pending["kind"], "until": int(now) + delay,
                            "delay": delay, "reason": answer.detail, "said": False}


def _ok(answer):
    return answer.status is not None and 200 <= answer.status < 300


def _send_all(profile, target, state, ep, now, memory):
    """One request per address of the pending notice that has not had it, whose key is not spent and
    which no wait holds (one request to every address would be refused whole when any one address
    was suppressed). Then the episode advances on what came back."""
    pending = ep["pending"]
    sends = pending["sends"]
    n = len(sends)
    answers = []
    for i, send in enumerate(sends):
        if send["done"] or send["spent"]:
            continue
        try:
            if _waiting(profile, target, pending, i, now, memory):
                continue
            answer = deliver(target, send["body"])
        except Exception as e:
            # Whatever one address's request raises, it is that address's failed attempt, never the
            # others' (one address that is not valid Unicode must not stop the notice to all). Named by
            # its type alone, as ``deliver`` names a send error; the key is kept.
            answer = Answer(None, None, None, None, "send error (%s)" % type(e).__name__)
        answers.append((i, answer))
    accepted = [(i, a) for i, a in answers if _ok(a)]
    failed = [(i, a) for i, a in answers if not _ok(a)]
    for i, answer in accepted:
        sends[i]["done"] = True
        memory.backoff.pop(_slot(profile, sends[i]), None)
        ep["reasons"].pop(address_tag(sends[i]["body"]["to"][0]), None)
        note("[%s] %s notice delivered%s: %s (%s)"
             % (profile, pending["kind"], _to(i, n), sends[i]["body"]["client_id"], answer.detail))
    if accepted:
        # A notice is delivered once any address has it: the episode advances then, once per notice,
        # and the failing streak ends. A recovery closes the episode, which is kept only while the rest
        # of its addresses still have the recovery to get.
        if not pending["counted"]:
            pending["counted"] = True
            if pending["kind"] == "recovered":
                ep["closed"] = True
            else:
                ep.update(sent=ep["sent"] + 1, last_kind=pending["kind"], last_sent=int(now))
        ep.update(failing=0, failing_told=False, last_failure=None)
    if failed:
        # The streak is the EPISODE's: it survives a notice built again (a 409, a 5xx, a changed
        # recipient), so a send path that keeps failing is told whatever happens to the notice it was
        # failing on, and its last failure is kept with it for ``just status``. It counts cycles: a
        # cycle with any failed request is one more in a row, however many addresses failed in it, so a
        # one-address profile counts exactly as before. A delivery in the same cycle ended the streak
        # just above, so that cycle's failure starts a new one, at 1.
        ep["failing"] += 1
        for i, answer in failed:
            _failed(profile, target, ep, pending, i, answer, now, memory)
        if ep["failing"] >= FAILURES_TOLD_AT and not ep["failing_told"]:
            positions = [str(i + 1) for i, _a in failed]
            who = "" if n == 1 else " (recipient%s %s of %d)" % ("s" if len(positions) > 1 else "",
                                                                 ", ".join(positions), n)
            last = failed[-1][1]
            in_flight = last.status == 409 and last.code == "idempotency_in_flight"
            try:
                emit(profile, "error: darkseat: %s notice to the operator%s %s after %d attempts "
                              "— last: %s; check darkseat.to, inbox_id and the api_key"
                     % (pending["kind"], who, "not confirmed" if in_flight else "not delivered",
                        ep["failing"], _by_recipient([(i, a.detail) for i, a in failed])))
                ep["failing_told"] = True
            except OSError as e:
                note("[%s] note: could not write the error line (%s)" % (profile, e))
    if _settle(state, ep) is not None and not pending["counted"] and all(x["spent"] for x in sends):
        # No address has it and no key is left: the next cycle builds it again under the next number,
        # after the wait.
        ep["pending"] = None


def _failed(profile, target, ep, pending, i, answer, now, memory):
    """One address's request failed: what becomes of its key."""
    send = pending["sends"][i]
    n = len(pending["sends"])
    cid = send["body"]["client_id"]
    status, detail = answer.status, answer.detail
    in_flight = status == 409 and answer.code == "idempotency_in_flight"
    send["attempts"] += 1
    send["last_error"] = detail
    # An in-flight answer counts in the streak too, but is named as what it is: the first request with
    # the key may be delivering right now, so it is not confirmed, not undelivered.
    ep["last_failure"] = {"kind": pending["kind"], "detail": detail}
    ep["reasons"][address_tag(send["body"]["to"][0])] = detail
    note("[%s] %s notice %s%s (attempt %d, %d in a row): %s — %s"
         % (profile, pending["kind"], "in flight, not confirmed" if in_flight else "NOT delivered", _to(i, n),
            send["attempts"], ep["failing"], cid, detail))
    _set_wait(profile, target, pending, i, answer, now, memory)
    # The in-flight clock is reset only by an answer that shows the key is free: a 422. The API
    # answers a same-body retry with a 422 only once the key's earlier request has finished and
    # released it (a list block, or a provider refusal it recognizes), so a later in-flight answer is
    # a NEW request, and its clock starts then; without this, a request B on the key would read as in
    # flight since the first one, and the notice would be rebuilt (two mails) while B ran. A timeout,
    # a 429, a 408, a 425 or another refusal says nothing about whether the request is still running,
    # and leaves the clock. Otherwise it ends with the key: delivered, or built again.
    if status == 422:
        send["in_flight_since"] = None
    if status is None:
        # No answer (a timeout, a network error): the request may have reached the API and may still
        # be running, and a retry with the SAME key is the safe way to learn what became of it.
        return
    if in_flight:
        # The first request with this key is still running: at a 60 s cycle, an attempt that timed
        # out and is still going a minute or more later. The API replays its answer once it finishes,
        # so the SAME key goes again next cycle, and a new key could send the mail twice. Past
        # IN_FLIGHT_STUCK_SECS (the safety net: the API described above leaves no key in flight for
        # long), the key is spent, and the notice is built again for this address.
        if send["in_flight_since"] is None:
            send["in_flight_since"] = int(now)
        if now - send["in_flight_since"] >= IN_FLIGHT_STUCK_SECS:
            note("[%s] %s has been in flight for %s: it is not finishing; the next cycle builds the "
                 "notice again under a new key, which may send it twice" % (profile, cid, span(
                     now - send["in_flight_since"])))
            send["spent"] = True
        return
    if status == 409:
        # ``idempotency_conflict``, or a 409 with no readable code: the key is held for another
        # body, which this code never sends under one key. Retrying it can only fail again, so the
        # key is spent, and the notice is built anew for this address under the next number.
        note("[%s] %s is held for another body (409 %s): the next cycle builds the notice again"
             % (profile, cid, answer.code or "without a readable code"))
        send["spent"] = True
        return
    if 500 <= status < 600:
        # A send whose outcome the API cannot know stores its 502 on the key, marked
        # ``error.details.outcome: "unknown"``, and REPLAYS it to every retry with that key, so a
        # same-key retry can never deliver. Such a 502 spends the key, and so does a second 5xx on one
        # key. Only unknown-outcome failures are stored and marked, so an unmarked 5xx is never a
        # replay (a gateway page, an unstored 500 or 503), even after a timeout: it gets one same-key
        # retry, which replays a 2xx the timed-out request did get (spending the key there would send
        # a second mail). Either way the next attempt waits (``_set_wait``); a rebuilt notice may send
        # the mail twice, if the first did go out, and a duplicate beats an alarm that never fires. A
        # spent key is this address's alone: the next cycle builds the notice again for it
        # (``check_profile``), or, when no address has it and no key is left, for all of them
        # (``_send_all``).
        spent = answer.outcome == "unknown" or send["fivexx"]
        send["fivexx"] += 1
        if spent:
            note("[%s] %s cannot deliver (%s): the notice is built again under the next number after "
                 "the wait, which may send it twice" % (profile, cid, detail))
            send["spent"] = True


def run_cycle(config, now, memory):
    """Every profile with a ``darkseat`` block, once."""
    for profile, pcfg in sorted((config.get("profiles") or {}).items()):
        block = pcfg.get("darkseat") if isinstance(pcfg, dict) else None
        if not configured(block):
            # A block someone wrote but whose `to` is missing, empty or misspelled watches nothing:
            # say so, rather than look exactly like a profile that never asked to be watched.
            if block is not None and not (isinstance(block, dict) and set(block) <= {"_comment"}):
                memory.say_once(profile, "darkseat block has no usable `to` (a list of addresses): "
                                         "not watched")
            continue
        try:
            target = send_target(pcfg)
        except Parked as why:
            if memory.parked.get(profile) != str(why):
                note("[%s] parked: %s" % (profile, why))
                memory.parked[profile] = str(why)
            continue
        if profile in memory.parked:
            note("[%s] send target usable — watching" % profile)
            del memory.parked[profile]
        try:
            # Inside the per-profile guard: whatever a state file holds, it costs this profile's
            # cycle, never the daemon (a raise here would be a launchd restart loop).
            if profile not in memory.states:
                memory.states[profile] = load_state(profile)
                ep = memory.states[profile]["episode"]
                note("[%s] %s" % (profile, "state initialized" if ep is None else
                                  "episode %d resumed (%d notice(s) delivered)" % (ep["onset"], ep["sent"])))
            check_profile(profile, pcfg, target, memory.states[profile], now, memory)
        except Exception as e:
            # The exception's TYPE only, as deliver() logs a send error: its message could carry a
            # value from the config (a key in a KeyError, a block in a ValueError) into the daemon
            # log. The traceback is not printed for the same reason. The watermark is not written,
            # so a cycle that keeps failing goes stale and the watchdog says so.
            note("[%s] cycle failed: %s" % (profile, type(e).__name__))


def main():
    note("darkseat daemon starting build=%s" % _build.render(BUILD))
    memory = Memory()
    while True:
        try:
            with open(CONFIG_PATH) as fh:
                config = json.load(fh)
        except Exception as e:
            note("note: config unreadable (%s) — sleeping" % e)
            time.sleep(300)
            continue
        run_cycle(config, time.time(), memory)
        time.sleep(POLL_SECS)


USAGE = ("usage: darkseat_wake.py                   the daemon, as launchd runs it\n"
         "       darkseat_wake.py --status <file>   one row for `just status`; reads, sends nothing\n")


if __name__ == "__main__":
    # Exactly these two shapes: any other command line, a typo included, must not start a second
    # daemon that would also send mail.
    args = sys.argv[1:]
    if not args:
        main()
    elif len(args) == 2 and args[0] == "--status":
        print(status_line(args[1]))
    else:
        sys.stderr.write(USAGE)
        sys.exit(2)
