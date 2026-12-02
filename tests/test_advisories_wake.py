#!/usr/bin/env python3
"""advisories_wake: new and newly exploited vulnerabilities, matched to each profile's stack.

The four feeds (CISA KEV, GitHub's advisory database through ``gh api``, NVD, FIRST EPSS) are
served by :class:`Hub` from recorded fixture JSON in ``tests/fixtures/advisories/`` (each API's real
response shape, synthetic ids), with the filters each API applies (GitHub's ``updated>=``, ``per_page``,
``cve_id``, and ``sort``/``direction`` with GitHub's own defaults; NVD's publication window, keyword,
paging, order by publication time and refusal of a window over 120 days). No network, no real clock in the
cycles, and ``STATE_DIR`` / ``LOG_DIR`` point at a throwaway tree, under the suite's live-write audit.

The clock: the first cycle is at T0 (2026-09-29 12:00 UTC) and seeds; the fixtures' "new" items are
published or added between 12:00 and 13:00; the next cycle runs at 13:00.
Run: `just test` (or `python3 -m unittest discover -s tests`).
"""
import base64
import copy
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
import urllib.error
import urllib.parse
from datetime import datetime, timedelta, timezone
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "daemons"))

import _seen  # noqa: E402
import advisories_wake as aw  # noqa: E402
import watchdog_wake  # noqa: E402

#: The module's own gh_api and http_get_json, taken before any test patches them.
_real_gh_api = aw.gh_api
_real_http_get_json = aw.http_get_json

FIXTURES = os.path.join(HERE, "fixtures", "advisories")
T0 = datetime(2026, 9, 29, 12, 0, 0, tzinfo=timezone.utc)
HOUR = timedelta(hours=1)

#: The example the config documents: PHP/Composer, Java/Maven, Microsoft, Apple, Zoom.
ACME = {"vendors": ["Microsoft", "Apple", "Zoom"],
        "ecosystems": {"composer": ["laravel/framework", "symfony/*"],
                       "maven": ["org.springframework*", "com.fasterxml.jackson*", "org.apache.logging.log4j:*"]},
        "keywords": ["php", "openjdk", "tomcat"],
        "min_severity": "high", "kev_alert": True, "epss_min": 0.1}
#: A second client with a different stack, polled in the same cycle.
GLOBEX = {"ecosystems": {"npm": ["lodash"]}, "keywords": ["fortios"]}

#: What ACME is told at 13:00, in order: KEV first, then GHSA, then NVD, each by id.
ACME_LINES = [
    'type=advisory src=kev id=CVE-2026-41001 vendor="Microsoft" product="Windows" exploited=yes '
    'ransomware=known added=2026-09-29 epss=0.94 match=vendor '
    '| Microsoft Windows SMB Client Improper Access Control Vulnerability',
    'type=advisory src=kev id=CVE-2026-41003 vendor="VMware" product="Spring Framework" exploited=yes '
    'ransomware=unknown added=2026-09-29 epss=0.52 match=package ecosystem=maven '
    'pkg=org.springframework:spring-webmvc | VMware Spring Framework Remote Code Execution Vulnerability',
    'type=advisory src=kev id=CVE-2026-41004 vendor="PHP Group" product="PHP" exploited=yes '
    'ransomware=unknown added=2026-09-29 epss=0.21 match=keyword | PHP Argument Injection Vulnerability',
    'type=advisory src=ghsa id=GHSA-jk06-aaaa-0006 cve=CVE-2026-42006 ecosystem=maven '
    'pkg=com.fasterxml.jackson.core:jackson-databind severity=high exploited=no epss=0.07 '
    '| jackson-databind polymorphic typing gadget',
    'type=advisory src=ghsa id=GHSA-lv01-aaaa-0001 cve=CVE-2026-42001 ecosystem=composer '
    'pkg=laravel/framework severity=high exploited=no epss=0.02 '
    '| Laravel Framework has a mass assignment bypass in Eloquent',
    'type=advisory src=ghsa id=GHSA-sf02-aaaa-0002 cve=CVE-2026-42002 ecosystem=composer '
    'pkg=symfony/http-foundation severity=low exploited=no epss=0.35 '
    '| Symfony HttpFoundation trusts a spoofed X-Forwarded-Prefix',
    'type=advisory src=ghsa id=GHSA-sp05-aaaa-0005 cve=CVE-2026-41003 ecosystem=maven '
    'pkg=org.springframework:spring-webmvc severity=critical exploited=yes epss=0.52 '
    '| Spring Framework remote code execution through data binding',
    'type=advisory src=nvd id=CVE-2026-43001 keyword="php" via=cpe severity=high exploited=no epss=0.05 '
    '| In PHP 8.3 before 8.3.99 the filter extension mishandles a crafted URL.',
    'type=advisory src=nvd id=CVE-2026-43002 keyword="tomcat" via=text severity=high exploited=no epss=0.03 '
    '| Apache Tomcat mishandles chunked trailers, allowing request smuggling.',
]


def fixture(name):
    with open(os.path.join(FIXTURES, name)) as fh:
        return json.load(fh)


def ids(lines):
    return [l.split(" id=", 1)[1].split(" ", 1)[0] for l in lines if l.startswith("type=advisory")]


def advisory(gid, cve, eco, pkg, at, severity="high"):
    """A reviewed GitHub advisory in the fixtures' shape, published, reviewed and updated at ``at``,
    with no EPSS of GitHub's own."""
    adv = fixture("ghsa_advisories.json")[1]
    adv.update(ghsa_id=gid, cve_id=cve, severity=severity, summary="Synthetic advisory %s" % gid,
               published_at=at, github_reviewed_at=at, updated_at=at, withdrawn_at=None, epss=None)
    adv["vulnerabilities"] = [{"package": {"ecosystem": eco, "name": pkg}}]
    return adv


def kev_entry(cve, vendor, product, added):
    """A KEV catalog entry in the fixtures' shape."""
    entry = copy.deepcopy(fixture("kev_later.json")["vulnerabilities"][-1])
    entry.update(cveID=cve, vendorProject=vendor, product=product, dateAdded=added,
                 vulnerabilityName="%s %s Vulnerability" % (vendor, product))
    return entry


def nvd_cve(cid, published, description, severity="HIGH", cpes=()):
    """An NVD CVE in the fixtures' shape. ``cpes`` is ``(criteria, vulnerable)`` pairs: none, and it
    is awaiting analysis."""
    cve = {"id": cid, "sourceIdentifier": "cna@example.org", "published": published,
           "lastModified": published, "vulnStatus": "Analyzed" if cpes else "Awaiting Analysis",
           "descriptions": [{"lang": "en", "value": description}],
           "metrics": {"cvssMetricV31": [{"source": "nvd@nist.gov", "type": "Primary",
                                          "cvssData": {"version": "3.1", "baseSeverity": severity}}]},
           "references": []}
    if cpes:
        cve["configurations"] = [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [
            {"vulnerable": vulnerable, "criteria": criteria} for criteria, vulnerable in cpes]}]}]
    return cve


def gh_failure(status, message="Bad Gateway"):
    """A failed ``gh api`` as gh_api raises it: the path without its query, gh's own words, and the
    HTTP status gh reported (None: it reported none)."""
    err = RuntimeError("gh api /advisories failed: gh: %s%s" % (message, "" if status is None else " (HTTP %d)" % status))
    err.status = status
    return err


def epss_row(cve, score):
    return {"cve": cve, "epss": "%.9f" % score, "percentile": "0.900000000", "date": "2026-09-29"}


class Hub(object):
    """The four feeds, served from the recorded fixtures with each API's own filtering."""

    def __init__(self):
        self.kev = fixture("kev_baseline.json")
        self.ghsa = fixture("ghsa_advisories.json")
        self.nvd = [v["cve"] for v in fixture("nvd_cves.json")["vulnerabilities"]]
        self.epss = dict((row["cve"], row) for row in fixture("epss_scores.json")["data"])
        self.fail = {}          # feed -> the exception its next requests raise
        self.calls = []         # (kind, url or path, headers)
        self.pauses = []
        self.refusals = []      # the HTTPErrors the hub raised itself, closed by close()
        self.nvd_newest_first = False   # an NVD that broke its own ordering
        self.epss_status = "OK"
        self.epss_down_for = set()      # a batch asking for any of these CVEs fails
        # GitHub names a next page after every full page. These make it do otherwise:
        self.short_pages = False        # fill pages one short of per_page, naming a next page while there is more
        self.next_always = False        # name a next page even when there is none, even after an empty one
        self.bad_cursor = None          # name this, not a cursor, as the next page's
        self.next_never = False         # never name a next page (a Link header that did not come through)
        self.next_if_more = False       # name one only when there is more (so not after an exactly full last page)
        self.refuse = None              # cursor -> the exception a request carrying it raises, or None

    def close(self):
        for err in self.refusals:
            err.close()

    def later(self):
        """The catalog as it stands after the first look: five entries more."""
        self.kev = fixture("kev_later.json")

    def _maybe_fail(self, feed):
        if feed in self.fail:
            raise self.fail[feed]

    def http_get_json(self, url, headers=None):
        self.calls.append(("http", url, dict(headers or {})))
        parts = urllib.parse.urlsplit(url)
        query = dict(urllib.parse.parse_qsl(parts.query))
        base = "%s://%s%s" % (parts.scheme, parts.netloc, parts.path)
        if base == aw.KEV_URL:
            self._maybe_fail("kev")
            return copy.deepcopy(self.kev)
        if base == aw.EPSS_URL:
            self._maybe_fail("epss")
            if set(query["cve"].split(",")) & self.epss_down_for:
                raise urllib.error.URLError("api.first.org unreachable")
            rows = [self.epss[c] for c in query["cve"].split(",") if c in self.epss]
            limit = int(query.get("limit", 100))            # FIRST's default page is 100 rows
            return {"status": self.epss_status, "status-code": 200, "version": "1.0", "access": "public",
                    "total": len(rows), "offset": 0, "limit": limit, "data": copy.deepcopy(rows[:limit])}
        if base == aw.NVD_URL:
            self._maybe_fail("nvd")
            start, end = _seen.parse_ts(query["pubStartDate"]), _seen.parse_ts(query["pubEndDate"])
            if end - start > timedelta(days=120):
                # NVD's own refusal: "The publication date range must not exceed 120 consecutive days."
                err = urllib.error.HTTPError(url, 404, "Not Found", {}, io.BytesIO(b""))
                self.refusals.append(err)
                raise err
            word = query["keywordSearch"].lower()
            # In NVD's order: by publication time, oldest first.
            hits = sorted((c for c in self.nvd if start <= _seen.parse_ts(c["published"]) <= end
                           and word in json.dumps(c).lower()), key=lambda c: _seen.parse_ts(c["published"]),
                          reverse=self.nvd_newest_first)
            first, size = int(query["startIndex"]), int(query["resultsPerPage"])
            page = hits[first:first + size]
            return {"resultsPerPage": len(page), "startIndex": first, "totalResults": len(hits),
                    "format": "NVD_CVE", "version": "2.0", "timestamp": "2026-09-29T13:00:00.000",
                    "vulnerabilities": [{"cve": copy.deepcopy(c)} for c in page]}
        raise AssertionError("unexpected URL %s" % url)

    @staticmethod
    def cursor(adv, by):
        """GitHub's cursor for the page after ``adv``: base64 of ``cursor:v2:`` and its sort key and
        id, as the real one is (msgpack there, JSON here)."""
        return base64.b64encode(("cursor:v2:" + json.dumps([adv[by], adv["ghsa_id"]])).encode()).decode()

    def gh_api(self, path, paged=False):
        """GitHub's /advisories: ``paged`` answers ``(page, cursor)``, the cursor being the ``after=``
        of the ``rel="next"`` link GitHub sends with every full page (so the last full page is
        followed by an empty one)."""
        self.calls.append(("gh", path, {}))
        parts = urllib.parse.urlsplit(path)
        query = dict(urllib.parse.parse_qsl(parts.query))
        assert parts.path == "/advisories", path
        assert query.get("type") == "reviewed", path
        if "cve_id" in query:
            assert not paged, path
            self._maybe_fail("xref")
            return [copy.deepcopy(a) for a in self.ghsa if a["cve_id"] == query["cve_id"]]
        self._maybe_fail("ghsa")
        assert query["updated"].startswith(">="), path
        floor = _seen.parse_ts(query["updated"][2:])
        # GitHub's order, defaults included: sort=published, direction=desc unless asked otherwise;
        # ties by id, which is what the cursor carries.
        by = {"published": "published_at", "updated": "updated_at"}[query.get("sort", "published")]
        desc = query.get("direction", "desc") == "desc"

        def key(a):
            return (_seen.parse_ts(a[by]), a["ghsa_id"])
        hits = sorted((a for a in self.ghsa
                       if any(v["package"]["ecosystem"] == query["ecosystem"] for v in a["vulnerabilities"])
                       and _seen.parse_ts(a["updated_at"]) >= floor), key=key, reverse=desc)
        if "after" in query:
            self._maybe_fail("cursor")
            if self.refuse is not None:
                err = self.refuse(query["after"])
                if err is not None:
                    raise err
            try:
                stamp, gid = json.loads(base64.b64decode(query["after"]).decode()[len("cursor:v2:"):])
            except ValueError:
                raise gh_failure(422, "Validation Failed")
            mark = (_seen.parse_ts(stamp), gid)
            hits = [a for a in hits if (key(a) < mark if desc else key(a) > mark)]
        size = int(query["per_page"]) - (1 if self.short_pages else 0)
        page = copy.deepcopy(hits[:size])
        if not paged:
            return page
        if self.next_never:
            nxt = None
        elif self.next_always:
            nxt = self.cursor(page[-1], by) if page else (query.get("after") or self.cursor(
                {by: "2099-01-01T00:00:00Z", "ghsa_id": "GHSA-zzzz-zzzz-zzzz"}, by))
        elif self.short_pages or self.next_if_more:
            nxt = self.cursor(page[-1], by) if len(hits) > size else None
        else:
            nxt = self.cursor(page[-1], by) if page and len(page) == size else None
        if nxt is not None and self.bad_cursor is not None:
            nxt = self.bad_cursor
        return page, nxt

    def asked(self, kind, needle):
        return sum(1 for k, where, _ in self.calls if k == kind and needle in where)


class Base(unittest.TestCase):
    """The daemon's own load/poll/save on a private tree, with the hub as the outside world. A cycle
    shares one ``Feeds`` across its profiles, as ``main()`` does."""

    def setUp(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        self.hub = Hub()
        self.addCleanup(self.hub.close)
        self.lines, self.notes = {}, []
        self.state_dir = os.path.join(tmp, "state")
        self.tmp = tmp
        for patch in (mock.patch.object(aw, "STATE_DIR", self.state_dir),
                      mock.patch.object(aw, "LOG_DIR", os.path.join(tmp, "logs")),
                      mock.patch.object(aw, "emit", lambda p, line: self.lines.setdefault(p, []).append(line)),
                      mock.patch.object(aw, "note", self.notes.append),
                      mock.patch.object(aw, "http_get_json", self.hub.http_get_json),
                      mock.patch.object(aw, "gh_api", self.hub.gh_api),
                      mock.patch.object(aw, "_pause", self.hub.pauses.append)):
            patch.start()
            self.addCleanup(patch.stop)
        self.states = {}
        self.now = T0

    def cycle(self, profiles, nvd_key=None, advance=True):
        """One feed cycle at ``self.now``; ``{profile: the lines it emitted}``. Then an hour passes."""
        before = dict((p, len(self.lines.get(p, []))) for p in profiles)
        feeds = aw.Feeds(self.now, nvd_key=nvd_key)
        for profile, cfg in profiles.items():
            state = self.states.setdefault(profile, aw.load_state(profile))
            aw.poll_profile(profile, cfg, state, feeds)
        if advance:
            self.now += HOUR
        return dict((p, self.lines.get(p, [])[before[p]:]) for p in profiles)

    def restart(self):
        """What launchd's restart does to the daemon's memory: everything is reloaded from disk."""
        self.states = {}

    def seeded(self, profiles):
        """The first look at T0, then the catalog grows; the next cycle is at 13:00."""
        first = self.cycle(profiles)
        self.hub.later()
        return first

    def saved(self, profile):
        with open(os.path.join(self.state_dir, "%s.json" % profile)) as fh:
            return json.load(fh)

    def http_error(self, url, code, msg):
        """An HTTPError as urlopen raises it, body and all, closed when the test ends: one left open
        is an unraisable ResourceWarning on 3.14, which ``-W error`` cannot turn into a failure."""
        err = urllib.error.HTTPError(url, code, msg, {}, io.BytesIO(b""))
        self.addCleanup(err.close)
        return err


class FirstRunDoesNotFlood(Base):
    """A fresh install, or a slice added later, remembers what exists and announces nothing of it."""

    def test_the_first_cycle_announces_nothing_and_reads_only_the_catalog(self):
        self.hub.later()                        # everything new is already out at the first look
        self.now = T0 + 2 * HOUR
        out = self.cycle({"acme": ACME})
        self.assertEqual(out["acme"], [])
        self.assertEqual(self.hub.asked("http", aw.KEV_URL), 1)
        self.assertEqual(self.hub.asked("gh", "/advisories"), 0, "a seeded slice asks nothing")
        self.assertEqual(self.hub.asked("http", aw.NVD_URL), 0)
        saved = self.saved("acme")
        self.assertEqual(saved["kev_read"], "2026-09-29")
        self.assertEqual(saved["ghsa"], {"composer": {"from": "2026-09-29T14:00:00Z"},
                                         "maven": {"from": "2026-09-29T14:00:00Z"}})
        self.assertEqual(sorted(saved["nvd"]), ["openjdk", "php", "tomcat"])
        self.assertEqual(len([s for s in saved["seen"] if s.startswith("kev:")]), 8, "the whole catalog")
        self.assertTrue(any("first look" in n for n in self.notes), self.notes)

    def test_the_next_cycle_announces_only_what_came_after(self):
        self.hub.later()
        self.now = T0 + 2 * HOUR
        self.cycle({"acme": ACME})
        self.assertEqual(self.cycle({"acme": ACME})["acme"], [], "everything in the fixtures predates 14:00")

    def test_a_lost_state_file_seeds_again_rather_than_replaying(self):
        self.seeded({"acme": ACME})
        self.assertEqual(len(self.cycle({"acme": ACME})["acme"]), len(ACME_LINES))
        os.remove(os.path.join(self.state_dir, "acme.json"))
        self.restart()
        self.assertEqual(self.cycle({"acme": ACME})["acme"], [])

    def test_an_ecosystem_added_later_seeds_silently(self):
        self.seeded({"acme": ACME})
        self.cycle({"acme": ACME})                                   # 13:00
        wider = dict(ACME, ecosystems=dict(ACME["ecosystems"], npm=["lodash"]))
        self.assertEqual(self.cycle({"acme": wider})["acme"], [])     # 14:00: npm seeds
        later = self.cycle({"acme": wider})["acme"]                   # 15:00
        self.assertEqual(later, [])
        self.assertFalse(any("lodash" in l for l in self.lines["acme"]),
                         "lodash's advisory predates the npm slice")

    def test_kev_alert_turned_on_later_seeds_silently(self):
        quiet = dict(ACME, kev_alert=False)
        self.seeded({"acme": quiet})
        out = self.cycle({"acme": quiet})["acme"]
        self.assertFalse(any(" src=kev " in l for l in out), out)
        self.assertIn("exploited=yes", " ".join(out), "the catalog still marks a GHSA line")
        self.assertEqual(self.cycle({"acme": ACME})["acme"], [], "turning it on seeds")
        self.assertEqual(self.cycle({"acme": ACME})["acme"], [])

    def test_kev_alert_turned_off_and_back_on_seeds_silently(self):
        # Were the look kept while kev_alert is off, on -> off -> on would tell every entry added meanwhile.
        quiet = dict(ACME, kev_alert=False)
        self.seeded({"acme": ACME})
        on = self.cycle({"acme": ACME})["acme"]                                   # 2026-09-29 13:00
        self.assertEqual(ids([l for l in on if " src=kev " in l]),
                         ["CVE-2026-41001", "CVE-2026-41003", "CVE-2026-41004"])
        off = self.cycle({"acme": quiet})["acme"]                                 # 14:00: off
        self.assertIsNone(self.saved("acme")["kev_read"], "off forgets the look")
        for day, cve in ((2, "CVE-2026-41021"), (5, "CVE-2026-41022"), (8, "CVE-2026-41023")):
            self.hub.kev["vulnerabilities"].append(
                kev_entry(cve, "Microsoft", "Windows", (T0 + timedelta(days=day)).date().isoformat()))
            self.now = T0 + timedelta(days=day, hours=3)
            off += self.cycle({"acme": quiet})["acme"]
        self.assertFalse(any(" src=kev " in l for l in off), off)
        self.now = T0 + timedelta(days=10)                                        # back on, 10 days later
        back = self.cycle({"acme": ACME})["acme"]
        self.assertFalse(any(" src=kev " in l for l in back), "turned back on, KEV seeds: %r" % back)
        self.assertTrue(any("kev: first look" in n for n in self.notes))
        self.hub.kev["vulnerabilities"].append(
            kev_entry("CVE-2026-41024", "Microsoft", "Windows", (T0 + timedelta(days=10)).date().isoformat()))
        after = self.cycle({"acme": ACME})["acme"]
        self.assertEqual(ids([l for l in after if " src=kev " in l]), ["CVE-2026-41024"],
                         "what is added once it is on is told")

    def test_a_kev_failure_on_the_first_look_seeds_on_the_first_answer(self):
        self.hub.fail["kev"] = urllib.error.URLError("down")
        self.cycle({"acme": ACME})
        self.assertIsNone(self.saved("acme")["kev_read"])
        self.hub.later()
        del self.hub.fail["kev"]
        out = self.cycle({"acme": ACME})["acme"]
        self.assertFalse(any(" src=kev " in l for l in out), "the first answer seeds, it does not flood")


class MatchingPerProfile(Base):

    def setUp(self):
        super(MatchingPerProfile, self).setUp()
        self.profiles = {"acme": ACME, "globex": GLOBEX}
        self.seeded(self.profiles)
        self.out = self.cycle(self.profiles)

    def test_acme_is_told_exactly_its_stack(self):
        self.assertEqual(self.out["acme"], ACME_LINES)

    def test_globex_is_told_only_its_own(self):
        self.assertEqual(ids(self.out["globex"]), ["CVE-2026-41002", "GHSA-np10-aaaa-0010"])
        self.assertIn('match=keyword', self.out["globex"][0])
        self.assertIn("ecosystem=npm pkg=lodash severity=high", self.out["globex"][1])

    def test_each_feed_is_read_once_per_cycle_whatever_the_profiles(self):
        self.hub.calls = []
        self.hub.ghsa.append(dict(copy.deepcopy(self.hub.ghsa[0]), ghsa_id="GHSA-lv11-aaaa-0011",
                                  cve_id=None, updated_at="2026-09-29T13:10:00Z",
                                  published_at="2026-09-29T13:10:00Z", github_reviewed_at="2026-09-29T13:10:00Z"))
        twin = {"acme": ACME, "acme-twin": ACME}
        self.states["acme-twin"] = copy.deepcopy(self.states["acme"])
        out = self.cycle(twin)
        self.assertEqual(out["acme"], out["acme-twin"])
        self.assertEqual(ids(out["acme"]), ["GHSA-lv11-aaaa-0011"])
        self.assertIn("cve=- ", out["acme"][0], "an advisory with no CVE says so")
        self.assertEqual(self.hub.asked("http", aw.KEV_URL), 1)
        self.assertEqual(self.hub.asked("gh", "ecosystem=composer"), 1)
        self.assertEqual(self.hub.asked("http", "keywordSearch=php"), 1)

    def test_a_profile_without_a_block_gets_nothing_and_asks_nothing(self):
        self.hub.calls = []
        for cfg in (None, {}, {"vendors": [], "ecosystems": {}, "keywords": []},
                    {"ecosystems": {"cobol": ["*"]}}, {"min_severity": "high"}):
            with self.subTest(cfg=cfg):
                state = aw.fresh_state()
                holes = aw.poll_profile("initech", cfg, state, aw.Feeds(self.now))
                self.assertFalse(holes)
                self.assertEqual(state, aw.fresh_state())
        self.assertEqual(self.hub.calls, [])
        self.assertNotIn("initech", self.lines)
        self.assertFalse(os.path.exists(os.path.join(self.state_dir, "initech.json")))


class DedupeAcrossPolls(Base):

    def setUp(self):
        super(DedupeAcrossPolls, self).setUp()
        self.seeded({"acme": ACME})
        self.first = self.cycle({"acme": ACME})["acme"]

    def test_the_overlap_is_read_again_and_nothing_is_told_twice(self):
        self.assertEqual(self.first, ACME_LINES)
        for _ in range(3):
            self.assertEqual(self.cycle({"acme": ACME})["acme"], [])

    def test_a_restart_repeats_nothing(self):
        self.restart()
        self.assertEqual(self.cycle({"acme": ACME})["acme"], [])

    def test_a_cve_told_by_ghsa_is_not_told_again_by_nvd(self):
        told = [l for l in self.first if "CVE-2026-42001" in l]
        self.assertEqual(len(told), 1, told)
        self.assertIn("src=ghsa", told[0])

    def test_a_cve_told_by_kev_is_not_told_again_by_nvd(self):
        # CVE-2026-41004 (PHP) was told by KEV at 13:00; NVD
        # publishes it at 13:30, and a php keyword matches its CPE.
        self.assertIn("kev:CVE-2026-41004", self.saved("acme")["seen"])
        self.assertIn("cve:CVE-2026-41004", self.saved("acme")["seen"], "a KEV line records the CVE")
        self.hub.nvd.append(nvd_cve("CVE-2026-41004", "2026-09-29T13:30:00.000", "PHP argument injection.",
                                    cpes=[("cpe:2.3:a:php:php:*:*:*:*:*:*:*:*", True)]))
        self.assertEqual(self.cycle({"acme": ACME})["acme"], [])                    # 14:00

    def test_kev_and_ghsa_for_one_cve_are_both_told(self):
        # The KEV line says "exploited"; the GHSA line names the package. Both, on purpose.
        self.assertEqual([l.split(" ", 2)[1] for l in self.first if " id=CVE-2026-41003 " in l
                          or " cve=CVE-2026-41003 " in l], ["src=kev", "src=ghsa"])

    def test_an_item_held_below_the_bar_is_not_remembered(self):
        seen = self.saved("acme")["seen"]
        self.assertNotIn("ghsa:GHSA-sf03-aaaa-0003", seen)
        self.assertIn("ghsa:GHSA-lv01-aaaa-0001", seen)
        self.assertIn("cve:CVE-2026-43001", seen)

    def test_the_windows_keep_their_overlap_and_never_go_behind_the_seed(self):
        self.assertEqual(self.saved("acme")["ghsa"]["composer"], {"from": "2026-09-29T12:00:00Z"})
        self.cycle({"acme": ACME})                    # 14:00
        self.cycle({"acme": ACME})                    # 15:00
        self.assertEqual(self.saved("acme")["ghsa"]["composer"], {"from": "2026-09-29T13:00:00Z"})
        self.assertEqual(self.saved("acme")["nvd"]["php"], {"from": "2026-09-29T13:00:00Z"})

    def test_the_state_carries_the_build_and_the_seen_version(self):
        saved = self.saved("acme")
        self.assertEqual(saved["build"], aw.BUILD)
        self.assertEqual(saved["seen_v"], _seen.SEEN_V)
        self.assertEqual(saved["since"], "2026-09-29T13:00:00Z")


class WritesBeforeWindows(Base):
    """A line is recorded once it is written, and the windows move only after every line is: a
    write that fails (the log's disk full) loses nothing."""

    def test_a_failed_write_moves_no_window_and_the_next_cycle_tells_the_rest(self):
        self.seeded({"acme": ACME})
        self.cycle({"acme": ACME})                                       # 13:00
        self.cycle({"acme": ACME})                                       # 14:00
        late = copy.deepcopy(self.hub.ghsa[0])
        late.update(ghsa_id="GHSA-lv13-aaaa-0013", cve_id=None, published_at="2026-09-29T14:30:00Z",
                    github_reviewed_at="2026-09-29T14:30:00Z", updated_at="2026-09-29T14:30:00Z")
        later = copy.deepcopy(late)
        later.update(ghsa_id="GHSA-lv14-aaaa-0014")
        self.hub.ghsa += [late, later]
        real, written = aw.emit, []

        def disk_full_on_the_second(profile, line):
            if written:
                raise OSError(28, "No space left on device")
            written.append(line)
            real(profile, line)
        with mock.patch.object(aw, "emit", disk_full_on_the_second):
            with self.assertRaises(OSError):
                self.cycle({"acme": ACME})                               # 15:00
        state = self.states["acme"]
        self.assertEqual(state["ghsa"]["composer"], {"from": "2026-09-29T12:00:00Z"}, "would be 13:00")
        self.assertEqual(state["since"], "2026-09-29T14:00:00Z")
        self.assertEqual(ids(self.cycle({"acme": ACME})["acme"]), ["GHSA-lv14-aaaa-0014"])   # 16:00
        self.assertEqual(ids(self.lines["acme"]).count("GHSA-lv13-aaaa-0013"), 1)


class KevParsing(Base):

    def test_an_unremembered_entry_added_before_the_last_look_is_adopted_silently(self):
        self.seeded({"acme": ACME})
        out = self.cycle({"acme": ACME})["acme"]
        self.assertNotIn("CVE-2026-40999", " ".join(out), "Microsoft, but added 2026-09-01")
        self.assertIn("kev:CVE-2026-40999", self.saved("acme")["seen"])
        self.assertTrue(any("adopted silently" in n for n in self.notes), self.notes)

    def test_vendor_globs_and_product_names_match_case_insensitively(self):
        entry = {"vendorProject": "Microsoft", "product": "Windows"}
        for vendors in (["microsoft"], ["MICRO*"], ["windows"], ["Win*"]):
            rules, _ = aw.rules_of({"vendors": vendors})
            self.assertEqual(aw.kev_match(rules, entry), "vendor", vendors)
        rules, _ = aw.rules_of({"vendors": ["Micro"]})
        self.assertIsNone(aw.kev_match(rules, entry), "a vendor is a glob, not a substring")

    def test_a_keyword_must_be_a_whole_word(self):
        rules, _ = aw.rules_of({"keywords": ["php"]})
        self.assertEqual(aw.kev_match(rules, {"vendorProject": "PHP Group", "product": "PHP"}), "keyword")
        self.assertIsNone(aw.kev_match(rules, {"vendorProject": "phpMyAdmin", "product": "phpMyAdmin"}))
        self.assertTrue(aw._word("php", "a crash in php-fpm"))
        self.assertFalse(aw._word("php", "an out-of-bounds read in php_swoole_redis_server_onReceive()"),
                         "seen live: an identifier is not the product")
        self.assertTrue(aw._word("http server", "Apache HTTP Server 2.4"))

    def test_malformed_catalog_entries_are_skipped(self):
        self.hub.kev["vulnerabilities"] += ["not an object", {"cveID": "CVE-12-3"}, {"cveID": None},
                                            {"vendorProject": "Microsoft"}]
        self.seeded({"acme": ACME})
        self.assertEqual(self.cycle({"acme": ACME})["acme"], ACME_LINES)

    def test_a_catalog_without_its_list_is_a_hole(self):
        self.hub.kev = {"title": "maintenance"}
        self.cycle({"acme": ACME})
        self.assertTrue(any(l.startswith("type=degraded sub=kev ") for l in self.lines["acme"]),
                        self.lines.get("acme"))

    def test_a_failed_github_lookup_is_a_hole_and_is_asked_again(self):
        self.seeded({"acme": ACME})
        self.hub.fail["xref"] = RuntimeError("gh api /advisories failed: HTTP 502")
        out = self.cycle({"acme": ACME})["acme"]
        self.assertNotIn("CVE-2026-41003", ids(out), "its package match is unknown")
        self.assertTrue(any(l.startswith("type=degraded sub=ghsa-xref ") for l in out), out)
        self.assertNotIn("kev:CVE-2026-41003", self.saved("acme")["seen"])
        del self.hub.fail["xref"]
        again = self.cycle({"acme": ACME})["acme"]
        self.assertIn("CVE-2026-41003", ids(again))
        self.assertIn("type=degraded_recovered sub=ghsa-xref", again)

    def test_a_kev_failure_marks_exploited_unknown_and_tells_later(self):
        self.seeded({"acme": ACME})
        self.hub.fail["kev"] = self.http_error(aw.KEV_URL, 503, "Service Unavailable")
        out = self.cycle({"acme": ACME})["acme"]
        self.assertFalse(any(" src=kev " in l for l in out))
        self.assertIn("type=degraded sub=kev detail=HTTP 503", out)
        self.assertTrue(all(" exploited=? " in l for l in out if l.startswith("type=advisory")), out)
        self.assertEqual(self.saved("acme")["kev_read"], "2026-09-29", "the look did not move")
        del self.hub.fail["kev"]
        again = self.cycle({"acme": ACME})["acme"]
        self.assertEqual(ids([l for l in again if " src=kev " in l]),
                         ["CVE-2026-41001", "CVE-2026-41003", "CVE-2026-41004"])

    def test_an_entry_waiting_out_a_long_github_outage_is_judged_not_adopted(self):
        self.seeded({"acme": ACME})
        self.hub.fail["xref"] = RuntimeError("gh api /advisories failed: HTTP 502")
        for _ in range(9):
            out = self.cycle({"acme": ACME})["acme"]
            self.now += timedelta(days=1)
            self.assertNotIn("CVE-2026-41003", ids(out))
        self.assertEqual(self.saved("acme")["kev_read"], "2026-09-29", "the look stays incomplete")
        del self.hub.fail["xref"]
        later = self.cycle({"acme": ACME})["acme"]                 # 2026-10-08, nine days on
        self.assertIn("CVE-2026-41003", ids(later), "added 2026-09-29, still judged on its package")
        self.assertEqual(self.saved("acme")["kev_read"], "2026-10-08")

    def test_a_state_that_lost_the_catalogs_memory_looks_again_silently(self):
        self.seeded({"acme": ACME})
        saved = self.saved("acme")
        saved["seen"] = [s for s in saved["seen"] if not s.startswith("kev:")]
        with open(os.path.join(self.state_dir, "acme.json"), "w") as fh:
            json.dump(saved, fh)
        self.restart()
        self.assertIsNone(aw.load_state("acme")["kev_read"])
        out = self.cycle({"acme": ACME})["acme"]
        self.assertFalse(any(" src=kev " in l for l in out), "no replay of the catalog")
        self.assertEqual(ids([l for l in out if " src=ghsa " in l or " src=nvd " in l]),
                         ids(ACME_LINES[3:]), "the other feeds are unaffected")

    def test_a_withdrawn_advisory_is_no_package_match_for_kev(self):
        # Pins the withdrawn_at filter in the KEV -> GitHub lookup.
        self.seeded({"acme": ACME})
        self.hub.kev["vulnerabilities"] += [kev_entry("CVE-2026-42008", "Laravel", "Laravel Framework", "2026-09-29"),
                                            kev_entry("CVE-2026-42009", "Laravel", "Laravel Framework", "2026-09-29")]
        out = self.cycle({"acme": ACME})["acme"]
        kev = ids([l for l in out if " src=kev " in l])
        self.assertNotIn("CVE-2026-42008", kev, "its one advisory, GHSA-wd08 (laravel/framework), is withdrawn")
        self.assertIn("CVE-2026-42009", kev, "GHSA-bs09 is not, and names laravel/framework")
        self.assertIn("kev:CVE-2026-42008", self.saved("acme")["seen"], "judged, not waiting")

    def test_a_cve_new_to_kev_and_nvd_in_one_cycle_wakes_once(self):
        # A KEV line records cve:<cve> as well as kev:<cve>, and NVD dedupes on cve:<cve>.
        self.seeded({"acme": ACME})
        self.hub.nvd.append(nvd_cve("CVE-2026-41004", "2026-09-29T12:30:00.000", "PHP argument injection.",
                                    cpes=[("cpe:2.3:a:php:php:*:*:*:*:*:*:*:*", True)]))
        out = self.cycle({"acme": ACME})["acme"]
        self.assertEqual([l for l in out if "CVE-2026-41004" in l], [ACME_LINES[2]], "the KEV line only")
        self.assertEqual(out, ACME_LINES)

    def test_the_lookup_budget_defers_the_rest_to_the_next_cycle(self):
        self.seeded({"acme": ACME})
        with mock.patch.object(aw, "XREF_MAX_PER_CYCLE", 1):
            first = self.cycle({"acme": ACME})["acme"]
            second = self.cycle({"acme": ACME})["acme"]
        kev = ids([l for l in first + second if " src=kev " in l])
        self.assertEqual(sorted(kev), ["CVE-2026-41001", "CVE-2026-41003", "CVE-2026-41004"])
        self.assertEqual(len(kev), len(set(kev)))


class GhsaParsing(Base):

    def setUp(self):
        super(GhsaParsing, self).setUp()
        self.seeded({"acme": ACME})

    def test_newly_reviewed_is_new_and_an_old_one_updated_is_not(self):
        told = ids(self.cycle({"acme": ACME})["acme"])
        self.assertIn("GHSA-jk06-aaaa-0006", told, "published 2026-08-15, reviewed 12:35")
        self.assertNotIn("GHSA-lg07-aaaa-0007", told, "Log4Shell, re-touched at 12:40")

    def test_withdrawn_unmatched_and_pre_seed_advisories_are_not_told(self):
        told = ids(self.cycle({"acme": ACME})["acme"])
        for gid in ("GHSA-wd08-aaaa-0008", "GHSA-un04-aaaa-0004", "GHSA-bs09-aaaa-0009", "GHSA-np10-aaaa-0010"):
            self.assertNotIn(gid, told)

    def test_the_severity_bar_and_the_epss_lift(self):
        told = ids(self.cycle({"acme": ACME})["acme"])
        self.assertIn("GHSA-sf02-aaaa-0002", told, "low, but EPSS 0.35 >= epss_min 0.1")
        self.assertNotIn("GHSA-sf03-aaaa-0003", told, "medium, EPSS 0.01")
        rules, _ = aw.rules_of(ACME)
        self.assertTrue(aw.passes(rules, "unknown", None, False), "a missing severity does not hide a match")
        self.assertTrue(aw.passes(rules, "low", None, True), "an exploited CVE always passes")
        self.assertFalse(aw.passes(rules, "low", None, False))

    def test_paging_by_githubs_cursor_resumes_and_loses_nothing(self):
        with mock.patch.object(aw, "GHSA_PER_PAGE", 2), mock.patch.object(aw, "GHSA_MAX_PAGES", 1):
            told = self.cycle({"acme": ACME})["acme"]
            cut = self.saved("acme")["ghsa"]["composer"]
            self.assertEqual((cut["from"], cut["resume"]), ("2026-09-29T12:00:00Z", "2026-09-29T12:00:00Z"),
                             "the floor holds, and the next read starts where this one did ...")
            self.assertTrue(aw.GH_CURSOR.match(cut["after"]), "... at GitHub's cursor: %r" % cut)
            for _ in range(7):
                told += self.cycle({"acme": ACME})["acme"]
        ghsa = ids([l for l in told if " src=ghsa " in l])
        self.assertEqual(sorted(ghsa), ["GHSA-jk06-aaaa-0006", "GHSA-lv01-aaaa-0001",
                                        "GHSA-sf02-aaaa-0002", "GHSA-sp05-aaaa-0005"])
        self.assertEqual(len(ghsa), len(set(ghsa)), "each told once")
        self.assertTrue(any("the next cycle resumes at GitHub's cursor" in n for n in self.notes))
        self.assertEqual(self.saved("acme")["ghsa"]["composer"], {"from": "2026-09-29T18:00:00Z"}, "caught up")

    def crowd(self, n):
        """``n`` new laravel advisories all updated in one second, 12:50:00, and one at 12:55."""
        burst = [advisory("GHSA-cr%02d-aaaa-00%02d" % (i, i), None, "composer", "laravel/framework",
                          "2026-09-29T12:50:00Z") for i in range(n)]
        self.hub.ghsa += burst + [advisory("GHSA-cr99-aaaa-0099", None, "composer", "laravel/framework",
                                           "2026-09-29T12:55:00Z")]
        return [a["ghsa_id"] for a in burst] + ["GHSA-cr99-aaaa-0099"]

    def test_a_burst_inside_one_second_is_paged_through_not_skipped(self):
        # GitHub's cursor carries the advisory's id as well as its update time, so a second holding
        # more than a page is read whole. (A keyset on the time alone had to step past the second.)
        burst = self.crowd(5)
        with mock.patch.object(aw, "GHSA_PER_PAGE", 2):
            out = self.cycle({"acme": ACME})["acme"]                                # 13:00
            again = self.cycle({"acme": ACME})["acme"]                              # 14:00
        self.assertEqual([i for i in ids(out) if i.startswith("GHSA-cr")], burst)
        self.assertFalse(any(l.startswith("type=degraded") for l in out + again), out + again)
        self.assertEqual(ids(again), [], "the overlap's re-read tells nothing twice")
        self.assertEqual(self.saved("acme")["ghsa"]["composer"], {"from": "2026-09-29T12:00:00Z"})

    def test_a_burst_inside_one_second_bigger_than_a_cycle_resumes_mid_second(self):
        burst = self.crowd(5)
        told = []
        with mock.patch.object(aw, "GHSA_PER_PAGE", 2), mock.patch.object(aw, "GHSA_MAX_PAGES", 1):
            for _ in range(8):
                told += self.cycle({"acme": ACME})["acme"]
        cr = [i for i in ids(told) if i.startswith("GHSA-cr")]
        self.assertEqual(cr, burst, "every one, once, in order, two a cycle")
        self.assertNotIn("resume", self.saved("acme")["ghsa"]["composer"], "caught up")

    def test_a_short_page_github_names_a_next_page_for_is_not_the_end(self):
        # The Link header says whether there is more; ending at a short page would drop the rest.
        self.hub.short_pages = True
        burst = self.crowd(4)
        with mock.patch.object(aw, "GHSA_PER_PAGE", 3):                           # pages of two
            out = self.cycle({"acme": ACME})["acme"]
        self.assertEqual([i for i in ids(out) if i.startswith("GHSA-cr")], burst)
        self.assertEqual(self.saved("acme")["ghsa"]["composer"], {"from": "2026-09-29T12:00:00Z"})

    def test_an_empty_page_ends_the_read_whatever_the_link_header_says(self):
        self.hub.next_always = True
        with mock.patch.object(aw, "GHSA_MAX_PAGES", 3):
            out = self.cycle({"acme": ACME})["acme"]
        self.assertEqual(out, ACME_LINES)
        self.assertEqual(self.saved("acme")["ghsa"]["composer"], {"from": "2026-09-29T12:00:00Z"},
                         "complete: the window moves, no cursor is kept")

    def test_a_next_page_cursor_that_is_not_one_never_reaches_gh(self):
        self.hub.bad_cursor = "not a cursor&per_page=1"
        with mock.patch.object(aw, "GHSA_PER_PAGE", 2):
            out = self.cycle({"acme": ACME})["acme"]
        self.assertIn("type=degraded sub=ghsa detail=composer: ValueError: GitHub named a next page without a "
                      "readable cursor", out)
        self.assertFalse([p for k, p, _ in self.hub.calls if k == "gh" and "after=" in p])
        self.assertEqual(self.saved("acme")["ghsa"]["composer"], {"from": "2026-09-29T12:00:00Z"}, "held")

    def test_a_cursor_github_refuses_is_dropped_and_the_read_starts_again_by_time(self):
        with mock.patch.object(aw, "GHSA_PER_PAGE", 2), mock.patch.object(aw, "GHSA_MAX_PAGES", 1):
            told = self.cycle({"acme": ACME})["acme"]                              # 13:00: a cursor
            self.hub.refuse = lambda after: gh_failure(422, "Validation Failed")
            out = self.cycle({"acme": ACME})["acme"]                               # 14:00: refused
            self.assertTrue(any(l.startswith("type=degraded sub=ghsa detail=composer: ") for l in out), out)
            self.assertEqual(self.saved("acme")["ghsa"]["composer"],
                             {"from": "2026-09-29T12:00:00Z", "resume": "2026-09-29T12:00:00Z"},
                             "the cursor is dropped, not kept to be refused every cycle")
            self.hub.refuse = None
            told += out
            for _ in range(8):
                told += self.cycle({"acme": ACME})["acme"]
        ghsa = ids([l for l in told if " src=ghsa " in l])
        self.assertEqual(sorted(ghsa), ["GHSA-jk06-aaaa-0006", "GHSA-lv01-aaaa-0001",
                                        "GHSA-sf02-aaaa-0002", "GHSA-sp05-aaaa-0005"])
        self.assertEqual(len(ghsa), len(set(ghsa)), "each told once")

    def test_a_failure_that_is_not_a_refusal_keeps_the_walk(self):
        # Were any failure to drop the cursor, a 502, a timeout or a rate limit would start a long
        # walk again from its start. Only a refusal of the cursor does.
        with mock.patch.object(aw, "GHSA_PER_PAGE", 2), mock.patch.object(aw, "GHSA_MAX_PAGES", 1):
            told = self.cycle({"acme": ACME})["acme"]                              # 13:00: a cursor
            walk = self.saved("acme")["ghsa"]["composer"]
            self.assertIn("after", walk)
            for failure in (gh_failure(502), gh_failure(403, "API rate limit exceeded"), gh_failure(429),
                            gh_failure(None, "connection reset"), aw.subprocess.TimeoutExpired(["gh"], 45)):
                with self.subTest(failure=aw.describe(failure)):
                    self.hub.refuse = lambda after, failure=failure: failure
                    out = self.cycle({"acme": ACME})["acme"]
                    self.assertTrue(any(l.startswith("type=degraded sub=ghsa ") for l in out)
                                    or any("ghsa composer not fetched" in n for n in self.notes))
                    self.assertEqual(self.saved("acme")["ghsa"]["composer"], walk, "the walk is kept")
            self.hub.refuse = None
            for _ in range(8):
                told += self.cycle({"acme": ACME})["acme"]
        ghsa = ids([l for l in told if " src=ghsa " in l])
        self.assertEqual(sorted(ghsa), ["GHSA-jk06-aaaa-0006", "GHSA-lv01-aaaa-0001",
                                        "GHSA-sf02-aaaa-0002", "GHSA-sp05-aaaa-0005"])
        self.assertEqual(len(ghsa), len(set(ghsa)), "each told once")

    def test_a_refusal_of_a_later_pages_cursor_keeps_the_stored_one(self):
        # Only the request that carried the stored cursor can say the stored cursor is refused.
        with mock.patch.object(aw, "GHSA_PER_PAGE", 2), mock.patch.object(aw, "GHSA_MAX_PAGES", 2):
            self.crowd(6)
            self.cycle({"acme": ACME})                                             # 13:00: a cursor
            walk = self.saved("acme")["ghsa"]["composer"]
            self.hub.refuse = lambda after: None if after == walk["after"] else gh_failure(422, "Validation Failed")
            out = self.cycle({"acme": ACME})["acme"]                               # page 2 refused
            self.assertTrue(any(l.startswith("type=degraded sub=ghsa detail=composer: ") for l in out), out)
            self.assertEqual(self.saved("acme")["ghsa"]["composer"], walk)

    def test_a_full_page_without_a_next_link_is_not_the_end(self):
        # A Link header that did not come through, under a full page, is not the end of the read:
        # the next cycle reads on, by time, from the last advisory's second.
        self.hub.next_never = True
        late = advisory("GHSA-lt01-aaaa-0001", None, "composer", "laravel/framework", "2026-09-29T12:55:00Z")
        self.hub.ghsa.append(late)
        told = []
        with mock.patch.object(aw, "GHSA_PER_PAGE", 2):
            told += self.cycle({"acme": ACME})["acme"]                             # 13:00
            self.assertEqual(self.saved("acme")["ghsa"]["composer"],
                             {"from": "2026-09-29T12:00:00Z", "resume": "2026-09-29T12:26:00Z"},
                             "lv01 (12:21) and sf02 (12:26) filled the page: on from 12:26")
            for _ in range(6):
                told += self.cycle({"acme": ACME})["acme"]
        self.assertEqual(sorted(i for i in ids(told) if i.startswith("GHSA-l")),
                         ["GHSA-lt01-aaaa-0001", "GHSA-lv01-aaaa-0001"], "read to the end, each once")
        self.assertFalse(any(l.startswith("type=degraded") for l in told), told)
        self.assertNotIn("resume", self.saved("acme")["ghsa"]["composer"], "and the read completed")

    def test_a_full_page_inside_one_second_without_a_next_link_is_a_hole_not_a_skip(self):
        self.hub.next_never = True
        self.crowd(3)                                                              # three at 12:50:00
        told = []
        with mock.patch.object(aw, "GHSA_PER_PAGE", 2):
            for _ in range(6):
                told += self.cycle({"acme": ACME})["acme"]
        self.assertIn("type=degraded sub=ghsa detail=composer: ValueError: a full page of advisories updated "
                      "at 2026-09-29T12:50:00Z and no next page named", told)
        self.assertEqual(self.saved("acme")["ghsa"]["composer"],
                         {"from": "2026-09-29T12:00:00Z", "resume": "2026-09-29T12:50:00Z"},
                         "held at that second, loudly; nothing after it is passed over")
        self.assertNotIn("GHSA-cr99-aaaa-0099", ids(told))

    def test_an_exactly_full_last_page_inside_one_second_is_the_end_not_a_hole(self):
        # GitHub names a next page only when there is more, so an exactly full last page has none;
        # inside the read's own second that would read as a broken Link header. Asked one smaller,
        # the page leaves one over.
        self.hub.next_if_more = True
        burst = [advisory("GHSA-ef%02d-aaaa-00%02d" % (i, i), None, "composer", "laravel/framework",
                          "2026-09-29T12:50:00Z") for i in range(2)]
        self.hub.ghsa += burst
        self.states["acme"]["ghsa"]["composer"] = {"from": "2026-09-29T12:00:00Z", "resume": "2026-09-29T12:50:00Z"}
        self.hub.calls = []
        with mock.patch.object(aw, "GHSA_PER_PAGE", 2):
            out = self.cycle({"acme": ACME})["acme"]                               # 13:00
        self.assertEqual([i for i in ids(out) if i.startswith("GHSA-ef")], [a["ghsa_id"] for a in burst])
        self.assertFalse(any(l.startswith("type=degraded") for l in out), out)
        self.assertEqual(self.saved("acme")["ghsa"]["composer"], {"from": "2026-09-29T12:00:00Z"}, "complete")
        composer = [p for k, p, _ in self.hub.calls if k == "gh" and "ecosystem=composer" in p]
        self.assertEqual([urllib.parse.parse_qs(urllib.parse.urlsplit(p).query)["per_page"][0] for p in composer],
                         ["2", "1", "2"], "the page, the page one smaller (which names a next one), the rest")

    def test_a_held_match_keeps_githubs_walk_at_its_own_page(self):
        # Were a hold to reset the slice to the read's start and drop the cursor, a walk longer than
        # one cycle would go back to its start every cycle KEV stayed down.
        self.hub.fail["kev"] = self.http_error(aw.KEV_URL, 503, "Service Unavailable")
        with mock.patch.object(aw, "GHSA_PER_PAGE", 2), mock.patch.object(aw, "GHSA_MAX_PAGES", 1):
            self.cycle({"acme": ACME})                                             # 13:00: lv01, sf02
            first = self.saved("acme")["ghsa"]["composer"]["after"]
            self.cycle({"acme": ACME})                                             # 14:00: sf03 waits
            self.assertEqual(self.saved("acme")["ghsa"]["composer"],
                             {"from": "2026-09-29T12:00:00Z", "resume": "2026-09-29T12:00:00Z", "after": first},
                             "held at sf03's own page, not walked again from 12:00")
            self.hub.calls = []
            self.cycle({"acme": ACME})                                             # 15:00
            composer = [p for k, p, _ in self.hub.calls if k == "gh" and "ecosystem=composer" in p]
            self.assertEqual(len(composer), 1)
            self.assertIn("after=" + urllib.parse.quote(first, safe=""), composer[0])
            del self.hub.fail["kev"]
            told = []
            for _ in range(8):
                told += self.cycle({"acme": ACME})["acme"]
        self.assertNotIn("GHSA-sf03-aaaa-0003", ids(told), "judged once KEV answers: medium, not exploited")
        self.assertNotIn("resume", self.saved("acme")["ghsa"]["composer"], "and the walk finishes")

    def test_a_hold_keeps_the_walk_at_the_first_page_that_waits(self):
        # Matches wait on two pages; the walk must hold at the earlier one, or the match on it is
        # never read again. Here that one is exploited, so losing it would lose a line.
        self.hub.ghsa += [advisory("GHSA-ex01-aaaa-0001", "CVE-2026-41016", "composer", "symfony/console",
                                   "2026-09-29T12:28:30Z", severity="low"),
                          advisory("GHSA-sy18-aaaa-0018", "CVE-2026-42018", "composer", "symfony/process",
                                   "2026-09-29T12:45:00Z", severity="low")]
        self.crowd(2)
        self.hub.kev["vulnerabilities"].append(kev_entry("CVE-2026-41016", "Symfony", "Console", "2026-09-29"))
        self.hub.fail["kev"] = self.http_error(aw.KEV_URL, 503, "Service Unavailable")
        with mock.patch.object(aw, "GHSA_PER_PAGE", 2), mock.patch.object(aw, "GHSA_MAX_PAGES", 4):
            # pages: [lv01 sf02] [sf03 ex01] [un04 wd08] [sy18 cr00]: sf03, ex01 and sy18 wait on KEV
            self.cycle({"acme": ACME})                                             # 13:00
            held = self.saved("acme")["ghsa"]["composer"]
            self.assertEqual(json.loads(base64.b64decode(held["after"]).decode()[len("cursor:v2:"):])[1],
                             "GHSA-sf02-aaaa-0002", "held at the page after sf02: sf03's and ex01's")
            del self.hub.fail["kev"]
            told = []
            for _ in range(4):
                told += self.cycle({"acme": ACME})["acme"]
        self.assertEqual(ids(told).count("GHSA-ex01-aaaa-0001"), 1, told)
        self.assertIn(" id=GHSA-ex01-aaaa-0001 ", " ".join(l for l in told if "exploited=yes" in l))

    def test_a_failed_ecosystem_holds_its_window_and_the_others_move(self):
        real = self.hub.gh_api

        def maven_down(path, paged=False):
            if "ecosystem=maven" in path:
                raise RuntimeError("gh api /advisories failed: HTTP 502")
            return real(path, paged)
        with mock.patch.object(aw, "gh_api", maven_down):
            out = self.cycle({"acme": ACME})["acme"]
        self.assertTrue(any(l.startswith("type=degraded sub=ghsa detail=maven: ") for l in out), out)
        self.assertEqual(self.saved("acme")["ghsa"]["maven"], {"from": "2026-09-29T12:00:00Z"})
        later = ids(self.cycle({"acme": ACME})["acme"])
        self.assertIn("GHSA-jk06-aaaa-0006", later, "read once maven answers")

    def test_package_names_follow_their_ecosystems_rules(self):
        rules, _ = aw.rules_of({"ecosystems": {"pip": ["django-rest-framework"], "maven": ["org.apache.logging.log4j:*"]}})
        vulns = [{"package": {"ecosystem": "pip", "name": "Django_REST.framework"}},
                 {"package": {"ecosystem": "maven", "name": "org.apache.logging.log4j:log4j-core"}},
                 {"package": {"ecosystem": "maven", "name": "org.apache.logging.log4jx:core"}},
                 {"package": {"ecosystem": "npm", "name": "django-rest-framework"}},
                 "not an object", {"package": None}]
        self.assertEqual(aw.package_matches(rules, vulns),
                         [("pip", "Django_REST.framework"), ("maven", "org.apache.logging.log4j:log4j-core")])


class NvdParsing(Base):

    def setUp(self):
        super(NvdParsing, self).setUp()
        self.seeded({"acme": ACME})

    def test_cpe_is_authoritative_and_the_description_is_the_fallback(self):
        told = self.cycle({"acme": ACME})["acme"]
        nvd = dict((i, l) for i, l in zip(ids(told), told) if " src=nvd " in l)
        self.assertIn("via=cpe", nvd["CVE-2026-43001"])
        self.assertIn("via=text", nvd["CVE-2026-43002"])
        self.assertNotIn("CVE-2026-43003", nvd, "IntelliJ's CPE, Tomcat only in the text")

    def test_a_platform_the_product_runs_on_is_not_the_product(self):
        # Counted, a "running on" CPE (vulnerable: false) would make `windows`, `linux` and `android`
        # authoritative via=cpe matches for third-party apps.
        app = nvd_cve("CVE-2026-43030", "2026-09-29T13:30:00.000",
                      "Acme Widget for Windows mishandles a crafted file.",
                      cpes=[("cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*", True),
                            ("cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*", False)])
        self.assertEqual(aw._cpes(app), [("acme", "widget")])
        self.assertIsNone(aw.nvd_match("windows", app), "NVD's analysis names the product, and it is Widget")
        self.assertEqual(aw.nvd_match("widget", app), "cpe")
        platform_only = nvd_cve("CVE-2026-43031", "2026-09-29T13:30:00.000", "A flaw in Windows Widget.",
                                cpes=[("cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*", False)])
        self.assertEqual(aw._cpes(platform_only), [])
        self.assertEqual(aw.nvd_match("windows", platform_only), "text", "no vulnerable CPE: the text decides")

    def test_rejected_partial_words_and_low_severity_are_not_told(self):
        told = ids(self.cycle({"acme": ACME})["acme"])
        self.assertNotIn("CVE-2026-43004", told, "rejected")
        self.assertNotIn("CVE-2026-43007", told, "phpMyAdmin is not php")
        self.assertNotIn("CVE-2026-43006", told, "LOW, EPSS 0.001")
        self.assertNotIn("CVE-2026-43000", told, "published before the first look")

    def test_without_a_key_nvd_requests_are_six_seconds_apart(self):
        self.hub.pauses[:] = []
        self.cycle({"acme": ACME})
        self.assertEqual(self.hub.asked("http", aw.NVD_URL), 3)
        self.assertEqual(len(self.hub.pauses), 2)
        self.assertTrue(all(5.0 < p <= aw.NVD_GAP_SECS for p in self.hub.pauses), self.hub.pauses)

    def test_the_key_rides_a_header_never_a_url_a_line_or_a_note(self):
        key = "nvd-key-0123456789abcdef"
        self.hub.calls = []
        self.cycle({"acme": ACME}, nvd_key=key)
        nvd = [(url, h) for kind, url, h in self.hub.calls if kind == "http" and url.startswith(aw.NVD_URL)]
        self.assertTrue(nvd)
        for url, headers in nvd:
            self.assertEqual(headers.get("apiKey"), key)
            self.assertNotIn(key, url)
        for url, headers in [(u, h) for k, u, h in self.hub.calls if not u.startswith(aw.NVD_URL)]:
            self.assertNotIn("apiKey", headers, "the key goes to NVD only")
        self.hub.fail["nvd"] = self.http_error(aw.NVD_URL, 403, "Forbidden")
        self.cycle({"acme": ACME}, nvd_key=key)
        written = json.dumps([self.lines, self.notes, self.saved("acme")])
        self.assertNotIn(key, written)
        self.assertIn("type=degraded sub=nvd detail=", " ".join(self.lines["acme"]))

    def test_a_refusal_stops_nvd_for_the_rest_of_the_cycle(self):
        self.hub.fail["nvd"] = self.http_error(aw.NVD_URL, 403, "Forbidden")
        self.hub.calls = []
        self.cycle({"acme": ACME})
        self.assertEqual(self.hub.asked("http", aw.NVD_URL), 1, "one refusal, then no more asking")
        self.assertEqual(self.saved("acme")["nvd"]["tomcat"], {"from": "2026-09-29T12:00:00Z"},
                         "every keyword's window is held")

    def test_severity_reads_the_newest_cvss_and_prefers_nvds_own(self):
        cve = {"metrics": {
            "cvssMetricV2": [{"type": "Primary", "baseSeverity": "LOW"}],
            "cvssMetricV31": [{"type": "Secondary", "cvssData": {"baseSeverity": "MEDIUM"}},
                              {"type": "Primary", "cvssData": {"baseSeverity": "CRITICAL"}}]}}
        self.assertEqual(aw.nvd_severity(cve), "critical")
        self.assertEqual(aw.nvd_severity({"metrics": {}}), "unknown")
        self.assertEqual(aw.nvd_severity({"metrics": None}), "unknown")


class TheKeyStaysWithNvd(unittest.TestCase):
    """The NVD key is an unredirected header: a 3xx from NVD to another host, even over plain http,
    does not carry it. The
    suite runs no servers, so this drives urllib's own redirect step on the request the daemon built."""

    def test_a_redirect_does_not_carry_the_key(self):
        key = "nvd-key-0123456789abcdef"
        sent = []

        def urlopen(req, timeout):
            sent.append(req)
            return io.BytesIO(b'{"totalResults": 0, "vulnerabilities": []}')
        with mock.patch.object(aw.urllib.request, "urlopen", urlopen):
            doc = _real_http_get_json(aw.NVD_URL + "?keywordSearch=php", headers={"apiKey": key})
        self.assertEqual(doc, {"totalResults": 0, "vulnerabilities": []})
        (req,) = sent
        self.assertEqual(req.get_header("Apikey"), key, "NVD is sent the key")
        self.assertNotIn("Apikey", req.headers, "as an unredirected header, not an ordinary one")
        for code in (301, 302, 303, 307):
            hop = urllib.request.HTTPRedirectHandler().redirect_request(
                req, io.BytesIO(), code, "Moved", {}, "http://elsewhere.example/cves")
            self.assertIsNone(hop.get_header("Apikey"), "HTTP %d" % code)
            self.assertEqual(hop.get_header("User-agent"), aw.USER_AGENT, "the rest still travels")

    def test_a_request_without_a_key_has_none(self):
        sent = []
        with mock.patch.object(aw.urllib.request, "urlopen",
                               lambda req, timeout: sent.append(req) or io.BytesIO(b"{}")):
            _real_http_get_json(aw.KEV_URL)
        self.assertEqual(sorted(k for k, _ in sent[0].header_items()), ["Accept", "User-agent"])


#: A profile that asks NVD one keyword and lets everything through the bar.
ZLIB = {"keywords": ["zlib"]}


def nvd_at(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000")


class NvdPagingAndWindows(Base):
    """NVD is read a page at a time, in its own order (publication time, oldest first), at most
    NVD_MAX_PAGES a cycle, over at most the 120 days NVD accepts."""

    def setUp(self):
        super(NvdPagingAndWindows, self).setUp()
        self.seeded({"zlib-co": ZLIB})                       # 12:00: the window starts here

    def zlib(self, n):
        """``n`` new zlib CVEs, published five minutes apart from 12:05."""
        cids = []
        for i in range(n):
            cid = "CVE-2026-441%02d" % i
            self.hub.nvd.append(nvd_cve(cid, nvd_at(T0 + timedelta(minutes=5 * (i + 1))),
                                        "zlib inflate mishandles a crafted stream (%d)." % i))
            cids.append(cid)
        return cids

    def asked(self):
        return [dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))
                for kind, url, _ in self.hub.calls if kind == "http" and url.startswith(aw.NVD_URL)]

    def test_a_window_bigger_than_a_page_is_read_page_by_page(self):
        cids = self.zlib(5)
        self.hub.calls = []
        with mock.patch.object(aw, "NVD_PER_PAGE", 2):
            out = self.cycle({"zlib-co": ZLIB})["zlib-co"]                      # 13:00
        self.assertEqual(ids(out), cids)
        self.assertEqual([(q["startIndex"], q["resultsPerPage"]) for q in self.asked()],
                         [("0", "2"), ("2", "2"), ("4", "2")])
        self.assertEqual(self.saved("zlib-co")["nvd"]["zlib"], {"from": "2026-09-29T12:00:00Z"})

    def test_a_read_cut_short_keeps_its_floor_and_resumes_where_it_stopped(self):
        cids = self.zlib(7)                                                     # 12:05 .. 12:35
        with mock.patch.object(aw, "NVD_PER_PAGE", 2), mock.patch.object(aw, "NVD_MAX_PAGES", 2):
            first = self.cycle({"zlib-co": ZLIB})["zlib-co"]                    # 13:00
            self.assertEqual(ids(first), cids[:4], "two pages of two")
            self.assertEqual(self.saved("zlib-co")["nvd"]["zlib"],
                             {"from": "2026-09-29T12:00:00Z", "resume": "2026-09-29T12:20:00Z"})
            self.assertFalse(any(l.startswith("type=degraded") for l in first), "a delay, not a hole")
            self.assertTrue(any("the next cycle resumes at 2026-09-29T12:20:00Z" in n for n in self.notes))
            second = self.cycle({"zlib-co": ZLIB})["zlib-co"]                   # 14:00
            self.assertEqual(ids(second), cids[4:], "the rest, and nothing twice")
            self.assertEqual(self.saved("zlib-co")["nvd"]["zlib"], {"from": "2026-09-29T12:00:00Z"})
            for _ in range(2):
                self.assertEqual(self.cycle({"zlib-co": ZLIB})["zlib-co"], [])
        self.assertEqual(self.saved("zlib-co")["nvd"]["zlib"], {"from": "2026-09-29T14:00:00Z"})

    def test_a_cut_read_out_of_publication_order_is_read_in_halves_and_progresses(self):
        # Held at its floor, such a read would ask the same question every cycle while the window
        # grew, and the oldest CVEs would never be told.
        cids = self.zlib(7)                                                     # 12:05 .. 12:35
        self.hub.nvd_newest_first = True
        told = []
        with mock.patch.object(aw, "NVD_PER_PAGE", 2), mock.patch.object(aw, "NVD_MAX_PAGES", 2):
            first = self.cycle({"zlib-co": ZLIB})["zlib-co"]                    # 13:00
            self.assertEqual(sorted(ids(first)), sorted(cids[3:]), "the newest four")
            self.assertIn("type=degraded sub=nvd detail=zlib: more than 4 CVEs in the window, not in "
                          "publication order; it is read in halves, to 2026-09-29T12:30:00Z first", first)
            self.assertEqual(self.saved("zlib-co")["nvd"]["zlib"],
                             {"from": "2026-09-29T12:00:00Z", "until": "2026-09-29T12:30:00Z"})
            self.restart()                                                      # the half survives a restart
            self.assertEqual(aw.load_state("zlib-co")["nvd"]["zlib"],
                             {"from": "2026-09-29T12:00:00Z", "until": "2026-09-29T12:30:00Z"})
            told += first
            for _ in range(11):
                told += self.cycle({"zlib-co": ZLIB})["zlib-co"]
        self.assertEqual(sorted(ids(told)), cids, "every one, once")
        self.assertEqual(sorted(self.saved("zlib-co")["nvd"]["zlib"]), ["from"], "caught up")

    def test_a_completed_half_reads_on_and_loses_nothing_past_it(self):
        # Moving the window on, as for a whole read, once the first half completes would lose what
        # lies past it.
        early = [("CVE-2026-44210", 10), ("CVE-2026-44220", 20)]
        late = [("CVE-2026-442%d" % m, m) for m in (31, 35, 39, 43, 47, 51, 55)]
        for cid, minute in early + late:
            self.hub.nvd.append(nvd_cve(cid, nvd_at(T0 + timedelta(minutes=minute)), "zlib bug."))
        self.hub.nvd_newest_first = True
        told = []
        with mock.patch.object(aw, "NVD_PER_PAGE", 2), mock.patch.object(aw, "NVD_MAX_PAGES", 2):
            told += self.cycle({"zlib-co": ZLIB})["zlib-co"]                    # 13:00: the newest four
            self.assertEqual(sorted(ids(told)), ["CVE-2026-44243", "CVE-2026-44247", "CVE-2026-44251",
                                                 "CVE-2026-44255"])
            self.assertEqual(self.saved("zlib-co")["nvd"]["zlib"]["until"], "2026-09-29T12:30:00Z")
            self.now = T0 + timedelta(hours=7)                                  # 19:00: well past the overlap
            told += self.cycle({"zlib-co": ZLIB})["zlib-co"]                    # the first half, whole
            self.assertEqual(self.saved("zlib-co")["nvd"]["zlib"]["resume"], "2026-09-29T12:30:00Z",
                             "on from the half's end, not from now less the overlap")
            for _ in range(12):
                told += self.cycle({"zlib-co": ZLIB})["zlib-co"]
        self.assertEqual(sorted(ids(told)), sorted(cid for cid, _ in early + late), "three lay past the first "
                         "read, unread, beyond the half: each is told, once")
        self.assertEqual(sorted(self.saved("zlib-co")["nvd"]["zlib"]), ["from"], "caught up")

    def test_a_halved_read_catches_up_while_new_cves_keep_arriving(self):
        # Widened back to now at once after a half completes, the read is cut and halved again, and
        # under steady inflow falls behind for good (a backlog of 20, newest first, 4 a cycle, one new
        # CVE an hour: never caught up). It widens step by step.
        self.hub.nvd_newest_first = True
        cids = []
        for i in range(20):
            cid = "CVE-2026-45%03d" % i
            self.hub.nvd.append(nvd_cve(cid, nvd_at(T0 + timedelta(seconds=150 * (i + 1))), "zlib bug %d." % i))
            cids.append(cid)
        told, caught_up = [], None
        with mock.patch.object(aw, "NVD_PER_PAGE", 2), mock.patch.object(aw, "NVD_MAX_PAGES", 2):
            for n in range(1, 46):
                cid = "CVE-2026-46%03d" % n
                self.hub.nvd.append(nvd_cve(cid, nvd_at(self.now - timedelta(minutes=30)), "zlib new %d." % n))
                cids.append(cid)
                told += self.cycle({"zlib-co": ZLIB})["zlib-co"]
                if set(ids(told)) >= set(cids) and sorted(self.saved("zlib-co")["nvd"]["zlib"]) == ["from"]:
                    caught_up = n
                    break
        self.assertIsNotNone(caught_up, "not caught up in 45 cycles: %d of %d told" % (len(set(ids(told))), len(cids)))
        self.assertEqual(len(ids(told)), len(set(ids(told))), "each told once")

    def test_a_halved_windows_end_that_is_not_ahead_of_its_start_and_behind_now_is_ignored(self):
        for n, until in enumerate(("2026-09-29T11:00:00Z", "2026-09-29T12:00:00Z", "2026-09-29T15:00:00Z")):
            with self.subTest(until=until):
                cid = "CVE-2026-4430%d" % n
                self.hub.nvd.append(nvd_cve(cid, nvd_at(T0 + timedelta(minutes=30 + n)), "zlib bug."))
                self.states["zlib-co"]["nvd"]["zlib"] = {"from": "2026-09-29T12:00:00Z", "until": until}
                self.hub.calls = []
                out = self.cycle({"zlib-co": ZLIB}, advance=False)["zlib-co"]
                (q,) = self.asked()
                self.assertEqual((q["pubStartDate"], q["pubEndDate"]),
                                 ("2026-09-29T12:00:00.000", "2026-09-29T13:00:00.000"), "the whole window")
                self.assertIn(cid, ids(out))

    def test_a_hold_inside_a_halved_window_keeps_the_part_it_is_in(self):
        # Without `until`, the re-read would be the whole window again.
        strict = {"keywords": ["zlib"], "min_severity": "high"}
        self.cycle({"zlib-strict": strict})                                     # 13:00: seeds
        self.states["zlib-strict"]["nvd"]["zlib"] = {"from": "2026-09-29T13:00:00Z", "until": "2026-09-29T13:30:00Z"}
        self.hub.nvd.append(nvd_cve("CVE-2026-44400", nvd_at(T0 + timedelta(hours=1, minutes=20)), "zlib bug.",
                                    severity="LOW"))
        self.hub.fail["kev"] = self.http_error(aw.KEV_URL, 503, "Service Unavailable")
        out = self.cycle({"zlib-strict": strict})["zlib-strict"]                # 14:00: it waits on KEV
        self.assertNotIn("CVE-2026-44400", ids(out))
        self.assertEqual(self.saved("zlib-strict")["nvd"]["zlib"],
                         {"from": "2026-09-29T13:00:00Z", "resume": "2026-09-29T13:20:00Z",
                          "until": "2026-09-29T13:30:00Z"})

    def outage_in_parts(self, strict, until=None):
        """KEV down; newest first, 4 a cycle; seven HIGH zlib CVEs from 13:05 to 13:45 and a LOW one at
        13:48 that waits on KEV. The slice starts at 13:00, ``until`` given. ``(the slice after the
        first cycle, the HIGH ones, what is told over seven cycles)``."""
        self.cycle({"zlib-strict": strict})                                     # 13:00: seeds
        high = ["CVE-2026-4450%d" % i for i in range(7)]
        for cid, minute in zip(high, (5, 10, 15, 20, 25, 40, 45)):
            self.hub.nvd.append(nvd_cve(cid, nvd_at(T0 + timedelta(hours=1, minutes=minute)), "zlib bug."))
        self.hub.nvd.append(nvd_cve("CVE-2026-44510", nvd_at(T0 + timedelta(hours=1, minutes=48)), "zlib bug.",
                                    severity="LOW"))
        if until is not None:
            self.states["zlib-strict"]["nvd"]["zlib"] = {"from": "2026-09-29T13:00:00Z", "until": until}
        self.hub.nvd_newest_first = True
        self.hub.fail["kev"] = self.http_error(aw.KEV_URL, 503, "Service Unavailable")
        told = []
        with mock.patch.object(aw, "NVD_PER_PAGE", 2), mock.patch.object(aw, "NVD_MAX_PAGES", 2):
            told += self.cycle({"zlib-strict": strict})["zlib-strict"]          # 14:00: cut, and a match waits
            first = self.saved("zlib-strict")["nvd"]["zlib"]
            for _ in range(6):
                told += self.cycle({"zlib-strict": strict})["zlib-strict"]
        return first, high, told

    def test_a_hold_in_the_cycle_that_halves_the_window_keeps_the_half(self):
        # Without the planned `until`, a hold in the same cycle as the cut would drop the half it had
        # just planned: the next read would be the whole window again, cut again and held again, and
        # nothing older told while KEV was down.
        first, high, told = self.outage_in_parts({"keywords": ["zlib"], "min_severity": "high"})
        self.assertEqual(first, {"from": "2026-09-29T13:00:00Z", "until": "2026-09-29T13:30:00Z"},
                         "the halving's midpoint, kept by the hold")
        self.assertEqual(sorted(i for i in ids(told) if i in high), high, "all told while KEV is down")
        self.assertNotIn("CVE-2026-44510", ids(told), "the LOW match still waits")

    def test_a_hold_in_a_part_that_is_cut_keeps_the_narrower_half(self):
        # The part being read ends at 13:50 and is cut: the hold keeps the half it plans (to 13:25),
        # the narrowest end past the match, not the part's own end, which would be read and cut again.
        first, high, told = self.outage_in_parts({"keywords": ["zlib"], "min_severity": "high"},
                                                 until="2026-09-29T13:50:00Z")
        self.assertEqual(first, {"from": "2026-09-29T13:00:00Z", "until": "2026-09-29T13:25:00Z"})
        self.assertEqual(sorted(i for i in ids(told) if i in high), high, "all told while KEV is down")
        self.assertNotIn("CVE-2026-44510", ids(told))

    def test_a_full_read_inside_one_second_steps_past_it_and_says_so(self):
        # In publication order, but more than a read's worth published in the window's first
        # second: no later time in that second to resume from, so the read steps one second on.
        same = ["CVE-2026-4415%d" % i for i in range(3)]
        for cid in same:
            self.hub.nvd.append(nvd_cve(cid, "2026-09-29T12:00:00.000", "zlib inflate overflow."))
        self.hub.nvd.append(nvd_cve("CVE-2026-44160", "2026-09-29T12:10:00.000", "zlib inflate overflow."))
        with mock.patch.object(aw, "NVD_PER_PAGE", 2), mock.patch.object(aw, "NVD_MAX_PAGES", 1):
            first = self.cycle({"zlib-co": ZLIB})["zlib-co"]                    # 13:00
            self.assertEqual(ids(first), same[:2])
            self.assertIn("type=degraded sub=nvd detail=zlib: more than 2 CVEs published at "
                          "2026-09-29T12:00:00Z; the rest of that second not read", first)
            self.assertEqual(self.saved("zlib-co")["nvd"]["zlib"],
                             {"from": "2026-09-29T12:00:00Z", "resume": "2026-09-29T12:00:01Z"})
            second = self.cycle({"zlib-co": ZLIB})["zlib-co"]                   # 14:00
        self.assertEqual(ids(second), ["CVE-2026-44160"], "the read went on past that second")

    def test_the_window_is_cut_to_the_120_days_nvd_accepts(self):
        self.states["zlib-co"]["nvd"]["zlib"] = {"from": aw.iso(self.now - timedelta(days=200))}
        for cid, ago in (("CVE-2026-44201", timedelta(days=150)), ("CVE-2026-44202", timedelta(days=100)),
                         ("CVE-2026-44203", timedelta(minutes=30))):
            self.hub.nvd.append(nvd_cve(cid, nvd_at(self.now - ago), "zlib deflate overflow."))
        self.hub.calls = []
        out = self.cycle({"zlib-co": ZLIB})["zlib-co"]                          # 13:00
        self.assertEqual(ids(out), ["CVE-2026-44202", "CVE-2026-44203"], "150 days ago is past NVD's limit")
        self.assertIn("type=degraded sub=nvd detail=zlib: the window from 2026-03-13T13:00:00Z is past NVD's "
                      "120-day limit; CVEs published before 2026-06-02T13:00:00Z are not read", out,
                      "what is cut is lost, so it is a hole, not only a note")
        (q,) = self.asked()
        window = _seen.parse_ts(q["pubEndDate"]) - _seen.parse_ts(q["pubStartDate"])
        self.assertLessEqual(window, timedelta(days=120))
        self.assertTrue(any("cut to NVD's 120-day limit" in n for n in self.notes), self.notes)


class EpssDegradesGracefully(Base):

    def setUp(self):
        super(EpssDegradesGracefully, self).setUp()
        self.seeded({"acme": ACME})
        self.hub.fail["epss"] = urllib.error.URLError("api.first.org unreachable")
        self.out = self.cycle({"acme": ACME})["acme"]

    def test_lines_still_go_out_with_the_embedded_score_or_a_question_mark(self):
        lines = dict(zip(ids(self.out), [l for l in self.out if l.startswith("type=advisory")]))
        self.assertIn("epss=? ", lines["CVE-2026-41001"])
        self.assertIn("epss=0.004 ", lines["GHSA-lv01-aaaa-0001"] + " ", "GitHub's own score")
        self.assertIn("epss=0.07 ", lines["GHSA-jk06-aaaa-0006"] + " ")
        self.assertIn("epss=? ", lines["CVE-2026-43001"])
        self.assertEqual(sum(1 for l in self.out if l.startswith("type=degraded sub=epss detail=unreachable")), 1)

    def test_the_cycle_completes_and_the_windows_move(self):
        saved = self.saved("acme")
        self.assertEqual(saved["since"], "2026-09-29T13:00:00Z")
        self.assertEqual(saved["kev_read"], "2026-09-29")

    def test_an_item_only_epss_could_lift_is_told_once_epss_answers(self):
        self.assertNotIn("GHSA-sf02-aaaa-0002", ids(self.out), "low, and no score to lift it")
        del self.hub.fail["epss"]
        again = self.cycle({"acme": ACME})["acme"]
        self.assertEqual(ids(again), ["GHSA-sf02-aaaa-0002"])
        self.assertIn("type=degraded_recovered sub=epss", again)

    def test_a_dead_epss_is_promoted_after_three_cycles(self):
        self.cycle({"acme": ACME})
        out = self.cycle({"acme": ACME})["acme"]
        self.assertTrue(any(l.startswith("error: sub-fetch epss failing repeatedly (3 consecutive cycles)")
                            for l in out), out)


class EpssBatches(Base):
    """FIRST is asked EPSS_BATCH CVEs at a time, each request naming its own ``limit``, and an answer
    that is not OK is a hole."""

    def cves(self, n):
        out = ["CVE-2026-5%04d" % i for i in range(n)]
        for i, cve in enumerate(out):
            self.hub.epss[cve] = epss_row(cve, (i % 100) / 100.0)
        return out

    def asked(self):
        return [dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))
                for kind, url, _ in self.hub.calls if kind == "http" and url.startswith(aw.EPSS_URL)]

    def test_many_cves_are_asked_in_batches_and_every_score_lands(self):
        cves = self.cves(250)
        scores = aw.Feeds(self.now).epss(cves)
        self.assertEqual([(len(q["cve"].split(",")), q["limit"]) for q in self.asked()],
                         [(100, "100"), (100, "100"), (50, "50")])
        self.assertEqual(scores, dict((cve, (i % 100) / 100.0) for i, cve in enumerate(cves)))

    def test_a_batch_bigger_than_firsts_default_page_names_its_limit(self):
        cves = self.cves(150)
        with mock.patch.object(aw, "EPSS_BATCH", 150):
            scores = aw.Feeds(self.now).epss(cves)
        self.assertEqual(len(self.asked()), 1)
        self.assertEqual([c for c, s in sorted(scores.items()) if s is None], [],
                         "FIRST's default page of 100 would have left 50 unscored")

    def test_an_answer_that_is_not_ok_is_a_hole_and_the_lines_still_go_out(self):
        self.seeded({"acme": ACME})
        self.hub.epss_status = "ERROR"
        out = self.cycle({"acme": ACME})["acme"]                                    # 13:00
        self.assertIn("type=degraded sub=epss detail=ValueError: the EPSS answer is not OK", out)
        lines = dict(zip(ids(out), [l for l in out if l.startswith("type=advisory")]))
        self.assertIn("epss=? ", lines["CVE-2026-41001"])
        self.assertIn("epss=0.07 ", lines["GHSA-jk06-aaaa-0006"] + " ", "GitHub's own score")
        self.assertNotIn("GHSA-sf02-aaaa-0002", lines, "low, and only FIRST's score can lift it: it waits")
        self.hub.epss_status = "OK"
        again = self.cycle({"acme": ACME})["acme"]                                  # 14:00
        self.assertEqual(ids(again), ["GHSA-sf02-aaaa-0002"])
        self.assertIn("type=degraded_recovered sub=epss", again)


class AnOutageHoldsWhatItGates(Base):
    """A match below the bar that only KEV (exploited) or EPSS (``epss_min``) could lift is neither
    told nor dropped while that feed is down, however long it stays down: its window keeps its floor,
    and the match is judged, and told once if it passes, when the feed answers (moving the floor past
    it would lose it for good once the outage outlasted OVERLAP)."""

    def setUp(self):
        super(AnOutageHoldsWhatItGates, self).setUp()
        self.seeded({"acme": ACME})
        self.assertEqual(self.cycle({"acme": ACME})["acme"], ACME_LINES)          # 13:00

    def outage(self, feed, error, hours=4):
        """``feed`` down for ``hours`` hourly cycles (twice OVERLAP), then back for three; the lines
        told while it was down, and after."""
        self.hub.fail[feed] = error
        during = []
        for _ in range(hours):
            during += self.cycle({"acme": ACME})["acme"]
        held = self.saved("acme")
        del self.hub.fail[feed]
        after = []
        for _ in range(3):
            after += self.cycle({"acme": ACME})["acme"]
        return during, held, after

    def test_a_kev_outage_longer_than_the_overlap_loses_no_exploited_match(self):
        # Low, with no score anywhere: only "exploited" lifts it over min_severity high.
        self.hub.ghsa.append(advisory("GHSA-sy15-aaaa-0015", "CVE-2026-41015", "composer", "symfony/console",
                                      "2026-09-29T13:30:00Z", severity="low"))
        self.hub.kev["vulnerabilities"].append(kev_entry("CVE-2026-41015", "Symfony", "Console", "2026-09-29"))
        during, held, after = self.outage("kev", self.http_error(aw.KEV_URL, 503, "Service Unavailable"))
        self.assertNotIn("GHSA-sy15-aaaa-0015", ids(during), "exploited is unknown: not told, not dropped")
        self.assertEqual(held["ghsa"]["composer"],
                         {"from": "2026-09-29T12:00:00Z", "resume": "2026-09-29T12:28:00Z"},
                         "the floor holds; the re-read starts at the first match KEV must judge "
                         "(GHSA-sf03, medium, CVE-2026-42003)")
        told = [l for l in after if " id=GHSA-sy15-aaaa-0015 " in l]
        self.assertEqual(len(told), 1, after)
        self.assertIn(" severity=low exploited=yes ", told[0])
        self.assertEqual(ids(after).count("CVE-2026-41015"), 1, "and the KEV line, matched by package")
        self.assertNotIn("GHSA-sf03-aaaa-0003", ids(during + after), "judged once KEV answers: not exploited")
        self.assertEqual(self.saved("acme")["ghsa"]["composer"], {"from": "2026-09-29T18:00:00Z"},
                         "judged, the window moves on")

    def test_an_nvd_match_waits_for_kev_too(self):
        self.hub.nvd.append(nvd_cve("CVE-2026-43020", "2026-09-29T13:30:00.000",
                                    "Widget Server bundles Apache Tomcat and mishandles a crafted header.",
                                    severity="LOW"))
        self.hub.kev["vulnerabilities"].append(kev_entry("CVE-2026-43020", "Acme", "Widget Server", "2026-09-29"))
        during, held, after = self.outage("kev", self.http_error(aw.KEV_URL, 503, "Service Unavailable"))
        self.assertNotIn("CVE-2026-43020", ids(during))
        self.assertEqual(held["nvd"]["tomcat"], {"from": "2026-09-29T12:00:00Z", "resume": "2026-09-29T13:30:00Z"})
        told = [l for l in after if " id=CVE-2026-43020 " in l]
        self.assertEqual(len(told), 1, after)
        self.assertTrue(told[0].startswith('type=advisory src=nvd id=CVE-2026-43020 keyword="tomcat" via=text '
                                           'severity=low exploited=yes epss=? | '), told[0])

    def test_a_hold_that_outlives_nvds_120_days_is_a_hole_when_the_cut_drops_it(self):
        # A held NVD match is read again from where it was found; once that is more than 119 days
        # back, NVD will not be asked for it. That loss must reach the profile's log.
        self.hub.nvd.append(nvd_cve("CVE-2026-43020", "2026-09-29T13:30:00.000",
                                    "Widget Server bundles Apache Tomcat and mishandles a crafted header.",
                                    severity="LOW"))
        self.hub.fail["kev"] = self.http_error(aw.KEV_URL, 503, "Service Unavailable")
        out = []
        for days in (0, 60, 121):
            self.now = T0 + timedelta(days=days, hours=2)
            out.append(self.cycle({"acme": ACME})["acme"])
        self.assertEqual(self.saved("acme")["nvd"]["tomcat"]["from"], aw.iso(T0 + timedelta(days=121)),
                         "the cut read completed and the window moved on")
        self.assertFalse(any(l.startswith("type=degraded sub=nvd ") for l in out[0] + out[1]), out[:2])
        cut = [l for l in out[2] if l.startswith("type=degraded sub=nvd ")]
        self.assertEqual(len(cut), 1, out[2])
        self.assertIn("past NVD's 120-day limit", cut[0])
        del self.hub.fail["kev"]
        self.assertNotIn("CVE-2026-43020", ids(self.cycle({"acme": ACME})["acme"]))

    def test_an_epss_outage_longer_than_the_overlap_loses_no_lifted_match(self):
        # Low, not in KEV, no score of GitHub's own: only FIRST's 0.4 lifts it over epss_min 0.1.
        self.hub.ghsa.append(advisory("GHSA-sy16-aaaa-0016", "CVE-2026-42016", "composer", "symfony/process",
                                      "2026-09-29T13:30:00Z", severity="low"))
        self.hub.epss["CVE-2026-42016"] = epss_row("CVE-2026-42016", 0.4)
        during, held, after = self.outage("epss", urllib.error.URLError("api.first.org unreachable"))
        self.assertNotIn("GHSA-sy16-aaaa-0016", ids(during), "no score to lift it: not told, not dropped")
        self.assertEqual(held["ghsa"]["composer"]["from"], "2026-09-29T12:00:00Z")
        told = [l for l in after if " id=GHSA-sy16-aaaa-0016 " in l]
        self.assertEqual(len(told), 1, after)
        self.assertIn(" severity=low exploited=no epss=0.4 ", told[0] + " ")

    def test_only_a_failed_feed_that_could_lift_the_match_holds_it(self):
        rules, _ = aw.rules_of(ACME)
        down = aw._degraded.Cycle().record("epss", "unreachable")
        feeds = aw.Feeds(self.now)
        adv = advisory("GHSA-sy17-aaaa-0017", "CVE-2026-42017", "composer", "symfony/process",
                       "2026-09-29T13:30:00Z", severity="low")
        cand = aw.ghsa_candidate("GHSA-sy17-aaaa-0017", adv, [("composer", "symfony/process")])
        catalog = {}
        self.assertEqual(aw._waits_on(rules, cand, None, catalog, feeds, down), ["epss"])
        self.assertEqual(aw._waits_on(rules, cand, None, None, feeds, down), ["kev", "epss"])
        self.assertEqual(aw._waits_on(rules, cand, 0.001, catalog, feeds, down), [],
                         "a score of GitHub's own is a score: judged on it")
        self.assertEqual(aw._waits_on(rules, cand, None, catalog, feeds, aw._degraded.Cycle()), [],
                         "FIRST answered: no score yet is a verdict, not an unknown")
        quiet, _ = aw.rules_of(dict(ACME, epss_min=None))
        self.assertEqual(aw._waits_on(quiet, cand, None, None, feeds, down), ["kev"],
                         "without epss_min, EPSS cannot lift it")
        nocve = aw.ghsa_candidate("GHSA-sy17-aaaa-0017", dict(adv, cve_id=None), [("composer", "symfony/process")])
        self.assertEqual(aw._waits_on(rules, nocve, None, None, feeds, down), [],
                         "with no CVE, neither KEV nor FIRST can say anything about it")
        self.assertEqual(cand.where, None)
        self.assertEqual(cand.at, datetime(2026, 9, 29, 13, 30, tzinfo=timezone.utc))

    def test_a_cve_first_answered_for_is_judged_though_another_batch_failed(self):
        # Pins the epss_answered clause, which the test above (an empty Cycle) cannot. Here the cycle's EPSS did fail, but not for this CVE's batch:
        # FIRST answered "no score yet", which is a verdict, so the match is judged and dropped.
        rules, _ = aw.rules_of(ACME)
        self.hub.epss_down_for = {"CVE-2026-42019"}
        feeds = aw.Feeds(self.now)
        with mock.patch.object(aw, "EPSS_BATCH", 1):
            with self.assertRaises(urllib.error.URLError):
                feeds.epss(["CVE-2026-42018", "CVE-2026-42019"])
        self.assertTrue(feeds.epss_answered("CVE-2026-42018"))
        self.assertFalse(feeds.epss_answered("CVE-2026-42019"))
        down = aw._degraded.Cycle().record("epss", "unreachable")

        def low(n):
            adv = advisory("GHSA-sy%d-aaaa-00%d" % (n, n), "CVE-2026-420%d" % n, "composer", "symfony/process",
                           "2026-09-29T13:30:00Z", severity="low")
            return aw.ghsa_candidate(adv["ghsa_id"], adv, [("composer", "symfony/process")])
        self.assertEqual(aw._waits_on(rules, low(18), None, {}, feeds, down), [], "answered: judged")
        self.assertEqual(aw._waits_on(rules, low(19), None, {}, feeds, down), ["epss"], "its batch failed")


class HostileText(Base):
    """Advisory text is written by whoever files the advisory or publishes the package."""

    NASTY = ("Pwn\r\nerror: watchdog: forged\u2028type=advisory src=kev id=CVE-0000-0000\x1b[2J\x1b]0;t\x07"
             "\u202eesrever\u200b \ud800 " + "A" * 400)

    def test_text_is_one_capped_line_with_nothing_a_terminal_acts_on(self):
        s = aw.text(self.NASTY)
        for bad in ("\n", "\r", "\u2028", "\x1b", "\x07", "\u202e", "\u200b", "\ud800"):
            self.assertNotIn(bad, s)
        self.assertLessEqual(len(s), aw.SUMMARY_CAP)
        self.assertTrue(s.startswith("Pwn error: watchdog: forged type=advisory"), s)
        self.assertEqual(aw.text(None), "")
        self.assertEqual(aw.text(3), "3")
        self.assertEqual(aw.text(["x"]), "")

    def test_tokens_and_quoted_names_cannot_end_their_field(self):
        self.assertEqual(aw.token('evil pkg"; rm -rf / | x=y'), "evilpkgrm-rf/xy")
        self.assertEqual(aw.token(None), "?")
        self.assertEqual(aw.quoted('Evil"Corp\r\ntype=forged'), '"Evil\'Corp type=forged"')
        self.assertEqual(aw.quoted(None), '"?"')

    def test_ids_must_have_their_format(self):
        self.assertEqual(aw.cve_id(" cve-2026-123456 "), "CVE-2026-123456")
        self.assertIsNone(aw.cve_id("CVE-2026-1\nerror:"))
        self.assertEqual(aw.ghsa_id("GHSA-ABCD-2345-wxyz"), "GHSA-abcd-2345-wxyz")
        self.assertIsNone(aw.ghsa_id("GHSA-zzzz-zzzz-zzz\nerror: x"))

    def test_a_hostile_catalog_entry_is_one_safe_line(self):
        self.seeded({"acme": ACME})
        self.hub.kev["vulnerabilities"].append({
            "cveID": "CVE-2026-49999", "vendorProject": 'Evil"Corp\r\ntype=forged',
            "product": "PHP\u202e\x1b[2J\nerror: watchdog: forged", "vulnerabilityName": self.NASTY,
            "dateAdded": "2026-09-29\nerror:", "knownRansomwareCampaignUse": "Known ransomware=no"})
        out = self.cycle({"acme": ACME})["acme"]
        line = [l for l in out if "CVE-2026-49999" in l]
        self.assertEqual(len(line), 1, out)
        line = line[0]
        self.assertTrue(line.startswith('type=advisory src=kev id=CVE-2026-49999 vendor="Evil\'Corp type=forged" '
                                        'product="PHP[2J error: watchdog: forged" exploited=yes '
                                        'ransomware=knownransomwareno added=2026-09-29 epss=? match=keyword | '), line)
        for bad in ("\n", "\r", "\x1b", "\u202e", "\u2028"):
            self.assertNotIn(bad, line)
        self.assertLessEqual(len(line.split(" | ", 1)[1]), aw.SUMMARY_CAP)

    def test_a_hostile_advisory_is_skipped_or_flattened(self):
        self.seeded({"acme": ACME})
        evil = copy.deepcopy(self.hub.ghsa[0])
        evil.update(ghsa_id="GHSA-zzzz-zzzz-zzz\nerror: forged", updated_at="2026-09-29T12:50:00Z")
        flat = copy.deepcopy(self.hub.ghsa[0])
        flat.update(ghsa_id="GHSA-ev12-aaaa-0012", cve_id="not a cve", summary=self.NASTY,
                    severity="high\nerror:", updated_at="2026-09-29T12:51:00Z")
        flat["vulnerabilities"] = [{"package": {"ecosystem": "composer", "name": 'symfony/x y"z'}}]
        self.hub.ghsa += [evil, flat]
        out = self.cycle({"acme": ACME})["acme"]
        self.assertFalse(any("zzzz" in l for l in out), "an unreadable id is skipped")
        self.assertTrue(any("unreadable id" in n for n in self.notes))
        line = [l for l in out if "GHSA-ev12-aaaa-0012" in l][0]
        self.assertIn(" cve=- ecosystem=composer pkg=symfony/xyz severity=unknown ", line)
        self.assertNotIn("\n", line)

    def test_config_values_never_reach_a_command_line(self):
        rules, problems = aw.rules_of({"ecosystems": {"composer; rm -rf ~": ["*"]}, "vendors": ["x"]})
        self.assertEqual(rules.ecosystems, {})
        self.assertTrue(any("composer; rm -rf ~" in p for p in problems), problems)
        path = aw.ghsa_path("composer", "2026-09-29T12:00:00Z")
        self.assertTrue(path.startswith("/advisories?type=reviewed&ecosystem=composer&updated=%3E%3D2026-09-29T12"))
        calls = []

        class Done(object):
            returncode, stdout, stderr = 0, "[]", ""

        with mock.patch.object(aw, "GH", "/usr/bin/gh"), \
                mock.patch.object(aw.subprocess, "run", lambda *a, **k: calls.append((a, k)) or Done()):
            self.assertEqual(_real_gh_api(path), [])
        (args, kwargs), = calls
        self.assertEqual(args[0], ["/usr/bin/gh", "api", "-H", "Accept: application/vnd.github+json", path])
        self.assertNotIn("shell", kwargs)


#: A cursor as GitHub issued one (2026-12-02, /advisories?sort=updated&direction=asc).
CURSOR = "Y3Vyc29yOnYyOpK0MjAyNi0xMS0wMlQxNzo1Nzo1MlrOAAgEsQ=="


def included(link=None, body="[]"):
    """What ``gh api --include`` prints: the status line (``\\n``), the headers (``\\r\\n``, by name),
    a blank line, the body."""
    headers = ["Access-Control-Allow-Origin: *", "Content-Type: application/json; charset=utf-8"]
    if link is not None:
        headers.append("Link: " + link)
    headers.append("X-Github-Request-Id: 0000:0000")
    return "HTTP/2.0 200 OK\n" + "\r\n".join(headers) + "\r\n\r\n" + body


class GithubsCursor(unittest.TestCase):
    """GitHub's next page is named in the ``Link`` header gh prints with ``--include``; its cursor is
    the one piece of fetched data that goes back on gh's command line, so it is read strictly."""

    NEXT = ('<https://api.github.com/advisories?type=reviewed&ecosystem=npm&per_page=2&after=%s>; rel="next"'
            % urllib.parse.quote(CURSOR, safe=""))

    def test_the_next_cursor_is_read_from_the_link_header(self):
        head, body = aw._split_included(included(self.NEXT, '[{"ghsa_id": "GHSA-aaaa-bbbb-cccc"}]'))
        self.assertEqual(json.loads(body), [{"ghsa_id": "GHSA-aaaa-bbbb-cccc"}])
        self.assertEqual(aw.next_cursor(head), CURSOR)
        self.assertIsNone(aw.next_cursor(aw._split_included(included())[0]), "no Link: the last page")
        prev_only = '<https://api.github.com/advisories?before=%s>; rel="prev"' % CURSOR
        self.assertIsNone(aw.next_cursor(aw._split_included(included(prev_only))[0]))
        both = prev_only + ", " + self.NEXT
        self.assertEqual(aw.next_cursor(aw._split_included(included(both))[0]), CURSOR)

    def test_rel_is_read_wherever_it_stands_and_whatever_it_lists(self):
        url = "<https://api.github.com/advisories?per_page=2&after=%s>" % urllib.parse.quote(CURSOR, safe="")
        for params in ('; title="more"; rel="next"', '; rel="next last"', ";REL=next", '; rel = "next"'):
            with self.subTest(params=params):
                self.assertEqual(aw.next_cursor(aw._split_included(included(url + params))[0]), CURSOR)
        for params in ('; rel="nextish"', '; title="next"', '; rel="prev"'):
            with self.subTest(params=params):
                self.assertIsNone(aw.next_cursor(aw._split_included(included(url + params))[0]))

    def test_rel_is_a_links_first_rel_and_never_text_inside_quotes(self):
        url = "<https://api.github.com/advisories?per_page=2&after=%s>" % urllib.parse.quote(CURSOR, safe="")
        for params in ('; title="x; rel=next"', '; title="a, <b>; rel=next"', '; rel="prev"; rel="next"',
                       '; title="say \\"rel=next\\""'):
            with self.subTest(params=params):
                self.assertIsNone(aw.next_cursor(aw._split_included(included(url + params))[0]))
        for params in ('; title="x; rel=prev"; rel="next"', '; title="a, <b>"; rel=next', '; rel=next; rel=prev'):
            with self.subTest(params=params):
                self.assertEqual(aw.next_cursor(aw._split_included(included(url + params))[0]), CURSOR)
        two = '<https://api.github.com/advisories?before=x>; title="<y>, z"; rel="prev", ' + url + '; rel="next"'
        self.assertEqual(aw.next_cursor(aw._split_included(included(two))[0]), CURSOR, "the second link")

    def test_a_cursor_is_exact_not_even_a_trailing_newline(self):
        # `$` would match before a final newline.
        self.assertTrue(aw.GH_CURSOR.match(CURSOR))
        for bad in (CURSOR + "\n", CURSOR + "\r\n", "\n" + CURSOR, CURSOR + "=" * 3):
            self.assertIsNone(aw.GH_CURSOR.match(bad), repr(bad))
        link = '<https://api.github.com/advisories?after=%s%%0A>; rel="next"' % urllib.parse.quote(CURSOR, safe="")
        with self.assertRaises(ValueError):
            aw.next_cursor(aw._split_included(included(link))[0])

    def test_a_failure_carries_the_status_gh_reported(self):
        for stderr, status in (("gh: Validation Failed (HTTP 422)\n", 422),
                               ("gh: upstream answered HTTP 404 (HTTP 503)\n", 503),
                               ("gh: API rate limit exceeded for user. (HTTP 403)\n", 403),
                               ("HTTP 502: Bad Gateway (https://api.github.com/advisories?per_page=100)\n", 502),
                               ("error connecting to api.github.com\n", None)):
            class Failed(object):
                returncode, stdout = 1, ""
            Failed.stderr = stderr
            with mock.patch.object(aw, "GH", "/usr/bin/gh"), \
                    mock.patch.object(aw.subprocess, "run", lambda *a, **k: Failed()):
                with self.assertRaises(RuntimeError) as caught:
                    _real_gh_api("/advisories?after=" + CURSOR, paged=True)
            self.assertEqual(caught.exception.status, status, stderr)
            self.assertTrue(str(caught.exception).startswith("gh api /advisories failed: "))

    def test_the_status_is_the_one_gh_reports_not_one_the_message_quotes(self):
        # Taking the first `HTTP nnn`, a 503 whose message quoted "HTTP 404" would read as a refusal.
        for stderr, status in (("gh: upstream answered HTTP 404 (HTTP 503)\n", 503),
                               ("gh: the origin said (HTTP 404), retry later (HTTP 503)\n", 503),
                               ("gh: Not Found (HTTP 404)\n", 404),
                               ("gh: Validation Failed (HTTP 422)\nafter: HTTP 404 is not a cursor\n", 422),
                               ("HTTP 503: Service Unavailable; the origin said HTTP 404\n", 503),
                               ("a proxy said: HTTP 404\nHTTP 502: Bad Gateway (https://api.github.com/x)\n", 502),
                               ("", None), (None, None)):
            self.assertEqual(aw.gh_status(stderr), status, stderr)

    def test_only_a_refusal_says_anything_about_the_cursor(self):
        for status, refused in ((400, True), (404, True), (410, True), (422, True), (401, False), (403, False),
                                (408, False), (429, False), (500, False), (502, False), (None, False)):
            self.assertEqual(aw.refuses_cursor(gh_failure(status)), refused, status)
        self.assertFalse(aw.refuses_cursor(aw.subprocess.TimeoutExpired(["gh"], 45)))
        self.assertFalse(aw.refuses_cursor(ValueError("the advisories answer is not a list")))

    def test_a_next_page_without_a_readable_cursor_is_an_error_not_the_end(self):
        for after in ("", "abc%0Aerror:%20forged", "abc def", "abc%26per_page%3D1", "a" * 600, "x%3D%3D%3D%3D"):
            link = '<https://api.github.com/advisories?per_page=2&after=%s>; rel="next"' % after
            with self.subTest(after=after):
                with self.assertRaises(ValueError):
                    aw.next_cursor(aw._split_included(included(link))[0])
        with self.assertRaises(ValueError):
            aw.next_cursor(aw._split_included(included('<https://api.github.com/advisories?page=2>; rel="next"'))[0])
        with self.assertRaises(ValueError):
            aw._split_included("[]")

    def test_gh_is_asked_for_the_headers_and_the_cursor_rides_the_one_path_argument(self):
        calls = []

        class Done(object):
            returncode, stderr = 0, ""
            stdout = included(self.NEXT, "[]")

        path = aw.ghsa_path("npm", "2026-09-29T12:00:00Z", CURSOR)
        self.assertTrue(path.endswith("&per_page=100&after=" + urllib.parse.quote(CURSOR, safe="")), path)
        with mock.patch.object(aw, "GH", "/usr/bin/gh"), \
                mock.patch.object(aw.subprocess, "run", lambda *a, **k: calls.append((a, k)) or Done()):
            self.assertEqual(_real_gh_api(path, paged=True), ([], CURSOR))
        (args, kwargs), = calls
        self.assertEqual(args[0], ["/usr/bin/gh", "api", "--include", "-H", "Accept: application/vnd.github+json", path])
        self.assertNotIn("shell", kwargs)

    def test_a_stored_cursor_is_kept_only_when_it_is_one(self):
        sl = {"from": "2026-09-29T12:00:00Z", "resume": "2026-09-29T12:00:00Z"}
        self.assertEqual(aw._slices({"npm": dict(sl, after=CURSOR)}), {"npm": dict(sl, after=CURSOR)})
        self.assertEqual(aw._slices({"npm": dict(sl, after="x y\nz")}), {"npm": sl})
        self.assertEqual(aw._slices({"npm": {"from": sl["from"], "after": CURSOR}}), {"npm": {"from": sl["from"]}},
                         "a cursor belongs to the read that started at resume")


class RulesValidation(unittest.TestCase):

    def test_bad_values_are_named_and_the_rest_still_works(self):
        rules, problems = aw.rules_of({"vendors": ["Microsoft", "", 7], "keywords": ["php", "x" * 80, "--", "PHP"],
                                       "min_severity": "urgent", "epss_min": "lots", "kev_alert": "no"})
        self.assertEqual(rules.vendors, ["microsoft"])
        self.assertEqual(rules.keywords, ["php"], "a duplicate keyword is asked once")
        self.assertEqual(rules.min_rank, 1)
        self.assertIsNone(rules.epss_min)
        self.assertTrue(rules.kev_alert, "only an explicit false turns KEV off")
        self.assertEqual(len(problems), 6, problems)

    def test_a_string_where_a_list_is_meant_is_a_list_of_one(self):
        # Iterated, "php" would ask NVD for "p" and "h" every hour.
        rules, problems = aw.rules_of({"keywords": "php", "vendors": "Microsoft"})
        self.assertEqual(problems, [])
        self.assertEqual(rules.keywords, ["php"])
        self.assertEqual(rules.vendors, ["microsoft"])
        self.assertEqual(aw.kev_match(rules, {"vendorProject": "Microsoft", "product": "Windows"}), "vendor")
        self.assertIsNone(aw.kev_match(rules, {"vendorProject": "Mozilla", "product": "Firefox"}),
                          "a one-letter vendor glob would have matched it")

    def test_a_value_that_is_neither_is_named_and_does_not_stop_the_daemon(self):
        rules, problems = aw.rules_of({"keywords": 5, "vendors": {"Microsoft": True}, "ecosystems": {"npm": "lodash"}})
        self.assertEqual(sorted(problems), ["keywords ignored: not a list", "vendors ignored: not a list"])
        self.assertEqual((rules.keywords, rules.vendors, rules.ecosystems), ([], [], {"npm": ["lodash"]}))
        self.assertEqual(aw.rules_of({"keywords": 5}), (None, ["keywords ignored: not a list"]))

    def test_the_documented_example_validates_cleanly(self):
        with open(os.path.join(os.path.dirname(HERE), "config.example.json")) as fh:
            example = json.load(fh)
        rules, problems = aw.rules_of(example["profiles"]["acme"]["advisories"])
        self.assertEqual(problems, [])
        self.assertEqual(sorted(rules.ecosystems), ["composer", "maven"])
        self.assertEqual(rules.min_rank, aw.SEVERITY_RANK["high"])
        self.assertIsNone(aw.nvd_key(example), "the placeholder is no key")
        self.assertEqual(aw.nvd_key({"advisories": {"nvd_api_key": "k"}}), "k")


class TheLoop(unittest.TestCase):
    """``main()``'s cadence: hourly reads, a heartbeat between them, backoff, and promotion."""

    def setUp(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        self.tmp = tmp
        self.lines = {}
        for patch in (mock.patch.object(aw, "STATE_DIR", os.path.join(tmp, "state")),
                      mock.patch.object(aw, "LOG_DIR", os.path.join(tmp, "logs")),
                      mock.patch.object(aw, "emit", lambda p, line: self.lines.setdefault(p, []).append(line)),
                      mock.patch.object(aw, "note", lambda line: None),
                      mock.patch.object(aw, "jitter", lambda: 0)):
            patch.start()
            self.addCleanup(patch.stop)

    def test_the_delay_backs_off_and_returns_to_hourly(self):
        self.assertEqual([aw.next_delay(n) for n in range(6)], [3600, 600, 1200, 2400, 3600, 3600])

    def test_the_first_cycle_after_a_start_waits_for_the_hour(self):
        states = {"a": {"since": "2026-09-29T12:00:00Z"}, "b": {"since": "2026-09-29T12:30:00Z"}}
        start = T0.timestamp()
        self.assertEqual(aw.first_due(states, ["a", "b"], start + 60), start + 3600)
        states["c"] = {"since": None}
        self.assertEqual(aw.first_due(states, ["a", "c"], start + 60), start + 60)

    def test_the_heartbeat_touches_the_file_and_leaves_its_content(self):
        state = aw.fresh_state()
        aw.heartbeat("acme", state)                  # no file yet: written
        path = aw.state_path("acme")
        with open(path) as fh:
            body = fh.read()
        os.utime(path, (1000000000, 1000000000))
        state["since"] = "changed in memory"
        aw.heartbeat("acme", state)
        self.assertGreater(os.path.getmtime(path), 1000000000)
        with open(path) as fh:
            self.assertEqual(fh.read(), body)

    def _run(self, config, poll, ticks, on_tick=None):
        """main() for ``ticks`` sleeps, then stopped; ``on_tick`` runs at each sleep, after the
        tick's work."""
        path = os.path.join(self.tmp, "config.json")
        with open(path, "w") as fh:
            json.dump(config, fh)
        clock = {"t": 2000000000.0, "sleeps": 0}

        class FakeTime(object):
            @staticmethod
            def time():
                return clock["t"]

            @staticmethod
            def sleep(secs):
                if on_tick is not None:
                    on_tick()
                clock["sleeps"] += 1
                if clock["sleeps"] > ticks:
                    raise KeyboardInterrupt
                clock["t"] += secs

        with mock.patch.object(aw, "CONFIG_PATH", path), mock.patch.object(aw, "time", FakeTime), \
                mock.patch.object(aw, "poll_profile", poll):
            with self.assertRaises(KeyboardInterrupt):
                aw.main()

    def test_three_failed_cycles_are_one_error_and_backoff_spaces_them(self):
        polled = []

        def boom(profile, cfg, state, feeds=None, now=None):
            polled.append(profile)
            raise RuntimeError("the parser fell over")
        self._run({"profiles": {"acme": {"advisories": ACME}, "initech": {}}}, boom, ticks=7)
        self.assertEqual(polled, ["acme"] * 3, "t=0, +600 s, +1800 s; never the profile with no block")
        errors = [l for l in self.lines.get("acme", []) if l.startswith("error:")]
        self.assertEqual(len(errors), 1, self.lines)
        self.assertTrue(errors[0].startswith("error: advisories polling failing repeatedly — last: "
                                             "cycle failed for acme: the parser fell over"), errors[0])
        self.assertTrue(os.path.exists(aw.state_path("acme")), "the heartbeat wrote a state file")
        self.assertFalse(os.path.exists(aw.state_path("initech")))

    def test_a_restart_writes_this_builds_marker_before_any_feed_cycle(self):
        # Only save_state writes "build", the heartbeat only touches
        # the file, and after a restart the first feed cycle can be an hour away. Until then the
        # watchdog would read the last process's marker and wake every profile with a false fleet_outdated.
        root = os.path.join(self.tmp, "root")
        with mock.patch.object(aw, "STATE_DIR", os.path.join(root, "advisories")), \
                mock.patch.object(watchdog_wake, "STATE_ROOT", root):
            state = aw.fresh_state()
            state.update(since=aw.iso(datetime.fromtimestamp(2000000000 - 600, timezone.utc)),
                         kev_read="2033-05-18", seen=_seen.new_seen(["kev:CVE-2026-40001", "cve:CVE-2026-43001"]),
                         degraded={"epss": {"last": 1999999000, "open": False}})
            state["ghsa"]["composer"] = {"from": "2033-05-18T01:00:00Z", "resume": "2033-05-18T02:00:00Z"}
            state["nvd"]["php"] = {"from": "2033-05-18T01:00:00Z"}
            aw.save_state("acme", state)
            path = aw.state_path("acme")
            with open(path) as fh:
                old = json.load(fh)
            old["build"] = {"src": "0123456789ab", "head": "deadbee"}           # the last process's
            with open(path, "w") as fh:
                json.dump(old, fh)
            self.assertEqual(watchdog_wake.build_status("acme", "advisories")[0], "outdated")
            polled = []
            self._run({"profiles": {"acme": {"advisories": ACME}}},
                      lambda *a, **k: polled.append(a), ticks=0)                   # start, one tick
            self.assertEqual(polled, [], "no feed cycle: the last was 10 minutes ago")
            with open(path) as fh:
                saved = json.load(fh)
            self.assertEqual(saved["build"], aw.BUILD)
            for key in ("since", "kev_read", "ghsa", "nvd", "seen", "seen_v", "degraded"):
                self.assertEqual(saved[key], old[key], "%s is kept as it was" % key)
            self.assertEqual(watchdog_wake.build_status("acme", "advisories")[0], "current")

    def test_a_block_naming_only_invalid_matchers_is_alive_to_the_watchdog_and_told_once(self):
        # The watchdog counts such a block as configured: were the daemon to skip it, the watchdog
        # would repeat "missing — no state file yet" every hour.
        root = os.path.join(self.tmp, "root")
        broken = {"advisories": {"ecosystems": {"cobol": ["*"]}, "keywords": ["--"]}}
        empty = {"advisories": {"min_severity": "high"}}
        polled = []
        with mock.patch.object(aw, "STATE_DIR", os.path.join(root, "advisories")), \
                mock.patch.object(watchdog_wake, "STATE_ROOT", root):
            self._run({"profiles": {"acme": broken, "initech": empty}},
                      lambda *a, **k: polled.append(a), ticks=3)
            self.assertEqual(polled, [], "nothing to read")
            path = aw.state_path("acme")
            self.assertTrue(os.path.exists(path), "kept fresh for the watchdog")
            now = os.path.getmtime(path)
            self.assertEqual(watchdog_wake.classify("acme", "advisories", broken, None, 600, now), ("ok", ""))
            self.assertFalse(os.path.exists(aw.state_path("initech")))
            self.assertEqual(watchdog_wake.classify("initech", "advisories", empty, None, 600, now)[0],
                             "unconfigured", "a block naming no matcher is unconfigured to both")
        told = self.lines.get("acme", [])
        self.assertEqual(len(told), 1, told)
        self.assertTrue(told[0].startswith("error: advisories: nothing in the block can be matched — "
                                           "ecosystem 'cobol' ignored: not one of actions, "), told[0])
        self.assertIn("keyword '--' ignored", told[0])
        self.assertNotIn("initech", self.lines)

    def test_an_idle_block_is_kept_fresh_and_current_and_a_failed_line_is_tried_again(self):
        # The last process left a state file stale in time and in build.
        root = os.path.join(self.tmp, "root")
        broken = {"advisories": {"keywords": ["--"]}}
        tried, written = [], []

        def emit(profile, line):
            tried.append(line)
            if len(tried) == 1:
                raise OSError(28, "No space left on device")
            written.append((profile, line))
        with mock.patch.object(aw, "STATE_DIR", os.path.join(root, "advisories")), \
                mock.patch.object(watchdog_wake, "STATE_ROOT", root), mock.patch.object(aw, "emit", emit):
            aw.save_state("acme", aw.fresh_state())
            path = aw.state_path("acme")
            with open(path) as fh:
                old = json.load(fh)
            old["build"] = {"src": "0123456789ab", "head": "deadbee"}
            with open(path, "w") as fh:
                json.dump(old, fh)
            stale = 1000000000
            os.utime(path, (stale, stale))
            ages = []

            def after_each_tick():
                ages.append(os.path.getmtime(path))
                os.utime(path, (stale, stale))         # stale again: the next tick must touch it
            polled = []
            self._run({"profiles": {"acme": broken}}, lambda *a, **k: polled.append(a), ticks=3,
                      on_tick=after_each_tick)
            self.assertEqual(polled, [])
            self.assertEqual(len(ages), 4)
            self.assertTrue(all(age > stale + 60 for age in ages), "fresh after every tick: %r" % ages)
            with open(path) as fh:
                self.assertEqual(json.load(fh)["build"], aw.BUILD, "rewritten with this build at load")
            self.assertEqual(watchdog_wake.build_status("acme", "advisories")[0], "current")
        self.assertEqual(len(tried), 2, "the line that could not be written is tried once more, then not again")
        self.assertEqual([p for p, _ in written], ["acme"])
        self.assertTrue(written[0][1].startswith("error: advisories: nothing in the block can be matched — "))

    def test_a_healthy_daemon_reads_the_feeds_hourly(self):
        polled = []

        def fine(profile, cfg, state, feeds=None, now=None):
            polled.append(feeds.now)
            state["since"] = aw.iso(feeds.now)
            aw.save_state(profile, state)
            return aw._degraded.Cycle()
        self._run({"profiles": {"acme": {"advisories": ACME}}}, fine, ticks=13)
        self.assertEqual(len(polled), 2, "at the start, and an hour (12 ticks) later")


class WatchdogKnowsTheSource(unittest.TestCase):

    def test_the_source_is_watched_and_in_the_fleet(self):
        self.assertEqual(watchdog_wake.SOURCES["advisories"],
                         ("advisories", ("vendors", "ecosystems", "keywords"), None))
        self.assertIn("advisories", watchdog_wake.FLEET)

    def test_any_matcher_makes_it_configured(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        with mock.patch.object(watchdog_wake, "STATE_ROOT", tmp):
            for block, want in (({}, "unconfigured"), ({"min_severity": "high"}, "unconfigured"),
                                ({"keywords": ["php"]}, "missing"), ({"vendors": ["Apple"]}, "missing"),
                                ({"ecosystems": {"npm": ["*"]}}, "missing")):
                status, _ = watchdog_wake.classify("acme", "advisories", {"advisories": block}, None, 600, 0)
                self.assertEqual(status, want, block)
            self.assertEqual(watchdog_wake.classify("acme", "stalled", {"stalled": {"days": 3}}, None, 600, 0)[0],
                             "missing", "a single required key still works")


if __name__ == "__main__":
    unittest.main()
