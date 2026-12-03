#!/usr/bin/env python3
"""status_wake: provider incidents, matched to each profile's dependencies.

The feeds are served by :class:`Hub` from responses recorded live on 2026-12-02 and trimmed into
``tests/fixtures/status/`` (GitHub's, OpenAI's and Stripe's incidents.json, Zoom's and Cloudflare's
maintenances, Jira's product page, Slack's current and history, Google Workspace and GCP, AWS currentevents in
UTF-16 with its BOM, Azure's feed empty as it was and with an item as archived on 2024-12-27, Datadog
US1's history.rss). A test that needs an incident the fixtures do not have copies a recorded one and
changes its fields. No network: ``http_get`` is the hub. No real clock in the cycles, and
``STATE_DIR`` / ``LOG_DIR`` point at a throwaway tree, under the suite's live-write audit.

The clock: the first cycle is at T0 (2026-12-02 19:00 UTC) and seeds; each cycle is 5 minutes on.
Run: `just test` (or `python3 -m unittest discover -s tests`).
"""
import codecs
import copy
import glob
import io
import json
import os
import re
import shutil
import ssl
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "daemons"))

import _seen  # noqa: E402
import status_wake as sw  # noqa: E402
import watchdog_wake  # noqa: E402

FIXTURES = os.path.join(HERE, "fixtures", "status")
T0 = datetime(2026, 12, 2, 19, 0, 0, tzinfo=timezone.utc)
CYCLE = timedelta(minutes=5)


def fixture_bytes(name):
    with open(os.path.join(FIXTURES, name), "rb") as fh:
        return fh.read()


def fixture_json(name):
    return json.loads(fixture_bytes(name).decode("utf-8"))


def http_error(url, code):
    """An HTTPError with an in-memory body. From Python 3.12 an HTTPError is a temporary-file wrapper,
    and 3.14 reports one that nothing closed (``-W error::ResourceWarning``), so whoever catches it
    closes it: the daemon does."""
    return urllib.error.HTTPError(url, code, "Service Unavailable", {}, io.BytesIO(b""))


def sp_url(host, maintenance=False):
    return "https://%s/api/v2/%s.json" % (host, "scheduled-maintenances/active" if maintenance else "incidents")


def one_url(host, iid):
    return "https://%s/api/v2/incidents/%s.json" % (host, iid)


GITHUB_URL = sp_url("www.githubstatus.com")
JIRA_URL = sp_url("jira-software.status.atlassian.com")
CONFLUENCE_URL = sp_url("confluence.status.atlassian.com")
ZOOM_MAINT_URL = sp_url("www.zoomstatus.com", maintenance=True)
CLOUDFLARE_MAINT_URL = sp_url("www.cloudflarestatus.com", maintenance=True)
OPENAI_URL = sp_url("status.openai.com")
STRIPE_URL = sp_url("www.stripestatus.com")
STRIPE_MAINT_URL = sp_url("www.stripestatus.com", maintenance=True)
DD_US1_URL = "https://status.datadoghq.com/history.rss"
EMPTY_RSS = ('<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><title>empty</title>'
             '</channel></rss>')
AZURE_ITEM = fixture_bytes("azure_feed_item.xml").decode("utf-8")
AZURE_EMPTY = fixture_bytes("azure_feed_empty.xml").decode("utf-8")
AZURE_ID = "active-storage-latency-timeouts-or-http-500-errors-in-south-central-us.20241226T1844Z"

#: The illustrative profile docs/systems/status.md documents, as config.example.json carries it.
EXAMPLE = {"providers": {
    "cloudflare": {"components": ["CDN/Cache", "Workers*", "DNS*"]},
    "gcp": {"regions": ["us-central1", "europe-west1"]},
    "openai": {"keywords": ["API"]},
    "slack": {}},
    "min_impact": "major", "maintenance": False}
GITHUB = {"providers": {"github": {"components": ["Actions", "Pull Requests", "Webhooks", "Git Operations"]}}}
SLACK = {"providers": {"slack": {}}}


def states_of(lines):
    return [l.split(" state=")[1].split(" ")[0] for l in lines if l.startswith("type=status_incident")]


def ids_of(lines):
    return [l.split(" id=")[1].split(" ")[0] for l in lines if l.startswith("type=status_incident")]


class Hub(object):
    """The outside world: each URL's document, served as the provider serves it (JSON in UTF-8, AWS
    in UTF-16 with a big-endian BOM, RSS as XML). Unlisted Statuspage URLs answer an empty list, and
    an incident asked for by id that the hub was not given is a 404."""

    def __init__(self):
        zoom = fixture_json("zoom_maintenances.json")
        self.zoom_later = [m for m in zoom["scheduled_maintenances"] if m["status"] == "scheduled"][0]
        zoom["scheduled_maintenances"] = [m for m in zoom["scheduled_maintenances"] if m["status"] == "in_progress"]
        self.docs = {
            GITHUB_URL: fixture_json("github_incidents.json"),
            JIRA_URL: fixture_json("jira_incidents.json"),
            ZOOM_MAINT_URL: zoom,                      # active.json: what is in progress
            CLOUDFLARE_MAINT_URL: fixture_json("cloudflare_active_maintenances.json"),
            OPENAI_URL: fixture_json("openai_incidents.json"),
            STRIPE_URL: fixture_json("stripe_incidents.json"),
            sw.SLACK_URL: fixture_json("slack_current.json"),
            sw.GOOGLE_URLS["google-workspace"]: fixture_json("google_workspace_incidents.json"),
            sw.GOOGLE_URLS["gcp"]: fixture_json("gcp_incidents.json"),
            sw.AWS_URL: json.loads(fixture_bytes("aws_currentevents.json").decode("utf-16")),
            sw.AZURE_URL: AZURE_EMPTY,
            DD_US1_URL: fixture_bytes("datadog_us1_history.rss").decode("utf-8"),
        }
        self.fail = {}          # url substring -> the exception its requests raise
        self.calls = []

    def doc(self, url):
        if url not in self.docs:
            if "/api/v2/incidents/" in url:
                raise http_error(url, 404)
            if url.endswith("/scheduled-maintenances/active.json"):
                self.docs[url] = {"page": {}, "scheduled_maintenances": []}
            elif url.endswith("/incidents.json"):
                self.docs[url] = {"page": {}, "incidents": []}
            elif url.endswith("/history.rss"):
                self.docs[url] = EMPTY_RSS
            else:
                raise AssertionError("unexpected URL %s" % url)
        return self.docs[url]

    def http_get(self, url):
        self.calls.append(url)
        for needle, exc in self.fail.items():
            if needle in url:
                raise exc
        doc = self.doc(url)
        if url == sw.AWS_URL:
            return codecs.BOM_UTF16_BE + json.dumps(doc).encode("utf-16-be"), "application/json;charset=utf-16"
        if isinstance(doc, str):
            return doc.encode("utf-8"), "application/rss+xml; charset=utf-8"
        return json.dumps(doc).encode("utf-8"), "application/json; charset=utf-8"

    def asked(self, needle):
        return sum(1 for u in self.calls if needle in u)

    # ---- incidents the fixtures do not have, built from recorded ones -------------------------

    def sp_add(self, url, iid, name, status="investigating", impact="minor", components=(),
               recorded="github_incidents.json"):
        inc = copy.deepcopy(fixture_json(recorded)["incidents"][0])
        comp = inc["components"][0]
        inc.update(id=iid, name=name, status=status, impact=impact, incident_updates=[],
                   resolved_at="2026-12-02T20:00:00Z" if status in ("resolved", "postmortem") else None)
        inc["components"] = [dict(comp, name=c, id="cmp%09d" % i) for i, c in enumerate(components)]
        self.doc(url)["incidents"].insert(0, inc)
        return inc

    def sp_get(self, url, iid):
        return [i for i in self.doc(url)["incidents"] if i["id"] == iid][0]

    def sp_remove(self, url, iid):
        inc = self.sp_get(url, iid)
        self.doc(url)["incidents"].remove(inc)
        return inc

    def slack_add(self, iid, title, kind="incident", status="active", services=()):
        inc = copy.deepcopy(fixture_json("slack_history.json")[0])
        inc.update(id=iid, title=title, type=kind, status=status, services=list(services), notes=[])
        self.docs[sw.SLACK_URL]["active_incidents"].append(inc)
        self.docs[sw.SLACK_URL]["status"] = "active"
        return inc

    def aws_add(self, region, services, status="2", summary="Increased Error Rates", stamp="1790000000"):
        ev = copy.deepcopy(self.docs[sw.AWS_URL][0])
        ev["arn"] = "arn:aws:health:%s::event/MULTIPLE_SERVICES/AWS_MULTIPLE_SERVICES_OPERATIONAL_ISSUE/TEST_%s" % (
            region, stamp)
        ev.update(service="multipleservices-%s" % region, region_name=region, status=status, summary=summary,
                  date=stamp)
        ev["impacted_services"] = dict(("%s-%s" % (code, region), {"service_name": name, "current": status,
                                                                    "max": status}) for code, name in services)
        ev["event_log"] = [dict(ev["event_log"][-1], status=int(status), summary=summary)]
        self.docs[sw.AWS_URL].append(ev)
        return ev


class Base(unittest.TestCase):
    """The daemon's own load/poll/save on a private tree, with the hub as the outside world. A cycle
    shares one ``Feeds`` across its profiles, and the backoff and partial records across cycles, as
    ``main()`` does."""

    def setUp(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        self.hub = Hub()
        self.lines, self.notes = {}, []
        self.state_dir = os.path.join(tmp, "state")
        for patch in (mock.patch.object(sw, "STATE_DIR", self.state_dir),
                      mock.patch.object(sw, "LOG_DIR", os.path.join(tmp, "logs")),
                      mock.patch.object(sw, "emit", lambda p, line: self.lines.setdefault(p, []).append(line)),
                      mock.patch.object(sw, "note", self.notes.append),
                      mock.patch.object(sw, "http_get", self.hub.http_get)):
            patch.start()
            self.addCleanup(patch.stop)
        self.states, self.backoff, self.partial = {}, {}, {}
        self.now = T0

    def cycle(self, profiles, advance=True):
        """One cycle at ``self.now``; ``{profile: the lines it emitted}``. Then five minutes pass."""
        before = dict((p, len(self.lines.get(p, []))) for p in profiles)
        feeds = sw.Feeds(self.now, backoff=self.backoff, partial=self.partial)
        for profile, cfg in profiles.items():
            state = self.states.setdefault(profile, sw.load_state(profile))
            sw.poll_profile(profile, cfg, state, feeds)
        if advance:
            self.now += CYCLE
        return dict((p, self.lines.get(p, [])[before[p]:]) for p in profiles)

    def one(self, cfg):
        """One cycle for one profile, ``acme``: its lines."""
        return self.cycle({"acme": cfg})["acme"]

    def restart(self):
        """What launchd's restart does to the daemon's memory: everything is reloaded from disk."""
        self.states, self.backoff, self.partial = {}, {}, {}

    def saved(self, profile="acme"):
        with open(os.path.join(self.state_dir, "%s.json" % profile)) as fh:
            return json.load(fh)


# --------------------------------------------------------------------------
# first look, and a provider leaving the config
# --------------------------------------------------------------------------

class FirstLookIsSilent(Base):

    def test_an_incident_open_at_the_first_look_is_never_announced_nor_its_resolution(self):
        self.assertEqual(self.one(GITHUB), [], "GitHub's open Webhooks/Actions incident is remembered")
        self.assertIn("github:121bhnw0ptrb:mute", self.saved()["seen"])
        open_one = self.hub.sp_get(GITHUB_URL, "121bhnw0ptrb")
        open_one["components"].append(dict(open_one["components"][0], name="Git Operations"))
        open_one["impact"] = "critical"
        self.assertEqual(self.one(GITHUB), [], "nor its later updates")
        open_one["status"] = "resolved"
        self.assertEqual(self.one(GITHUB), [], "nor its resolution")
        self.assertIn("[acme] github: first look — 1 open remembered, none announced", self.notes)

    def test_a_resolved_incident_listed_at_the_first_look_is_new_if_it_reopens(self):
        """The first look mutes what is open. One already resolved says nothing while it stays
        resolved; reopened later, it is new trouble: told as new, then its resolution."""
        cfg = {"providers": {"github": {}}}
        self.assertEqual(self.one(cfg), [])
        self.assertNotIn("github:4vb3myg6142y:mute", self.saved()["seen"], "resolved at the first look: not muted")
        self.assertEqual(self.one(cfg), [], "silent while it stays resolved")
        inc = self.hub.sp_get(GITHUB_URL, "4vb3myg6142y")
        inc["status"] = "investigating"
        self.assertEqual(self.one(cfg), [
            'type=status_incident src=github id=4vb3myg6142y state=new impact=minor '
            'components="Copilot AI Model Providers" | Disruption with some GitHub services'])
        inc["impact"] = "major"
        self.assertEqual(states_of(self.one(cfg)), ["update"], "a told incident like any other: its ladder")
        inc["status"] = "resolved"
        self.assertEqual(states_of(self.one(cfg)), ["resolved"])

    def test_a_new_incident_after_the_first_look_is_one_line(self):
        self.one(GITHUB)
        self.hub.sp_add(GITHUB_URL, "newinc000001", "Actions runs are delayed", impact="major",
                        components=["Actions"])
        self.assertEqual(self.one(GITHUB), [
            'type=status_incident src=github id=newinc000001 state=new impact=major components="Actions" '
            '| Actions runs are delayed'])
        self.assertEqual(self.one(GITHUB), [])

    def test_an_incident_first_seen_resolved_is_not_announced(self):
        self.one(GITHUB)
        self.hub.sp_add(GITHUB_URL, "short0000001", "A blip in Actions", status="resolved", components=["Actions"])
        self.assertEqual(self.one(GITHUB), [])
        self.assertFalse(any(k.startswith("github:short0000001") for k in self.saved()["seen"]),
                         "nothing to remember about it")

    def test_a_provider_new_to_the_profile_seeds_silently(self):
        self.one(SLACK)
        both = {"providers": {"slack": {}, "github": {}}}
        self.assertEqual(self.one(both), [], "GitHub's open incident predates the provider")
        self.hub.sp_add(GITHUB_URL, "newinc000002", "Pages builds failing", components=["Pages"])
        self.assertEqual(len(self.one(both)), 1)

    def test_a_page_or_a_site_new_to_the_profile_seeds_silently(self):
        jira = {"providers": {"atlassian": {"page": "jira-software"}}}
        self.one(jira)
        self.hub.sp_add(CONFLUENCE_URL, "cfopen000001", "Confluence pages slow", components=["View Content"])
        wider = {"providers": {"atlassian": {"page": ["jira-software", "confluence"]}}}
        self.assertEqual(self.one(wider), [], "open before the confluence page was read")
        self.assertIn("atlassian/confluence", self.saved()["slices"])

    def test_a_feed_down_at_the_first_look_seeds_on_its_first_answer(self):
        self.hub.fail[GITHUB_URL] = urllib.error.URLError("down")
        self.one(GITHUB)
        self.assertNotIn("github", self.saved()["slices"])
        del self.hub.fail[GITHUB_URL]
        for _ in range(3):                      # the backoff, then the first answer
            self.assertEqual(self.one(GITHUB), [])
        self.assertIn("github", self.saved()["slices"])
        self.assertIn("github:121bhnw0ptrb:mute", self.saved()["seen"])

    def test_a_lost_state_file_seeds_again_rather_than_replaying(self):
        self.one(GITHUB)
        self.hub.sp_add(GITHUB_URL, "newinc000003", "Webhooks delayed", components=["Webhooks"])
        self.assertEqual(len(self.one(GITHUB)), 1)
        os.remove(os.path.join(self.state_dir, "acme.json"))
        self.restart()
        self.assertEqual(self.one(GITHUB), [])
        self.hub.sp_get(GITHUB_URL, "newinc000003")["status"] = "resolved"
        self.assertEqual(self.one(GITHUB), [], "not told about it in this memory, so no resolution")


class OutOfTheConfig(Base):
    """B2: a provider, page, site or the whole block out of the config keeps its memory for
    GRACE_SECS; only one really new, or gone longer, seeds silently."""

    def test_a_told_listing_incident_still_resolves_after_its_provider_blinked(self):
        self.one(SLACK)
        self.hub.slack_add(1701, "Search is failing", services=["Search"])
        self.assertEqual(len(self.one(SLACK)), 1)
        self.one({"providers": {"slack": {"components": []}, "github": {}}})   # a bad edit: slack skipped
        self.one(SLACK)
        self.hub.docs[sw.SLACK_URL]["active_incidents"] = []
        out = []
        for _ in range(4):
            out += self.one(SLACK)
        self.assertEqual(states_of(out), ["resolved"])

    def test_an_unmatched_incident_still_escalates_and_what_opened_meanwhile_is_told(self):
        self.one(GITHUB)
        inc = self.hub.sp_add(GITHUB_URL, "grow00000009", "Issues are slow", components=["Issues"])
        self.assertEqual(self.one(GITHUB), [])
        self.assertEqual(self.one(SLACK), [], "github out of the config for one cycle")
        self.hub.sp_add(GITHUB_URL, "blip00000001", "Actions down during the blip", components=["Actions"])
        self.assertEqual(ids_of(self.one(GITHUB)), ["blip00000001"], "opened while github was out: not muted")
        inc["components"].append(dict(inc["components"][0], name="Actions"))
        self.assertEqual(states_of(self.one(GITHUB)), ["update"])
        self.assertNotIn("github", self.saved()["dropped"])

    def test_gone_past_the_grace_it_is_forgotten_and_seeds_afresh(self):
        self.one(GITHUB)
        told = self.hub.sp_add(GITHUB_URL, "told00000009", "Actions slow", components=["Actions"])
        done = self.hub.sp_add(GITHUB_URL, "done00000009", "Webhooks slow", components=["Webhooks"])
        self.assertEqual(len(self.one(GITHUB)), 2)
        done["status"] = "resolved"
        self.assertEqual(states_of(self.one(GITHUB)), ["resolved"])
        self.one(SLACK)
        self.assertIn("github", self.saved()["told"]["github:told00000009"]["f"], "kept in the grace")
        self.assertIn("github", self.saved()["dropped"])
        self.now += timedelta(hours=24)
        self.one(SLACK)
        saved = self.saved()
        self.assertNotIn("github", saved["slices"])
        self.assertEqual((saved["told"], saved["dropped"]), ({}, {}), "forgotten with its slice")
        self.assertFalse([k for k in saved["seen"] if k.startswith("github:")], "its seen keys too")
        self.assertIn("[acme] github: out of the config for 24 h, forgotten; added again, it seeds afresh",
                      self.notes)
        self.hub.sp_add(GITHUB_URL, "late00000001", "Webhooks down", components=["Webhooks"])
        self.assertEqual(self.one(GITHUB), [], "back after the grace: a first look")
        self.assertIn("github:late00000001:mute", self.saved()["seen"])
        self.assertIn("github:told00000009:mute", self.saved()["seen"], "open at that first look: muted")
        told["status"] = "resolved"
        self.assertEqual(self.one(GITHUB), [], "open at that first look: its resolution stays silent")
        done["status"] = "investigating"
        self.assertEqual(self.one(GITHUB), [
            'type=status_incident src=github id=done00000009 state=new impact=minor components="Webhooks" '
            '| Webhooks slow'], "resolved at that first look, reopened after it: new trouble")
        done["status"] = "resolved"
        self.assertEqual(states_of(self.one(GITHUB)), ["resolved"])
        self.hub.sp_add(GITHUB_URL, "after0000001", "Pull requests failing", components=["Pull Requests"])
        self.assertEqual(states_of(self.one(GITHUB)), ["new"], "what appears after it is new")

    def test_after_the_grace_what_was_missing_at_the_first_look_is_new(self):
        """A told Slack incident resolved by its absence, the provider forgotten, then added again
        while the incident is still missing: when it comes back it is a new incident to this memory."""
        self.one(SLACK)
        inc = self.hub.slack_add(1811, "Search is failing", services=["Search"])
        self.assertEqual(states_of(self.one(SLACK)), ["new"])
        self.hub.docs[sw.SLACK_URL]["active_incidents"] = []
        self.assertEqual(states_of(self.one(SLACK) + self.one(SLACK)), ["resolved"])
        self.one(GITHUB)
        self.now += timedelta(hours=24)
        self.one(GITHUB)
        self.assertFalse([k for k in self.saved()["seen"] if k.startswith("slack:")], "forgotten whole")
        self.assertEqual(self.one(SLACK), [], "a first look: nothing listed")
        self.hub.docs[sw.SLACK_URL]["active_incidents"] = [inc]
        self.assertEqual(states_of(self.one(SLACK)), ["new"], "not a reopen: this memory never told it")

    def test_maintenance_off_and_on_within_the_grace_keeps_its_slice(self):
        zoom, zoom_m = {"providers": {"zoom": {}}}, {"providers": {"zoom": {}}, "maintenance": True}
        self.one(zoom_m)
        self.one(zoom)
        self.assertIn("zoom/maintenance", self.saved()["dropped"])
        later = copy.deepcopy(self.hub.zoom_later)
        later["status"] = "in_progress"
        self.hub.docs[ZOOM_MAINT_URL]["scheduled_maintenances"].append(later)
        self.assertEqual(ids_of(self.one(zoom_m)), ["l5qcg1bm3z2z"], "started while maintenance was off")

    def test_a_maintenance_slice_is_its_own_memory_and_is_forgotten_whole(self):
        zoom, zoom_m = {"providers": {"zoom": {}}}, {"providers": {"zoom": {}}, "maintenance": True}
        zoom_url = sp_url("www.zoomstatus.com")
        self.hub.sp_add(zoom_url, "zoomopen0001", "Zoom Phone outbound calls failing", components=["Zoom Phone"])
        self.one(zoom_m)
        self.assertIn("zoom:zoomopen0001:mute", self.saved()["seen"], "open at the incidents' first look")
        told = self.hub.sp_add(zoom_url, "zoomtold0001", "Zoom Webinars join failures", components=["Zoom Webinars"])
        self.assertEqual(ids_of(self.one(zoom_m)), ["zoomtold0001"], "an incident told before the forgetting")
        later = copy.deepcopy(self.hub.zoom_later)
        later["status"] = "in_progress"
        active = self.hub.docs[ZOOM_MAINT_URL]["scheduled_maintenances"]
        active.append(later)
        self.assertEqual(states_of(self.one(zoom_m)), ["new"])
        self.assertIn("zoom/maintenance:l5qcg1bm3z2z:new", self.saved()["seen"], "keyed by its slice")
        active.remove(later)
        self.assertEqual(states_of(self.one(zoom_m) + self.one(zoom_m)), ["resolved"])
        self.one(zoom)
        self.now += timedelta(hours=24)
        self.assertEqual(self.one(zoom), [], "the maintenances forgotten: the incident slice says nothing")
        seen = self.saved()["seen"]
        self.assertFalse([k for k in seen if k.startswith("zoom/maintenance:")])
        self.assertIn("zoom:zoomopen0001:mute", seen, "its sibling, the incident slice, is left alone")
        self.assertIn("zoom:zoomtold0001", self.saved()["told"], "and so is what that sibling told")
        self.assertEqual(self.one(zoom), [], "and the next cycle is silent too")
        told["impact"] = "major"
        self.assertEqual(states_of(self.one(zoom)), ["update"], "the told incident still rises")
        told["status"] = "resolved"
        self.assertEqual(states_of(self.one(zoom)), ["resolved"], "and resolves")
        self.assertEqual(self.one(zoom_m), [], "a first look at the maintenances again")
        active.append(later)
        self.assertEqual(states_of(self.one(zoom_m)), ["new"], "forgotten whole: new, not a reopen")

    def test_a_slice_forgotten_while_its_feed_still_reads_says_nothing_more(self):
        """Slack's maintenances share Slack's feed. A told one, its slice turned off, that leaves the
        feed just as the slice is forgotten: nothing is told for a forgotten slice."""
        on, off = {"providers": {"slack": {}}, "maintenance": True}, {"providers": {"slack": {}}}
        self.one(on)
        self.hub.slack_add(1821, "Planned database work", kind="maintenance", status="active", services=["Calls"])
        self.assertEqual(states_of(self.one(on)), ["new"])
        self.one(off)                                           # the maintenance slice leaves the config
        self.now += timedelta(hours=24) - 2 * CYCLE
        self.hub.docs[sw.SLACK_URL]["active_incidents"] = []
        self.assertEqual(self.one(off), [], "one read without it, still in the grace")
        self.assertEqual(self.one(off), [], "the second, as it is forgotten: no resolution from a forgotten slice")
        self.assertEqual(self.saved()["told"], {})

    def test_a_told_incident_outlives_its_sibling_maintenance_slice(self):
        """Slack's incidents and maintenances share a feed. Forgetting the maintenances forgets only
        what they told: a told incident is still resolved by its absence."""
        on, off = {"providers": {"slack": {}}, "maintenance": True}, {"providers": {"slack": {}}}
        self.one(on)
        self.hub.slack_add(1831, "Huddles are failing", services=["Huddles"])
        self.hub.slack_add(1832, "Planned database work", kind="maintenance", status="active", services=["Calls"])
        self.assertEqual(sorted(ids_of(self.one(on))), ["1831", "1832"])
        self.one(off)
        self.now += timedelta(hours=24)
        self.assertEqual(self.one(off), [], "the maintenances forgotten")
        self.assertEqual(list(self.saved()["told"]), ["slack:1831"])
        self.hub.docs[sw.SLACK_URL]["active_incidents"] = []
        self.assertEqual(states_of(self.one(off) + self.one(off)), ["resolved"])

    def test_forgetting_one_atlassian_page_leaves_the_others(self):
        both = {"providers": {"atlassian": {"page": ["jira-software", "confluence"]}}}
        jira = {"providers": {"atlassian": {"page": "jira-software"}}}
        self.hub.sp_add(JIRA_URL, "jiraopen0001", "Jira search is slow", components=["Search"])
        self.one(both)
        told = self.hub.sp_add(JIRA_URL, "jiratold0001", "Jira boards are not loading", components=["Boards"])
        self.assertEqual(ids_of(self.one(both)), ["jiratold0001"])
        self.one(jira)
        self.now += timedelta(hours=24)
        self.assertEqual(self.one(jira), [], "confluence forgotten: jira says nothing")
        saved = self.saved()
        self.assertNotIn("atlassian/confluence", saved["slices"])
        self.assertIn("atlassian/jira-software:jiraopen0001:mute", saved["seen"])
        self.assertIn("atlassian/jira-software:jiratold0001", saved["told"])
        self.hub.sp_get(JIRA_URL, "jiraopen0001")["impact"] = "major"
        told["impact"] = "major"
        self.assertEqual(ids_of(self.one(jira)), ["jiratold0001"], "the muted one stays muted; the told one rises")
        told["status"] = "resolved"
        self.assertEqual(states_of(self.one(jira)), ["resolved"])

    def test_forgetting_a_datadog_site_leaves_a_site_its_name_begins(self):
        """"us1" begins "us1-fed": a slice is forgotten by its whole name."""
        fed_url = "https://%s/history.rss" % sw.DATADOG_SITES["us1-fed"]
        both = {"providers": {"datadog": {"site": ["us1", "us1-fed"]}}}
        fed = {"providers": {"datadog": {"site": "us1-fed"}}}
        muted = dd_item("0b1e7f00-0000-4000-8000-0000000000f1", "Delayed Logs", "Investigating")
        self.hub.docs[fed_url] = EMPTY_RSS.replace("</channel>", muted + "</channel>")
        self.one(both)
        uuid = "0b1e7f00-0000-4000-8000-0000000000f2"
        self.hub.docs[fed_url] = EMPTY_RSS.replace("</channel>", dd_item(uuid, "Metrics queries slow", "Identified")
                                                   + muted + "</channel>")
        self.assertEqual(ids_of(self.one(both)), [uuid])
        self.one(fed)
        self.now += timedelta(hours=24)
        self.assertEqual(self.one(fed), [], "us1 forgotten: us1-fed's muted and told items say nothing")
        self.assertNotIn("datadog/us1", self.saved()["slices"])
        self.assertIn("datadog/us1-fed:" + uuid, self.saved()["told"])
        self.assertEqual(self.one(fed), [])
        self.hub.docs[fed_url] = EMPTY_RSS.replace("</channel>", dd_item(
            uuid, "Metrics queries slow", "Resolved", older=("Identified",)) + muted + "</channel>")
        self.assertEqual(states_of(self.one(fed)), ["resolved"])

    def test_the_whole_block_off_and_on_follows_the_same_rule(self):
        self.one(GITHUB)
        self.assertTrue(sw.park_state(self.states["acme"], sw.iso(self.now)), "what main() does when the block goes")
        self.assertFalse(sw.park_state(self.states["acme"], sw.iso(self.now + CYCLE)), "marked once")
        self.hub.sp_add(GITHUB_URL, "gap000000001", "Actions down during the gap", components=["Actions"])
        self.now += timedelta(hours=2)
        self.assertEqual(ids_of(self.one(GITHUB)), ["gap000000001"], "back within the grace: as for a provider")
        sw.park_state(self.states["acme"], sw.iso(self.now))
        self.hub.sp_add(GITHUB_URL, "gap000000002", "Webhooks down during a long gap", components=["Webhooks"])
        self.now += timedelta(hours=25)
        self.assertEqual(self.one(GITHUB), [], "back after the grace: a first look, as for a provider")

    def test_a_feed_removed_while_down_is_never_said_to_recover(self):
        self.one(GITHUB)
        self.hub.fail[GITHUB_URL] = urllib.error.URLError("down")
        out = []
        for _ in range(8):
            out += self.one(GITHUB)
        self.assertEqual(len([l for l in out if l.startswith("type=degraded ")]), 1)
        after = []
        for _ in range(3):
            after += self.one(SLACK)
        self.assertEqual(after, [], "github never read again, so never recovered")
        self.assertIn("github", self.saved()["degraded"], "held in the grace")
        self.now += timedelta(hours=24)
        self.assertEqual(self.one(SLACK), [])
        self.assertNotIn("github", self.saved()["degraded"], "forgotten with its slice, silently")


# --------------------------------------------------------------------------
# new, update, resolved
# --------------------------------------------------------------------------

class NewUpdateResolved(Base):

    def setUp(self):
        super(NewUpdateResolved, self).setUp()
        self.one(GITHUB)

    def test_a_resolution_is_told_only_for_a_told_incident(self):
        self.hub.sp_add(GITHUB_URL, "told00000001", "Pull requests slow", components=["Pull Requests"])
        self.hub.sp_add(GITHUB_URL, "untold000001", "Copilot slow", components=["Copilot"])
        self.assertEqual(ids_of(self.one(GITHUB)), ["told00000001"])
        for iid in ("told00000001", "untold000001"):
            self.hub.sp_get(GITHUB_URL, iid)["status"] = "resolved"
        self.assertEqual(self.one(GITHUB), [
            'type=status_incident src=github id=told00000001 state=resolved impact=minor '
            'components="Pull Requests" | Pull requests slow'])
        self.assertEqual(self.one(GITHUB), [])

    def test_a_component_added_that_the_profile_names_is_one_update(self):
        inc = self.hub.sp_add(GITHUB_URL, "grow00000001", "Issues are slow", components=["Issues"])
        self.assertEqual(self.one(GITHUB), [], "Issues is not one of the profile's components")
        inc["components"].append(dict(inc["components"][0], name="Actions"))
        self.assertEqual(self.one(GITHUB), [
            'type=status_incident src=github id=grow00000001 state=update impact=minor components="Actions" '
            '| Issues are slow'])
        inc["components"].append(dict(inc["components"][0], name="Webhooks"))
        self.assertEqual(self.one(GITHUB), [], "an update is told once")
        inc["status"] = "resolved"
        self.assertEqual(self.one(GITHUB), [
            'type=status_incident src=github id=grow00000001 state=resolved impact=minor '
            'components="Actions; Webhooks" | Issues are slow'])

    def test_the_impact_rising_to_min_impact_is_one_update(self):
        inc = self.hub.sp_add(GITHUB_URL, "rise00000001", "Actions queueing", impact="none", components=["Actions"])
        self.assertEqual(self.one(GITHUB), [])
        inc["impact"] = "minor"
        self.assertEqual(self.one(GITHUB), [
            'type=status_incident src=github id=rise00000001 state=update impact=minor components="Actions" '
            '| Actions queueing'])

    def test_a_told_incident_rising_a_rank_is_one_update_per_rank(self):
        inc = self.hub.sp_add(GITHUB_URL, "rank00000001", "Actions slow", components=["Actions"])
        self.assertEqual(states_of(self.one(GITHUB)), ["new"])
        told = []
        for impact in ("major", "major", "critical", "major", "critical", "minor"):
            inc["impact"] = impact
            told += self.one(GITHUB)
        self.assertEqual([(s, l.split(" impact=")[1].split(" ")[0]) for s, l in zip(states_of(told), told)],
                         [("update", "major"), ("update", "critical")])
        self.restart()
        inc["impact"] = "critical"
        self.assertEqual(self.one(GITHUB), [], "a restart does not tell it again")

    def test_a_rise_then_a_fall_is_one_update(self):
        inc = self.hub.sp_add(GITHUB_URL, "fall00000001", "Actions slow", components=["Actions"])
        self.one(GITHUB)
        told = []
        for impact in ("critical", "major", "minor", "major"):
            inc["impact"] = impact
            told += self.one(GITHUB)
        self.assertEqual([l.split(" impact=")[1].split(" ")[0] for l in told], ["critical"],
                         "minor -> critical is told; falling back through major is not a rise")

    def _ladder(self, iid, first, steps):
        """An incident told at ``first``, then ``(status, impact)`` steps: what each step said, as
        ``state:impact``."""
        inc = self.hub.sp_add(GITHUB_URL, iid, "Actions slow", impact=first, components=["Actions"])
        said = [["%s:%s" % (s, l.split(" impact=")[1].split(" ")[0]) for s, l in zip(states_of(out), out)]
                for out in [self.one(GITHUB)]]
        for status, impact in steps:
            inc.update(status=status, impact=impact)
            out = self.one(GITHUB)
            said.append(["%s:%s" % (s, l.split(" impact=")[1].split(" ")[0]) for s, l in zip(states_of(out), out)])
        return said

    def test_a_reopen_is_a_new_open_period_with_its_own_ladder(self):
        """new major -> resolved -> reopened minor -> major: major is told again."""
        self.assertEqual(self._ladder("lad100000001", "major", (
            ("resolved", "major"), ("investigating", "minor"), ("investigating", "major"))),
            [["new:major"], ["resolved:major"], ["update:minor"], ["update:major"]])

    def test_a_rise_told_before_a_reopen_is_told_again_after_it(self):
        """new minor -> rise major -> resolved -> reopened minor -> major: major is told again."""
        self.assertEqual(self._ladder("lad200000001", "minor", (
            ("investigating", "major"), ("resolved", "major"), ("investigating", "minor"),
            ("investigating", "major"))),
            [["new:minor"], ["update:major"], ["resolved:major"], ["update:minor"], ["update:major"]])

    def test_within_one_open_period_each_rank_is_told_once(self):
        """rise, fall, rise to the same rank: told once; the new line's rank and the reopen line's
        count as told."""
        self.assertEqual(self._ladder("lad300000001", "major", (
            ("investigating", "minor"), ("investigating", "major"), ("investigating", "critical"),
            ("investigating", "major"), ("investigating", "critical"), ("resolved", "critical"),
            ("investigating", "critical"), ("investigating", "minor"), ("investigating", "critical"))),
            [["new:major"], [], [], ["update:critical"], [], [], ["resolved:critical"],
             ["update:critical"], [], []])

    def test_a_rise_must_reach_min_impact(self):
        inc = self.hub.sp_add(GITHUB_URL, "unkn00000001", "Actions in an unknown state", impact="catastrophic",
                              components=["Actions"])
        self.assertEqual(self.one(GITHUB), [
            'type=status_incident src=github id=unkn00000001 state=new impact=unknown components="Actions" '
            '| Actions in an unknown state'])
        inc["impact"] = "none"
        self.assertEqual(self.one(GITHUB), [], "unknown -> none is below min_impact (minor): no rise")
        inc["impact"] = "minor"
        self.assertEqual(states_of(self.one(GITHUB)), ["update"], "minor reaches it")
        major_only = {"providers": GITHUB["providers"], "min_impact": "major"}
        odd = self.hub.sp_add(GITHUB_URL, "unkn00000002", "Webhooks in an unknown state", impact="catastrophic",
                              components=["Webhooks"])
        self.assertEqual(states_of(self.one(major_only)), ["new"])
        odd["impact"] = "minor"
        self.assertEqual(self.one(major_only), [], "minor is below major")
        odd["impact"] = "major"
        self.assertEqual(states_of(self.one(major_only)), ["update"])

    def test_unknown_to_none_is_a_rise_only_for_min_impact_none(self):
        everything = {"providers": GITHUB["providers"], "min_impact": "none"}
        inc = self.hub.sp_add(GITHUB_URL, "unkn00000003", "Actions in an unknown state", impact="catastrophic",
                              components=["Actions"])
        self.assertEqual(states_of(self.one(everything)), ["new"])
        inc["impact"] = "none"
        out = self.one(everything)
        self.assertEqual(states_of(out), ["update"], "unknown ranks below none: with min_impact none it is a rise")
        self.assertIn(" impact=none ", out[0])

    def test_a_reopening_below_min_impact_says_nothing_until_it_reaches_it(self):
        major_only = {"providers": GITHUB["providers"], "min_impact": "major"}
        inc = self.hub.sp_add(GITHUB_URL, "quiet0000001", "Actions failing", impact="major", components=["Actions"])
        said = [states_of(self.one(major_only))]
        for status, impact in (("resolved", "major"), ("investigating", "minor"), ("investigating", "minor"),
                               ("investigating", "major"), ("investigating", "critical"), ("resolved", "critical")):
            inc.update(status=status, impact=impact)
            out = self.one(major_only)
            said.append(["%s:%s" % (s, l.split(" impact=")[1].split(" ")[0]) for s, l in zip(states_of(out), out)])
        self.assertEqual(said, [["new"], ["resolved:major"], [], [], ["update:major"], ["update:critical"],
                                ["resolved:critical"]],
                         "reopened at minor: nothing; at major its period is told, and rises within it")

    def test_a_reopening_that_never_reaches_min_impact_resolves_silently(self):
        major_only = {"providers": GITHUB["providers"], "min_impact": "major"}
        inc = self.hub.sp_add(GITHUB_URL, "quiet0000002", "Webhooks failing", impact="major", components=["Webhooks"])
        self.one(major_only)
        inc["status"] = "resolved"
        self.assertEqual(states_of(self.one(major_only)), ["resolved"])
        inc.update(status="investigating", impact="none")
        self.assertEqual(self.one(major_only), [], "reopened at none: below major")
        inc["status"] = "resolved"
        self.assertEqual(self.one(major_only), [], "nothing was said of that period, so nothing to retract")
        inc.update(status="investigating", impact="critical")
        self.assertEqual(states_of(self.one(major_only)), ["update"], "reopened at critical: told")

    def test_a_reopening_of_unknown_impact_is_never_held_back(self):
        major_only = {"providers": GITHUB["providers"], "min_impact": "major"}
        inc = self.hub.sp_add(GITHUB_URL, "quiet0000003", "Pull requests failing", impact="major",
                              components=["Pull Requests"])
        self.one(major_only)
        inc["status"] = "resolved"
        self.one(major_only)
        inc.update(status="investigating", impact="catastrophic")
        out = self.one(major_only)
        self.assertEqual(states_of(out), ["update"], "an unknown impact cannot be ranked below min_impact")
        self.assertIn(" impact=unknown ", out[0])

    def test_no_other_change_gives_a_line(self):
        inc = self.hub.sp_add(GITHUB_URL, "same00000001", "Webhooks delayed", components=["Webhooks"])
        self.assertEqual(len(self.one(GITHUB)), 1)
        inc.update(name="Webhooks delayed for some users", status="identified", impact="none")
        inc["incident_updates"] = [{"id": "u1", "status": "identified", "body": "We found it."}]
        inc["components"].append(dict(inc["components"][0], name="Actions"))
        for status in ("identified", "monitoring"):
            inc["status"] = status
            self.assertEqual(self.one(GITHUB), [])

    def test_a_reopened_incident_is_one_update_and_its_resolution_is_told_again(self):
        inc = self.hub.sp_add(GITHUB_URL, "back00000001", "Actions failing", components=["Actions"])
        self.one(GITHUB)
        for status, said in (("resolved", ["resolved"]), ("investigating", ["update"]), ("identified", []),
                             ("resolved", ["resolved"]), ("resolved", [])):
            inc["status"] = status
            self.assertEqual(states_of(self.one(GITHUB)), said, status)

    def test_a_postmortem_is_a_resolution(self):
        inc = self.hub.sp_add(GITHUB_URL, "post00000001", "Git Operations failing", components=["Git Operations"])
        self.one(GITHUB)
        inc["status"] = "postmortem"
        self.assertEqual(states_of(self.one(GITHUB)), ["resolved"])

    def test_resolved_at_is_a_resolution_whatever_the_status_word(self):
        inc = self.hub.sp_add(GITHUB_URL, "word00000001", "Pull requests failing", components=["Pull Requests"])
        self.one(GITHUB)
        inc["status"] = "closed"                       # not a word Statuspage documents
        self.assertEqual(self.one(GITHUB), [], "still open: no resolved_at")
        inc["resolved_at"] = "2026-12-02T19:30:00Z"
        self.assertEqual(states_of(self.one(GITHUB)), ["resolved"])


# --------------------------------------------------------------------------
# filters
# --------------------------------------------------------------------------

class Filters(Base):

    def test_component_globs_are_case_insensitive_and_whole_names(self):
        for comps, told in ((["pull*"], True), (["PULL REQUESTS"], True), (["Pull"], False), (["*"], True)):
            with self.subTest(comps=comps):
                self.setUp()
                cfg = {"providers": {"github": {"components": comps}}}
                self.one(cfg)
                self.hub.sp_add(GITHUB_URL, "glob00000001", "PRs slow", components=["Pull Requests"])
                self.assertEqual(len(self.one(cfg)), 1 if told else 0)

    def test_an_incident_naming_no_components_is_matched_on_its_title_words(self):
        self.one(GITHUB)
        self.hub.sp_add(GITHUB_URL, "bare00000001", "Delays in GitHub Actions workflow runs")
        self.hub.sp_add(GITHUB_URL, "bare00000002", "Increased latency for notifications")
        out = self.one(GITHUB)
        self.assertEqual(out, ['type=status_incident src=github id=bare00000001 state=new impact=minor '
                               'components="Actions" | Delays in GitHub Actions workflow runs'])

    def test_incident_io_pages_have_no_components_and_match_by_title(self):
        cfg = {"providers": {"openai": {"components": ["ChatGPT"], "keywords": ["codex"]}}}
        self.one(cfg)
        recorded = self.hub.docs[OPENAI_URL]["incidents"]
        for i, inc in enumerate(copy.deepcopy(recorded)):
            inc.update(id="01M8ZZZZZZZZZZZZZZZZZZZZ%02d" % i, status="investigating", resolved_at=None)
            recorded.insert(0, inc)
        out = self.one(cfg)
        self.assertEqual(sorted(out), [
            'type=status_incident src=openai id=01M8ZZZZZZZZZZZZZZZZZZZZ00 state=new impact=minor '
            'components="ChatGPT" | Elevated errors with ChatGPT conversations',
            'type=status_incident src=openai id=01M8ZZZZZZZZZZZZZZZZZZZZ02 state=new impact=minor '
            'components="ChatGPT; Codex" | Elevated errors with ChatGPT conversations and Codex thread creation '
            'and resumption',
        ], "'Degraded performance with Dots and Chat' names neither")

    def test_a_keyword_is_whole_words_not_a_substring(self):
        self.one({"providers": {"openai": {"keywords": ["chat"]}}})
        recorded = self.hub.docs[OPENAI_URL]["incidents"]
        recorded.insert(0, dict(copy.deepcopy(recorded[0]), id="01M8WHOLEWORDWHOLEWORD0000", status="investigating",
                                resolved_at=None, name="Elevated errors with ChatGPT conversations"))
        self.assertEqual(self.one({"providers": {"openai": {"keywords": ["chat"]}}}), [],
                         "'chat' is not the word 'ChatGPT'")
        self.setUp()
        self.one({"providers": {"openai": {"keywords": ["chatgpt"]}}})
        recorded = self.hub.docs[OPENAI_URL]["incidents"]
        recorded.insert(0, dict(copy.deepcopy(recorded[0]), id="01M8WHOLEWORDWHOLEWORD0001", status="investigating",
                                resolved_at=None, name="Elevated errors with ChatGPT conversations"))
        self.assertEqual(len(self.one({"providers": {"openai": {"keywords": ["chatgpt"]}}})), 1)

    def test_atlassian_components_carry_their_product(self):
        cfg = {"providers": {"atlassian": {"components": ["Jira*"]}}}
        self.one(cfg)
        self.assertEqual(self.hub.asked("jira-software.status"), 1)
        self.assertEqual(self.hub.asked("confluence.status"), 1)
        self.assertEqual(self.hub.asked("bitbucket.status"), 1, "the default pages")
        self.hub.sp_add(JIRA_URL, "jira00000001", "Search is slow", components=["Search"])
        self.hub.sp_add(CONFLUENCE_URL, "conf00000001", "Search is slow", components=["Search"])
        self.assertEqual(self.one(cfg), [
            'type=status_incident src=atlassian id=jira00000001 state=new impact=minor components="Jira: Search" '
            '| Search is slow'])
        bare = {"providers": {"atlassian": {"components": ["search"]}}}
        self.restart()
        os.remove(os.path.join(self.state_dir, "acme.json"))
        self.one(bare)
        self.hub.sp_add(JIRA_URL, "jira00000002", "Search down", components=["Search"])
        self.hub.sp_add(CONFLUENCE_URL, "conf00000002", "Search down", components=["Search"])
        self.assertEqual(sorted(l.split(" components=")[1] for l in self.one(bare)),
                         ['"Confluence: Search" | Search down', '"Jira: Search" | Search down'])

    def test_an_atlassian_incident_with_no_components_is_matched_on_its_product_and_title(self):
        cfg = {"providers": {"atlassian": {"page": "jira-software", "components": ["Jira*"]}}}
        self.one(cfg)
        self.hub.sp_add(JIRA_URL, "jira00000003", "Slowness across the product")
        self.assertEqual(self.one(cfg), [
            'type=status_incident src=atlassian id=jira00000003 state=new impact=minor components="Jira" '
            '| Slowness across the product'])

    def test_aws_regions_and_services(self):
        cfg = {"providers": {"aws": {"regions": ["us-east-1"], "services": ["ec2", "rds"]}}}
        self.assertEqual(self.one(cfg), [], "the recorded me-central-1 event is open at the first look")
        self.hub.aws_add("us-east-1", [("ec2", "Amazon Elastic Compute Cloud"),
                                       ("s3", "Amazon Simple Storage Service")], stamp="1790000001")
        self.hub.aws_add("eu-west-1", [("ec2", "Amazon Elastic Compute Cloud")], stamp="1790000002")
        self.hub.aws_add("us-east-1", [("lambda", "AWS Lambda")], stamp="1790000003")
        self.assertEqual(self.one(cfg), [
            'type=status_incident src=aws id=arn:aws:health:us-east-1::event/MULTIPLE_SERVICES/'
            'AWS_MULTIPLE_SERVICES_OPERATIONAL_ISSUE/TEST_1790000001 state=new impact=major '
            'components="us-east-1/ec2" | Multiple services: Increased Error Rates'])

    def test_an_aws_event_in_global_passes_a_regions_filter(self):
        cfg = {"providers": {"aws": {"regions": ["us-east-1"]}}}
        self.one(cfg)
        ev = self.hub.aws_add("us-east-1", [("route53", "Amazon Route 53")], stamp="1790000099")
        ev["arn"] = "arn:aws:health:global::event/ROUTE53/AWS_ROUTE53_OPERATIONAL_ISSUE/AWS_ROUTE53_OPERATIONAL_ISSUE_1"
        ev.update(service="route53", service_name="Amazon Route 53")
        ev["impacted_services"] = {"route53": {"service_name": "Amazon Route 53", "current": "2", "max": "2"}}
        self.assertEqual(self.one(cfg), [
            'type=status_incident src=aws id=arn:aws:health:global::event/ROUTE53/AWS_ROUTE53_OPERATIONAL_ISSUE/'
            'AWS_ROUTE53_OPERATIONAL_ISSUE_1 state=new impact=major components="global/route53" '
            '| Amazon Route 53: Increased Error Rates'])

    def test_aws_components_match_service_names(self):
        cfg = {"providers": {"aws": {"components": ["Amazon Simple Storage*"]}}}
        self.one(cfg)
        self.hub.aws_add("us-west-2", [("s3", "Amazon Simple Storage Service")], status="3", stamp="1790000004")
        out = self.one(cfg)
        self.assertEqual(len(out), 1, out)
        self.assertIn(' impact=critical components="us-west-2/s3" ', out[0])

    def test_gcp_regions_and_products(self):
        cfg = {"providers": {"gcp": {"regions": ["us-central1"], "components": ["Google Cloud Storage"]}}}
        self.one(cfg)
        recorded = self.hub.docs[sw.GOOGLE_URLS["gcp"]]
        gcs = copy.deepcopy([i for i in recorded if i["id"] == "mSFVt6PiP557bjRyYsut"][0])
        gcs.update(id="OpenGcs000000000001", end=None,
                   currently_affected_locations=[{"title": "Iowa (us-central1)", "id": "us-central1"}])
        london = copy.deepcopy(gcs)
        london.update(id="OpenGcs000000000002",
                      currently_affected_locations=[{"title": "London (europe-west2)", "id": "europe-west2"}],
                      previously_affected_locations=[])
        everywhere = copy.deepcopy(london)
        everywhere.update(id="OpenGcs000000000003", currently_affected_locations=[{"title": "Global", "id": "global"}])
        recorded[:0] = [gcs, london, everywhere]
        out = self.one(cfg)
        self.assertEqual(sorted(ids_of(out)), ["OpenGcs000000000001", "OpenGcs000000000003"], out)
        self.assertIn(' impact=major components="Google Cloud Storage" | Google Cloud Storage (GCS) customers '
                      'experienced elevated latencies', out[0])

    def test_google_workspace_products_and_the_title_without_its_markdown(self):
        cfg = {"providers": {"google-workspace": {"components": ["Gmail"]}}}
        self.one(cfg)
        recorded = self.hub.docs[sw.GOOGLE_URLS["google-workspace"]]
        gmail = copy.deepcopy([i for i in recorded if i["id"] == "B5V4MfnVp97nxoTYbxdX"][0])
        gmail.update(id="OpenGmail0000000001", end=None)
        recorded.insert(0, gmail)
        out = self.one(cfg)
        self.assertEqual(len(out), 1)
        self.assertTrue(out[0].startswith(
            'type=status_incident src=google-workspace id=OpenGmail0000000001 state=new impact=minor '
            'components="Gmail" | Gmail Android App users on the latest'), out[0])

    def test_azure_keywords_and_categories(self):
        """The recorded item is a South Central US outage. A component names a whole category; a keyword
        names a run of words that no neighbouring compass word or number extends."""
        for cfg, names in (({"keywords": ["South Central US"]}, '"South Central US"'),
                           ({"keywords": ["Central US"]}, None),
                           ({"keywords": ["HTTP 500"]}, '"HTTP 500"'),
                           ({"components": ["Virtual Machines"]}, '"Virtual Machines"'),
                           ({"components": ["South Central US", "storage*"]}, '"Storage Accounts; South Central US"'),
                           ({"components": ["Central US"]}, None),
                           ({"components": ["HTTP 500"]}, None),
                           ({"components": ["West Europe"]}, None)):
            with self.subTest(cfg=cfg):
                self.setUp()
                profile = {"providers": {"azure": cfg}}
                self.one(profile)
                self.hub.docs[sw.AZURE_URL] = AZURE_ITEM
                out = self.one(profile)
                if names is None:
                    self.assertEqual(out, [])
                    continue
                self.assertEqual(out, [
                    'type=status_incident src=azure id=%s state=new impact=unknown components=%s | Active - '
                    'Storage latency, timeouts, or HTTP 500 errors in South Central US' % (AZURE_ID, names)])

    def test_azure_a_region_name_is_not_part_of_a_longer_one(self):
        shipped = {"keywords": ["Central US"]}           # the region keyword docs/systems/status.md describes
        cases = (
            (shipped, "Network issues in Central US", ["Central US"], True),
            (shipped, "Network issues in South Central US", ["South Central US"], False),
            (shipped, "Network issues in North Central US", ["North Central US"], False),
            (shipped, "Network issues in West Central US", ["West Central US"], False),
            (shipped, "Network issues in Central US and nearby", ["Central US"], True),
            ({"keywords": ["East US"]}, "Compute degraded in East US 2", ["East US 2"], False),
            ({"keywords": ["East US"]}, "Compute degraded in East US.", ["East US"], True),
            ({"keywords": ["Australia Central"]}, "Outage in Australia Central 2", ["Australia Central 2"], False),
            ({"keywords": ["Germany West"]}, "Outage in Germany West Central", ["Germany West Central"], False),
            ({"components": ["East US"]}, "Compute degraded in East US 2", ["East US 2"], False),
            ({"components": ["East US"]}, "Compute degraded", ["East US"], True),
            ({"components": ["Central US"]}, "Network issues", ["North Central US", "South Central US"], False),
        )
        for i, (filt, title, cats, told) in enumerate(cases):
            with self.subTest(filt=filt, title=title, cats=cats):
                self.assertEqual(self._azure_says(filt, title, cats, guid="item-%d" % i), 1 if told else 0)

    def _azure_says(self, filt, title, cats=(), guid="item", description="Impact statement."):
        """Through the real poll path: a profile with this Azure filter seeds, then the feed carries one
        item. How many lines it is told."""
        self.setUp()
        cfg = {"providers": {"azure": filt}}
        self.one(cfg)
        self.hub.docs[sw.AZURE_URL] = azure_feed(guid, title, cats, description)
        return len(self.one(cfg))

    def test_azure_regions_listed_with_punctuation_are_each_a_region(self):
        """Only a neighbour joined by whitespace alone extends a region's name: Azure lists regions
        with commas, and a full stop or a time ends one."""
        central, east = {"keywords": ["Central US"]}, {"keywords": ["East US"]}
        for filt, title, told in (
                (central, "Active - Connectivity issues in West US, Central US, East US", 1),
                (central, "Active - Outage in South Africa North, Central US", 1),
                (central, "Impact in Central US. East Asia is unaffected.", 1),
                (central, "Customers in Central US 14:20 UTC onward", 1),
                (east, "Customers in East US, East US 2, and West US may see errors.", 1),
                (central, "Active - Outage in South Central US", 0),
                (east, "Active - Compute degraded in East US 2", 0),
                (east, "Active - Compute degraded in East US 2, and more", 0)):
            with self.subTest(title=title):
                self.assertEqual(self._azure_says(filt, title), told)
        self.setUp()
        self.one({"providers": {"azure": east}})
        self.hub.docs[sw.AZURE_URL] = azure_feed("both", "Customers in East US, East US 2, and West US may see errors.")
        self.assertIn('components="East US" |', self.one({"providers": {"azure": east}})[0],
                      "matched by its 'East US,' occurrence")

    def test_azure_a_keyword_without_a_compass_word_is_a_plain_whole_word_match(self):
        for keyword, title in (("Service Bus", "Active - Service Bus - West US 2"),
                               ("Front Door", "Active - Azure Front Door East US outage"),
                               ("Cosmos DB", "Active - Cosmos DB North Europe"),
                               ("HTTP", "Active - Storage latency, timeouts, or HTTP 500 errors"),
                               ("Virtual Machines", "Active - Virtual Machines - Central US")):
            with self.subTest(keyword=keyword):
                self.assertEqual(self._azure_says({"keywords": [keyword]}, title), 1)

    def test_azure_a_wildcard_edge_leaves_that_side_unbounded(self):
        self.assertEqual(self._azure_says({"keywords": ["East US*"]}, "Active - Compute degraded in East US 2"), 1)
        self.assertEqual(self._azure_says({"keywords": ["*Central US"]}, "Active - Outage in South Central US"), 1)
        self.assertEqual(self._azure_says({"keywords": ["Central US*"]}, "Active - Outage in South Central US"), 0,
                         "the bounded side still is")
        self.assertEqual(self._azure_says({"keywords": ["*East US"]}, "Active - Outage in East US 2"), 0,
                         "a wildcard on the compass word is still a region keyword: its other side is bounded")
        self.assertEqual(self._azure_says({"keywords": ["*Central US"]}, "Active - Outage in Central US 2"), 1,
                         "bounded only by a numbered region: there is no Central US 2")
        self.assertEqual(self._azure_says({"components": ["East US*"]}, "Active - Compute degraded", ["East US 2"]), 1,
                         "a category glob widens as written")
        self.assertEqual(self._azure_says({"keywords": ["East U?"]}, "Active - Compute degraded in East US 2"), 1,
                         "a '?' at the edge leaves it open")
        self.assertEqual(self._azure_says({"keywords": ["East U[sS]"]}, "Active - Compute degraded in East US 2"), 1,
                         "so does a ']'")
        self.assertEqual(self._azure_says({"keywords": ["?entral US"]}, "Active - Outage in South Central US"), 1,
                         "and a '?' at the start")

    def test_azure_a_number_extends_a_region_only_into_a_numbered_one(self):
        """A number after a region run makes it another region only when the two name one of
        AZURE_NUMBERED_REGIONS ("East US 2"), and the number is not a time, a duration or a
        percentage. Any other number leaves the region as written."""
        central, east = {"keywords": ["Central US"]}, {"keywords": ["East US"]}
        west, aus = {"keywords": ["West US"]}, {"keywords": ["Australia Central"]}
        for filt, title, told in (
                (central, "Active - Errors in Central US 3 services affected", 1),
                (central, "Active - Errors in Central US 3 services", 1),
                (central, "Active - Latency in Central US 2 hours ago", 1),
                (east, "Active - Latency in East US 2 hours ago", 1),
                (central, "Active - Errors in Central US 5 percent of calls", 1),
                (east, "Active - Errors in East US 10", 1),
                (central, "Active - Central US services degraded", 1),
                (east, "Active - Errors in East US 2 percent of calls", 1),
                (east, "Active - Errors in East US 2% of calls", 1),
                (east, "Active - Errors in East US 2:30 UTC onward", 1),
                (east, "Active - Errors in East US 2 pm onward", 1),
                (west, "Active - Errors in West US 3 UTC onward", 1),
                (central, "Active - Errors in Central US 1420 UTC onward", 1),
                (central, "Active - Errors in Central US 9:30 UTC onward", 1),
                (central, "Active - Central US 2026-12-02 update", 1),
                (central, "Active - Errors in Central US 1420 onward", 1),
                (central, "Active - Errors in Central US 1 of 3 clusters", 1),
                (central, "Active - Errors in Central US 02 Dec onward", 1),
                (central, "Active - Errors in Central US 9 UTC onward", 1),
                (central, "Active - Errors in Central US 5 pm onward", 1),
                (east, "East US 2", 0),
                (east, "East US", 1),
                (east, "Active - Compute degraded in East US 2", 0),
                (east, "Active - Outage in EAST US 2", 0),
                (east, "Compute degraded in East US 2: investigating", 0),
                (west, "Active - Outage in West US 2", 0),
                (west, "Active - Outage in West US 3", 0),
                (aus, "Active - Outage in Australia Central 2.", 0),
                (east, "Active - Compute degraded in East US 2, minutes after a deployment", 0),
                (east, "Active - Early access errors in East US 2 EUAP", 0),
                ({"keywords": ["Compute East US"]}, "Active - Compute East US 2 degraded", 0)):
            with self.subTest(title=title, keyword=filt["keywords"][0]):
                self.assertEqual(self._azure_says(filt, title), told)

    def test_azure_a_numbered_region_not_yet_listed_wakes_its_base_region(self):
        """The list decides: a numbered region Azure opens before the list is updated is read as its
        base region, a false wake, never a silent miss. Listed, it is a region of its own."""
        central = {"keywords": ["Central US"]}
        self.assertEqual(self._azure_says(central, "Active - Outage in Central US 3"), 1)
        with mock.patch.object(sw, "AZURE_NUMBERED_REGIONS", sw.AZURE_NUMBERED_REGIONS | {"central us 3"}):
            self.assertEqual(self._azure_says(central, "Active - Outage in Central US 3"), 0)
            self.assertEqual(self._azure_says(central, "Active - Outage in Central US 3 hours ago"), 1)
        for name in sw.AZURE_NUMBERED_REGIONS:
            with self.subTest(region=name):
                self.assertEqual(name, " ".join(name.lower().split()), "lower case, single spaces")
                self.assertTrue(name[-1].isdigit())

    def test_azure_a_regions_own_nouns_keep_its_number(self):
        """Azure writes "customers in the East US 2 region": the 2 is the region's, not a count."""
        for keyword, title in (
                ("East US", "Active - A subset of customers in the East US 2 region experienced errors"),
                ("West US", "Active - Storage errors in the West US 3 region"),
                ("Australia Central", "Active - Latency in the Australia Central 2 region"),
                ("East US", "Active - Errors across East US 2 zones"),
                ("East US", "Active - East US 2 customers may see errors"),
                ("East US", "Active - East US 2 users may see errors"),
                ("East US", "Active - East US 2 subscriptions affected"),
                ("East US", "Active - East US 2 services degraded"),
                ("East US", "Active - Errors in East US 2 service health")):
            with self.subTest(title=title):
                self.assertEqual(self._azure_says({"keywords": [keyword]}, title), 0)
        self.assertEqual(self._azure_says({"keywords": ["East US"]}, "Active - Errors in East US region-wide"), 1,
                         "East US itself, followed by a region noun, still matches")

    def test_azure_a_keyword_names_a_region_by_matching_a_compass_word_as_a_glob(self):
        for keyword in ("E*t US", "[e]ast US", "eas? us"):
            with self.subTest(keyword=keyword):
                self.assertEqual(self._azure_says({"keywords": [keyword]}, "Active - Compute degraded in East US 2"), 0,
                                 "a region keyword: East US 2 is another region")
                self.assertEqual(self._azure_says({"keywords": [keyword]}, "Active - Compute degraded in East US."), 1)

    def test_azure_a_broad_glob_is_not_a_compass_word(self):
        """A bare "*", "S*" or "N*" matches a compass word but names nothing: the keyword stays a plain
        word match, so a region's compass word before or after it does not block it."""
        for keyword, title in (("Compute *", "Active - Japan East Compute issues"),
                               ("S* Accounts", "Active - Japan East Storage Accounts unavailable"),
                               ("* Front Door", "Active - Azure Front Door East US outage"),
                               ("N*", "Active - South Network issues")):
            with self.subTest(keyword=keyword):
                self.assertEqual(self._azure_says({"keywords": [keyword]}, title), 1)

    def test_the_region_bound_is_azure_only(self):
        cfg = {"providers": {"openai": {"keywords": ["Central US"]}, "datadog": {"keywords": ["East US"]}}}
        self.one(cfg)
        recorded = self.hub.docs[OPENAI_URL]["incidents"]
        recorded.insert(0, dict(copy.deepcopy(recorded[0]), id="01M8BOUNDBOUNDBOUNDBOUND00", status="investigating",
                                resolved_at=None, name="Latency for users in South Central US"))
        self.hub.docs[DD_US1_URL] = self.hub.docs[DD_US1_URL].replace("<item>", dd_item(
            "0b1e7f00-0000-4000-8000-0000000000ee", "Delays for East US 2 customers", "Investigating") + "<item>", 1)
        self.assertEqual(sorted(l.split(" ")[1] for l in self.one(cfg)), ["src=datadog", "src=openai"],
                         "elsewhere a keyword is a plain whole-word match")

    def test_datadog_keywords_and_sites(self):
        cfg = {"providers": {"datadog": {"keywords": ["metrics"]}}}
        self.one(cfg)
        self.assertEqual(self.hub.asked(DD_US1_URL), 1, "us1 is the default site")
        doc = self.hub.docs[DD_US1_URL]
        doc = doc.replace("<item>", dd_item("0b1e7f00-0000-4000-8000-000000000001", "Delayed Logs", "Investigating") +
                          dd_item("0b1e7f00-0000-4000-8000-000000000002", "Metrics queries slow", "Identified")
                          + "<item>", 1)
        self.hub.docs[DD_US1_URL] = doc
        self.assertEqual(self.one(cfg), [
            'type=status_incident src=datadog id=0b1e7f00-0000-4000-8000-000000000002 state=new impact=unknown '
            'components="Metrics" | Metrics queries slow'])
        eu = {"providers": {"datadog": {"site": "EU1"}}}
        self.one(eu)
        self.assertEqual(self.hub.asked("status.datadoghq.eu/history.rss"), 1, "eu1 is eu")

    def test_an_empty_filter_means_every_incident(self):
        self.one(SLACK)
        self.hub.slack_add(1601, "Messages are delayed", services=["Messaging", "Connectivity"])
        self.assertEqual(self.one(SLACK), [
            'type=status_incident src=slack id=1601 state=new impact=minor components="Messaging; Connectivity" '
            '| Messages are delayed'])


def dd_item(uuid, title, status, category="incident", older=(), body="We are looking into it."):
    """A Datadog history.rss item as Datadog writes one: its updates newest first, each a paragraph
    with its status in <strong>. ``status`` is the newest; ``older`` follow it."""
    updates = "".join("&lt;p&gt;&lt;small&gt;Dec 2, 19:%02d UTC&lt;/small&gt;&lt;br&gt;&lt;strong&gt;%s"
                      "&lt;/strong&gt; - %s &lt;/p&gt;" % (59 - n, s, body if n == 0 else "Earlier.")
                      for n, s in enumerate((status,) + tuple(older)))
    return ("<item><title>%s</title><link>https://status.datadoghq.com/%s</link>"
            "<guid isPermaLink=\"true\">https://status.datadoghq.com/%s</guid>"
            "<pubDate>Wed, 02 Dec 2026 19:10:00 +0000</pubDate><category>%s</category>"
            "<description>%s</description></item>" % (title, uuid, uuid, category, updates))


def azure_feed(guid, title, categories=(), description="Impact statement."):
    """Azure's feed with one active item, as Azure writes one (categories name services and regions)."""
    cats = "".join("<category>%s</category>" % c for c in categories)
    return ('<?xml version="1.0" encoding="utf-8"?><rss version="2.0"><channel><title>Azure Status</title>'
            '<item><guid isPermaLink="false">%s</guid><link>https://status.azure.com/en-us/status/</link>%s'
            '<title>%s</title><description>%s</description><pubDate>Wed, 02 Dec 2026 18:00:00 Z</pubDate>'
            '</item></channel></rss>' % (guid, cats, title, description))


class MinImpact(Base):

    def test_the_default_drops_none_and_keeps_minor(self):
        cfg = {"providers": {"github": {}}}
        self.one(cfg)
        self.hub.sp_add(GITHUB_URL, "none00000001", "An informational note", impact="none")
        self.hub.sp_add(GITHUB_URL, "minor0000001", "Something degraded", impact="minor")
        self.assertEqual(ids_of(self.one(cfg)), ["minor0000001"])

    def test_major_drops_minor(self):
        cfg = {"providers": {"github": {}}, "min_impact": "major"}
        self.one(cfg)
        self.hub.sp_add(GITHUB_URL, "minor0000002", "Something degraded", impact="minor")
        self.hub.sp_add(GITHUB_URL, "crit00000001", "Everything is down", impact="critical")
        self.assertEqual(ids_of(self.one(cfg)), ["crit00000001"])

    def test_an_unknown_impact_is_never_dropped(self):
        cfg = {"providers": {"github": {}, "slack": {}}, "min_impact": "critical"}
        self.one(cfg)
        self.hub.sp_add(GITHUB_URL, "odd000000001", "An impact nobody documented", impact="catastrophic")
        self.hub.slack_add(1602, "A type nobody documented", kind="cosmic")
        out = self.one(cfg)
        self.assertEqual(len(out), 2, out)
        self.assertTrue(all(" impact=unknown " in l for l in out), out)

    def test_none_passes_when_asked_for(self):
        cfg = {"providers": {"slack": {}}, "min_impact": "none"}
        self.one(cfg)
        self.hub.slack_add(1603, "A notice", kind="notice")
        self.assertEqual(len(self.one(cfg)), 1)


class Maintenance(Base):
    """B3: maintenances come from scheduled-maintenances/active.json: what is in progress, whatever its
    date. Listed is started; gone from two clean reads in a row is completed."""

    ZOOM = {"providers": {"zoom": {}}}
    ZOOM_M = {"providers": {"zoom": {}}, "maintenance": True}

    def test_off_by_default_no_maintenance_feed_is_read_and_none_is_told(self):
        self.one(self.ZOOM)
        self.assertEqual(self.hub.asked("scheduled-maintenances"), 0)
        self.one(SLACK)
        self.hub.slack_add(1604, "Planned database work", kind="maintenance")
        self.assertEqual(self.one(SLACK), [], "a maintenance inside an incident feed is ignored too")

    def test_on_a_maintenance_is_told_when_it_starts_and_when_it_ends(self):
        self.assertEqual(self.one(self.ZOOM_M), [], "the recorded in-progress one predates the first look")
        self.assertIn("[acme] zoom/maintenance: first look — 1 open remembered, none announced", self.notes)
        self.assertIn("[acme] zoom: first look — 0 open remembered, none announced", self.notes)
        self.assertEqual(self.hub.asked("/scheduled-maintenances.json"), 0, "the undated list is never read")
        later = copy.deepcopy(self.hub.zoom_later)
        later["status"] = "in_progress"
        active = self.hub.docs[ZOOM_MAINT_URL]["scheduled_maintenances"]
        active.append(later)
        self.assertEqual(self.one(self.ZOOM_M), [
            'type=status_incident src=zoom id=l5qcg1bm3z2z state=new impact=maintenance '
            'components="Download Center & Clients" | Scheduled Zoom Software Quarterly Lifecycle Update: February '
            '06, 2027'])
        later["status"] = "verifying"
        self.assertEqual(self.one(self.ZOOM_M), [])
        active.remove(later)
        self.assertEqual(self.one(self.ZOOM_M), [], "one read without it is not enough")
        self.assertEqual(states_of(self.one(self.ZOOM_M)), ["resolved"])

    def test_cloudflares_in_progress_maintenances_are_read(self):
        cfg = {"providers": {"cloudflare": {}}, "maintenance": True}
        self.one(cfg)
        self.assertIn("[acme] cloudflare/maintenance: first look — 2 open remembered, none announced", self.notes)
        active = self.hub.docs[CLOUDFLARE_MAINT_URL]["scheduled_maintenances"]
        dub = dict(copy.deepcopy(active[0]), id="fkduf0icbw1h", name="DUB (Dublin) on 2026-12-02")
        dub["components"] = [dict(dub["components"][0], name="Dublin, Ireland - (DUB)")]
        active.append(dub)
        self.assertEqual(self.one(cfg), [
            'type=status_incident src=cloudflare id=fkduf0icbw1h state=new impact=maintenance '
            'components="Dublin, Ireland - (DUB)" | DUB (Dublin) on 2026-12-02'])

    def test_turning_maintenance_on_later_seeds_silently(self):
        self.one(self.ZOOM)
        self.assertEqual(self.one(self.ZOOM_M), [], "the in-progress one predates the switch")
        self.assertIn("zoom/maintenance", self.saved()["slices"])

    def test_incident_io_pages_have_no_maintenance_feed(self):
        self.one({"providers": {"openai": {}, "tailscale": {}}, "maintenance": True})
        self.assertEqual(self.hub.asked("scheduled-maintenances"), 0)


# --------------------------------------------------------------------------
# a feed that fails, or that has rows it cannot read
# --------------------------------------------------------------------------

class BackoffAndDegraded(Base):

    def test_a_failing_feed_is_skipped_for_1_2_4_then_4_cycles(self):
        self.hub.fail[GITHUB_URL] = http_error(GITHUB_URL, 503)
        asked = []
        for n in range(1, 22):
            before = self.hub.asked(GITHUB_URL)
            self.one(GITHUB)
            if self.hub.asked(GITHUB_URL) > before:
                asked.append(n)
        self.assertEqual(asked, [1, 3, 6, 11, 16, 21])

    def test_a_feed_down_30_minutes_is_told_once_per_outage_and_its_recovery_once(self):
        self.one(GITHUB)                                                   # 19:00, seeded
        self.hub.fail[GITHUB_URL] = urllib.error.URLError("www.githubstatus.com unreachable")
        out = []
        for _ in range(24):                                                # 19:05 .. 21:00
            out += self.one(GITHUB)
        degraded = [l for l in out if l.startswith("type=degraded ")]
        self.assertEqual(len(degraded), 1, out)
        self.assertTrue(degraded[0].startswith("type=degraded source=status sub=github detail="), degraded[0])
        self.assertFalse(any(l.startswith("error:") for l in out), "told once; never promoted")
        del self.hub.fail[GITHUB_URL]
        back = []
        for _ in range(5):                                                 # the backoff runs out
            back += self.one(GITHUB)
        self.assertEqual(back, ["type=degraded_recovered source=status sub=github"])

    def test_a_later_outage_is_told_again(self):
        self.one(GITHUB)
        told = []
        for down in (True, False, True):
            if down:
                self.hub.fail[GITHUB_URL] = urllib.error.URLError("down")
            else:
                self.hub.fail.pop(GITHUB_URL)
            for _ in range(20):
                told += [l.split(" detail=")[0] for l in self.one(GITHUB) if l.startswith("type=degraded")]
        self.assertEqual(told, ["type=degraded source=status sub=github",
                                "type=degraded_recovered source=status sub=github",
                                "type=degraded source=status sub=github"])

    def test_the_degraded_line_comes_at_thirty_minutes(self):
        self.one(GITHUB)
        self.hub.fail[GITHUB_URL] = urllib.error.URLError("down")
        times = []
        for _ in range(10):
            at = self.now
            if any(l.startswith("type=degraded ") for l in self.one(GITHUB)):
                times.append(at - (T0 + CYCLE))
        self.assertEqual(times, [timedelta(minutes=30)])

    def test_under_thirty_minutes_a_failure_says_nothing_and_one_feed_does_not_stop_another(self):
        cfg = {"providers": {"github": {}, "slack": {}}}
        self.one(cfg)
        self.hub.fail[GITHUB_URL] = urllib.error.URLError("down")
        self.hub.slack_add(1605, "Huddles failing", services=["Huddles"])
        out = self.one(cfg)
        self.assertEqual([l.split(" ")[1] for l in out], ["src=slack"])
        for _ in range(4):
            self.assertEqual(self.one(cfg), [])
        del self.hub.fail[GITHUB_URL]
        self.assertEqual(self.one(cfg), [])
        self.assertEqual(self.one(cfg), [], "nothing was told, so no recovery is told")

    def test_an_answer_that_is_not_the_feed_is_a_failure(self):
        self.one(GITHUB)
        self.hub.docs[GITHUB_URL] = {"maintenance": "back soon"}
        self.one(GITHUB)
        self.assertIn("github", self.backoff)
        self.assertIn("has no incidents list", self.backoff["github"]["detail"])

    def test_the_state_file_is_written_every_cycle_whatever_fails(self):
        self.one(GITHUB)
        self.hub.fail[GITHUB_URL] = urllib.error.URLError("down")
        self.one(GITHUB)
        self.assertEqual(self.saved()["since"], sw.iso(T0 + CYCLE))


class UnreadableRows(Base):
    """B8 and the malformed-row item: a row the daemon cannot read is skipped, the rest of the feed is
    read, and the read is not clean: nothing is resolved by absence from it, and it is a hole."""

    def test_ids_that_stop_parsing_do_not_read_as_an_empty_feed(self):
        self.one(SLACK)
        inc = self.hub.slack_add(1703, "Search is failing", services=["Search"])
        self.assertEqual(len(self.one(SLACK)), 1)
        inc["id"] = "INC-1703"                          # the provider changes its id format
        self.hub.slack_add("INC-1704", "Messages delayed", services=["Messaging"])
        out = []
        for _ in range(8):
            out += self.one(SLACK)
        self.assertEqual(states_of(out), [], "no false resolution")
        self.assertEqual([l.split(" detail=")[0] for l in out], ["type=degraded source=status sub=slack"])
        self.assertIn("2 row(s) not readable", out[0])
        inc["id"] = 1703
        self.hub.docs[sw.SLACK_URL]["active_incidents"].pop()
        self.assertEqual(self.one(SLACK), ["type=degraded_recovered source=status sub=slack"])

    def test_a_first_look_waits_for_a_whole_read(self):
        self.hub.slack_add(1705, "Already open", services=["Calls"])
        self.hub.slack_add("bad id", "Unreadable", services=["Calls"])
        self.one(SLACK)
        self.assertNotIn("slack", self.saved()["slices"])
        self.hub.docs[sw.SLACK_URL]["active_incidents"].pop()
        self.assertEqual(self.one(SLACK), [], "seeded now: what is open is muted")
        self.assertIn("slack:1705:mute", self.saved()["seen"])

    def test_one_malformed_row_does_not_blind_the_feed(self):
        self.one(GITHUB)
        self.hub.sp_add(GITHUB_URL, "good00000001", "Actions down", components=["Actions"])
        bad = self.hub.sp_add(GITHUB_URL, "bad000000001", "x", components=[])
        bad["components"] = 5
        self.assertEqual(ids_of(self.one(GITHUB)), ["good00000001"])
        self.assertEqual(self.backoff, {})
        self.assertIn("github", self.partial)

    def test_slack_a_row_whose_services_are_a_number_is_skipped(self):
        self.one(SLACK)
        self.hub.slack_add(1801, "Calls drop", services=["Calls"])
        self.hub.slack_add(1802, "Malformed").update(services=7)
        self.assertEqual(ids_of(self.one(SLACK)), ["1801"])

    def test_aws_an_event_whose_log_is_a_number_is_skipped(self):
        cfg = {"providers": {"aws": {}}}
        self.one(cfg)
        self.hub.aws_add("us-east-1", [("ec2", "EC2")], stamp="1790000201")
        self.hub.aws_add("us-east-1", [("s3", "S3")], stamp="1790000202").update(event_log=3)
        self.assertEqual([l.split("TEST_")[1].split(" ")[0] for l in self.one(cfg)], ["1790000201"])

    def test_google_an_incident_whose_products_are_a_number_is_skipped(self):
        cfg = {"providers": {"gcp": {}}}
        self.one(cfg)
        recorded = self.hub.docs[sw.GOOGLE_URLS["gcp"]]
        good = dict(copy.deepcopy(recorded[0]), id="OpenGcp000000000009", end=None)
        bad = dict(copy.deepcopy(recorded[0]), id="OpenGcp000000000010", end=None, affected_products=4)
        recorded[:0] = [good, bad]
        self.assertEqual(ids_of(self.one(cfg)), ["OpenGcp000000000009"])


# --------------------------------------------------------------------------
# dedupe, the memory's caps, state, restarts
# --------------------------------------------------------------------------

class Dedupe(Base):

    def setUp(self):
        super(Dedupe, self).setUp()
        self.one(GITHUB)
        self.inc = self.hub.sp_add(GITHUB_URL, "dupe00000001", "Webhooks delayed", components=["Webhooks"])
        self.assertEqual(len(self.one(GITHUB)), 1)

    def test_a_restart_repeats_nothing_and_still_tells_the_resolution_once(self):
        self.restart()
        self.assertEqual(self.one(GITHUB), [])
        self.inc["status"] = "resolved"
        self.restart()
        self.assertEqual(len(self.one(GITHUB)), 1)
        self.restart()
        self.assertEqual(self.one(GITHUB), [])

    def test_each_feed_is_read_once_per_cycle_whatever_the_profiles(self):
        self.hub.calls = []
        both = {"providers": dict(EXAMPLE["providers"], github={})}    # globex reads GitHub too
        out = self.cycle({"acme": GITHUB, "globex": both})
        self.assertEqual(self.hub.asked(GITHUB_URL), 1)
        self.assertEqual(out["globex"], [], "globex's first look")

    def test_the_state_carries_the_build_and_the_seen_version(self):
        saved = self.saved()
        self.assertEqual(saved["build"], sw.BUILD)
        self.assertEqual(saved["seen_v"], _seen.SEEN_V)
        self.assertEqual(saved["since"], sw.iso(T0 + CYCLE))
        self.assertEqual(saved["told"]["github:dupe00000001"],
                         {"f": "github", "s": "github", "t": "Webhooks delayed", "i": "minor",
                          "c": ["Webhooks"], "r": 1})

    def test_a_damaged_state_loads_what_it_can(self):
        with open(os.path.join(self.state_dir, "acme.json"), "w") as fh:
            json.dump({"since": 5, "slices": {"github": "not a time", "slack": "2026-12-02T19:00:00Z"},
                       "dropped": {"slack": "2026-12-02T19:00:00Z", "ghost": "2026-12-02T19:00:00Z"},
                       "seen": ["github:x:new", 7], "told": {"github:x": {"f": "github", "i": "awful", "c": "no"},
                                                             "bad": {"f": "github"}, "nokind:x": {"f": "x"}},
                       "missing": {"github:x": "1", "aws:y": 2, "nocolon": 1}, "degraded": []}, fh)
        state = sw.load_state("acme")
        self.assertEqual(state["slices"], {"slack": "2026-12-02T19:00:00Z"})
        self.assertEqual(state["dropped"], {"slack": "2026-12-02T19:00:00Z"}, "only what is still seeded")
        self.assertEqual(list(state["seen"]), ["github:x:new"])
        self.assertEqual(state["told"], {"github:x": {"f": "github", "s": "github", "t": "", "i": "unknown",
                                                      "c": [], "r": -1}})
        self.assertEqual(state["missing"], {"aws:y": 2})
        self.assertEqual((state["since"], state["degraded"]), (None, {}))
        self.assertNotIn("rekeyed", state, "a bad key is dropped, not read as an earlier build's provider")

    def test_a_file_that_is_not_json_is_moved_aside_and_one_that_cannot_be_read_is_kept(self):
        path = os.path.join(self.state_dir, "acme.json")
        for body in ("[1, 2", "[1]"):
            with self.subTest(body=body):
                with open(path, "w") as fh:
                    fh.write(body)
                state = sw.load_state("acme")
                self.assertIn("moved aside as acme.json.corrupt-", state.pop("corrupt"))
                self.assertEqual(state, sw.fresh_state())
                self.assertFalse(os.path.exists(path))
                aside = glob.glob(path + ".corrupt-*")
                self.assertEqual(len(aside), 1)
                with open(aside[0]) as fh:
                    self.assertEqual(fh.read(), body, "kept as it was, for a person to look at")
                os.remove(aside[0])
        os.makedirs(path)                                  # a file that exists and cannot be read
        with self.assertRaises(OSError):
            sw.load_state("acme")
        self.assertTrue(os.path.isdir(path))
        self.assertEqual(sw.load_state("nobody"), sw.fresh_state(), "no file is a fresh state")

    def test_a_profile_without_a_block_gets_nothing_and_asks_nothing(self):
        self.hub.calls = []
        for cfg in (None, {}, {"providers": {}}, {"providers": {"bogus": {}}}, {"min_impact": "major"}):
            with self.subTest(cfg=cfg):
                state = sw.fresh_state()
                self.assertFalse(sw.poll_profile("initech", cfg, state, sw.Feeds(self.now)))
                self.assertEqual(state, sw.fresh_state())
        self.assertEqual(self.hub.calls, [])
        self.assertFalse(os.path.exists(os.path.join(self.state_dir, "initech.json")))


class EarlierKeyForm(Base):
    """A state file from an earlier build of the status branch keyed its memory <provider>:<id>, before
    each slice had its own kind. Read by slice it would tell again what it had muted or told, so the
    providers it shows that for are forgotten and seed afresh, silently."""

    def _old_file(self):
        os.makedirs(self.state_dir, exist_ok=True)
        t = sw.iso(T0)
        with open(os.path.join(self.state_dir, "acme.json"), "w") as fh:
            json.dump({"since": t, "seen_v": 2,
                       "slices": {"atlassian/jira-software": t, "github": t, "zoom": t, "zoom/maintenance": t},
                       "seen": ["atlassian:z5jwblxp9cd7:mute", "atlassian:oldjira00001:new", "github:121bhnw0ptrb:mute",
                                "github:oldgh0000001:new", "zoom:hh0bjj2vdnwg:mute", "zoom:l5qcg1bm3z2z:new"],
                       "told": {"atlassian:oldjira00001": {"f": "atlassian/jira-software",
                                                           "s": "atlassian/jira-software", "t": "Search down",
                                                           "i": "minor", "c": [], "r": 1},
                                "github:oldgh0000001": {"f": "github", "s": "github", "t": "Actions down",
                                                        "i": "minor", "c": [], "r": 1},
                                "zoom:l5qcg1bm3z2z": {"f": "zoom/maintenance", "s": "zoom/maintenance",
                                                      "t": "Lifecycle update", "i": "maintenance", "c": [], "r": -1}},
                       "missing": {}, "dropped": {}, "degraded": {}}, fh)

    def test_the_old_form_is_found_and_its_providers_forgotten(self):
        self._old_file()
        state = sw.load_state("acme")
        self.assertEqual(state.pop("rekeyed"), ["atlassian", "zoom"])
        self.assertEqual(sorted(state["slices"]), ["github"], "github's keys were already its slice's")
        self.assertEqual(list(state["seen"]), ["github:121bhnw0ptrb:mute", "github:oldgh0000001:new"])
        self.assertEqual(sorted(state["told"]), ["github:oldgh0000001"])

    def test_nothing_is_told_again_after_it(self):
        self._old_file()
        cfg = {"providers": {"atlassian": {"page": "jira-software"}, "github": {}, "zoom": {}}, "maintenance": True}
        self.hub.sp_add(JIRA_URL, "oldjira00001", "Search down", components=["Search"])
        later = copy.deepcopy(self.hub.zoom_later)
        later["status"] = "in_progress"
        self.hub.docs[ZOOM_MAINT_URL]["scheduled_maintenances"].append(later)
        self.assertEqual(self.one(cfg), [], "its open incident and maintenance were told already: muted, not re-told")
        self.assertIn("atlassian/jira-software:oldjira00001:mute", self.saved()["seen"])

    def test_a_file_in_todays_form_is_left_alone(self):
        jira = {"providers": {"atlassian": {"components": ["Jira*"]}}}
        self.one(jira)
        self.hub.sp_add(JIRA_URL, "newjira00001", "Search down", components=["Search"])
        self.assertEqual(len(self.one(jira)), 1)
        state = sw.load_state("acme")
        self.assertNotIn("rekeyed", state)
        self.assertIn("atlassian/jira-software:newjira00001", state["told"])


class MemoryCaps(Base):
    """B5: the memory is LRU and capped per provider, scaled by the feeds read. What is open is touched
    last, so a cap evicts resolved memory first and never re-announces what is open."""

    def test_a_cap_evicts_resolved_memory_before_an_open_incident(self):
        cfg = {"providers": {"github": {}}}
        self.one(cfg)
        for i in range(10):               # ten told, then resolved, still listed (Statuspage keeps 50)
            inc = self.hub.sp_add(GITHUB_URL, "old%09d" % i, "Old %d" % i, components=["Pages"])
            self.one(cfg)
            inc["status"] = "resolved"
            self.one(cfg)
        self.hub.sp_add(GITHUB_URL, "open00000001", "Actions down", components=["Actions"])
        self.assertEqual(ids_of(self.one(cfg)), ["open00000001"])
        held = len(self.saved()["seen"])                    # 10 x (new, resolved), the mute, the new: 22
        with mock.patch.dict(sw.SEEN_CAPS, {"github": held - 1}):
            outs = [self.one(cfg) for _ in range(4)]
        self.assertEqual([l for o in outs for l in o], [], "the open incident is not told again, nor a resolved one")
        seen = self.saved()["seen"]
        self.assertLessEqual(len(seen), held - 1)
        self.assertIn("github:open00000001:new", seen)

    def test_an_open_incident_is_kept_by_being_seen_again(self):
        self.one(GITHUB)
        self.hub.sp_add(GITHUB_URL, "long00000001", "Actions down for hours", components=["Actions"])
        self.assertEqual(len(self.one(GITHUB)), 1)
        told = []
        with mock.patch.dict(sw.SEEN_CAPS, {"github": 4}):
            for i in range(8):            # churn: an unmatched incident a cycle, each gone the next
                if i:
                    self.hub.sp_remove(GITHUB_URL, "churn%07d" % (i - 1))
                self.hub.sp_add(GITHUB_URL, "churn%07d" % i, "Copilot blip %d" % i, components=["Copilot"])
                told += self.one(GITHUB)
        self.assertEqual(told, [], "the open incident's memory is refreshed every read, never evicted")

    def test_the_memory_is_pruned_to_its_cap(self):
        self.one(GITHUB)
        with mock.patch.dict(sw.SEEN_CAPS, {"github": 10}):
            for i in range(20):
                self.hub.sp_add(GITHUB_URL, "gone%08d" % i, "Actions blip %d" % i, components=["Actions"])
                self.one(GITHUB)
                self.hub.sp_remove(GITHUB_URL, "gone%08d" % i)
        self.assertLessEqual(len(self.saved()["seen"]), 10)

    def test_the_cap_scales_with_the_feeds_a_provider_reads(self):
        cfg = {"providers": {"atlassian": {}}}
        self.one(cfg)
        earlier = self.hub.sp_add(JIRA_URL, "atlr00000001", "Down earlier", components=["Search"])
        self.assertEqual(states_of(self.one(cfg)), ["new"])
        earlier["status"] = "resolved"
        self.assertEqual(states_of(self.one(cfg)), ["resolved"], "told and resolved, still listed: 2 keys")
        urls = (JIRA_URL, CONFLUENCE_URL, sp_url("bitbucket.status.atlassian.com"))
        for n, url in enumerate(urls):
            for i in range(3):
                self.hub.sp_add(url, "atl%d%08d" % (n, i), "Down %d" % i, components=["Search"])
        told = []
        with mock.patch.dict(sw.SEEN_CAPS, {"atlassian": 4}):  # 4 a page, so 12 for three pages
            for _ in range(4):
                told += self.one(cfg)
        self.assertEqual(len(told), 9, "each told once, and the resolved one not again")
        self.assertEqual(len(set(told)), 9)
        seen = self.saved()["seen"]
        jira = [k for k in seen if k.startswith("atlassian/jira-software:")]
        self.assertEqual(len(jira), 4, "a page is its own memory, pruned to its own cap: %r" % jira)
        self.assertEqual(sorted(k for k in jira if k.endswith(":new")),
                         ["atlassian/jira-software:atl0%08d:new" % i for i in range(3)],
                         "what is open is kept; the listed, resolved one's memory went first")

    def test_told_keeps_the_newest_when_capped(self):
        self.one(GITHUB)
        with mock.patch.object(sw, "TOLD_CAP", 2):
            for i in range(3):
                self.hub.sp_add(GITHUB_URL, "tcap%08d" % i, "Actions %d" % i, components=["Actions"])
                self.one(GITHUB)
        self.assertEqual(sorted(self.saved()["told"]), ["github:tcap00000001", "github:tcap00000002"])


class ResolvedByAbsence(Base):
    """Slack, AWS, Azure and active maintenances list only what is open. Datadog's RSS keeps the item
    and changes it. A Statuspage incident the list no longer holds is looked up by id."""

    def test_slack_an_incident_gone_from_two_reads_is_resolved(self):
        self.one(SLACK)
        self.hub.slack_add(1606, "Search is failing", services=["Search"])
        self.assertEqual(len(self.one(SLACK)), 1)
        self.hub.docs[sw.SLACK_URL]["active_incidents"] = []
        self.assertEqual(self.one(SLACK), [], "one missing read is not enough")
        self.assertEqual(self.one(SLACK), [
            'type=status_incident src=slack id=1606 state=resolved impact=minor components="Search" '
            '| Search is failing'])
        self.assertEqual(self.one(SLACK), [])
        self.assertEqual(self.saved()["told"], {})

    def test_two_glitched_reads_then_back_is_reopened_and_resolved_for_real_later(self):
        self.one(SLACK)
        inc = self.hub.slack_add(1702, "Calls drop", services=["Calls"])
        self.assertEqual(states_of(self.one(SLACK)), ["new"])
        listed = self.hub.docs[sw.SLACK_URL]["active_incidents"]
        self.hub.docs[sw.SLACK_URL]["active_incidents"] = []
        self.assertEqual(states_of(self.one(SLACK) + self.one(SLACK)), ["resolved"], "the glitch")
        self.hub.docs[sw.SLACK_URL]["active_incidents"] = listed
        self.assertEqual(self.one(SLACK), [
            'type=status_incident src=slack id=1702 state=update impact=minor components="Calls" | Calls drop'],
            "reopened")
        self.assertEqual(self.one(SLACK), [])
        inc["status"] = "resolved"
        self.assertEqual(states_of(self.one(SLACK)), ["resolved"], "the real resolution")

    def test_slack_marking_it_resolved_in_place_is_enough(self):
        self.one(SLACK)
        inc = self.hub.slack_add(1607, "Calls drop", services=["Calls"])
        self.one(SLACK)
        inc["status"] = "resolved"
        self.assertEqual(len(self.one(SLACK)), 1)

    def test_an_item_back_after_one_missing_read_is_not_resolved(self):
        cfg = {"providers": {"azure": {}}}
        self.one(cfg)
        self.hub.docs[sw.AZURE_URL] = AZURE_ITEM
        self.assertEqual(len(self.one(cfg)), 1)
        self.hub.docs[sw.AZURE_URL] = AZURE_EMPTY
        self.assertEqual(self.one(cfg), [])
        self.hub.docs[sw.AZURE_URL] = AZURE_ITEM
        self.assertEqual(self.one(cfg), [])
        self.hub.docs[sw.AZURE_URL] = AZURE_EMPTY
        self.assertEqual(self.one(cfg), [])
        self.assertEqual(states_of(self.one(cfg)), ["resolved"])

    def test_azure_a_later_outage_with_the_same_title_is_a_new_incident(self):
        cfg = {"providers": {"azure": {}}}
        self.one(cfg)
        self.hub.docs[sw.AZURE_URL] = AZURE_ITEM
        self.assertEqual(ids_of(self.one(cfg)), [AZURE_ID])
        self.hub.docs[sw.AZURE_URL] = AZURE_EMPTY
        self.one(cfg)
        self.assertEqual(states_of(self.one(cfg)), ["resolved"])
        for _ in range(20):
            self.one(cfg)
        self.hub.docs[sw.AZURE_URL] = AZURE_ITEM.replace("26 Dec 2024", "02 Dec 2026")
        out = self.one(cfg)
        self.assertEqual(states_of(out), ["new"])
        self.assertEqual(ids_of(out), [AZURE_ID.replace("20241226", "20261202")])

    def test_a_failed_read_is_not_an_absence(self):
        self.one(SLACK)
        self.hub.slack_add(1608, "Login failing", services=["Login/SSO"])
        self.one(SLACK)
        self.hub.fail[sw.SLACK_URL] = urllib.error.URLError("down")
        for _ in range(4):
            self.assertEqual(self.one(SLACK), [])
        self.assertEqual(self.saved()["missing"], {})

    def test_aws_status_zero_resolves_and_so_does_leaving_the_list(self):
        cfg = {"providers": {"aws": {"regions": ["us-east-1"]}}}
        self.one(cfg)
        ev = self.hub.aws_add("us-east-1", [("ec2", "Amazon Elastic Compute Cloud")], stamp="1790000010")
        other = self.hub.aws_add("us-east-1", [("s3", "Amazon Simple Storage Service")], stamp="1790000011")
        self.assertEqual(len(self.one(cfg)), 2)
        ev["status"] = "0"
        self.hub.docs[sw.AWS_URL].remove(other)
        self.assertEqual([l.split("TEST_")[1].split(" ")[0] for l in self.one(cfg)], ["1790000010"])
        self.assertEqual([l.split("TEST_")[1].split(" ")[0] for l in self.one(cfg)], ["1790000011"])

    def test_google_an_end_is_the_resolution(self):
        cfg = {"providers": {"gcp": {}}}
        self.one(cfg)
        recorded = self.hub.docs[sw.GOOGLE_URLS["gcp"]]
        inc = dict(copy.deepcopy(recorded[0]), id="OpenGcp000000000077", end=None)
        recorded.insert(0, inc)
        self.assertEqual(states_of(self.one(cfg)), ["new"])
        self.assertEqual(self.one(cfg), [], "still listed, no end: open")
        inc["end"] = "2026-12-02T19:30:00+00:00"
        self.assertEqual(states_of(self.one(cfg)), ["resolved"], "Google has no absence to fall back on")

    def test_slack_maintenance_when_maintenance_is_on(self):
        cfg = {"providers": {"slack": {}}, "maintenance": True}
        self.one(cfg)
        inc = self.hub.slack_add(1901, "Planned database work", kind="maintenance", status="scheduled",
                                 services=["Messaging"])
        said = []
        for status in ("scheduled", "active", "active", "completed"):
            inc["status"] = status
            said.append(self.one(cfg))
        self.assertEqual([states_of(s) for s in said], [[], ["new"], [], ["resolved"]])
        self.assertIn(" impact=maintenance ", said[1][0])

    def test_aws_a_closing_event_log_entry_resolves(self):
        cfg = {"providers": {"aws": {"regions": ["us-east-1"]}}}
        self.one(cfg)
        ev = self.hub.aws_add("us-east-1", [("rds", "Amazon RDS")], status="3", stamp="1790000012")
        self.assertEqual(len(self.one(cfg)), 1)
        ev["event_log"].append(dict(ev["event_log"][-1], status=0, summary="Resolved"))
        self.assertEqual(states_of(self.one(cfg)), ["resolved"], "the event still says 3; its log says 0")

    def test_datadog_reads_the_newest_status_of_the_same_item(self):
        cfg = {"providers": {"datadog": {}}}
        self.one(cfg)
        uuid = "0b1e7f00-0000-4000-8000-0000000000aa"
        base = self.hub.docs[DD_US1_URL]
        history = []
        for status, said in (("Investigating", ["new"]), ("Monitoring", []), ("Resolved", ["resolved"])):
            # Each update is PREPENDED to the same item, as Datadog does: the newest is first.
            self.hub.docs[DD_US1_URL] = base.replace(
                "<item>", dd_item(uuid, "Delayed Traces", status, older=history) + "<item>", 1)
            history.insert(0, status)
            self.assertEqual(states_of(self.one(cfg)), said, status)
        self.assertEqual(self.lines["acme"][-1],
                         'type=status_incident src=datadog id=0b1e7f00-0000-4000-8000-0000000000aa state=resolved '
                         'impact=unknown components="" | Delayed Traces')

    def test_datadog_an_update_label_is_not_a_status(self):
        """The recorded resolved "Delayed Metrics" item with a newer "Update" follow-up on top: still
        resolved, so silent at the first look and after."""
        cfg = {"providers": {"datadog": {}}}
        self.hub.docs[DD_US1_URL] = fixture_bytes("datadog_us1_update_after_resolved.rss").decode("utf-8")
        for _ in range(3):
            self.assertEqual(self.one(cfg), [])
        feed = sw.feeds_for(sw.provider_rules("datadog", {}, []), False)[0]
        (item,), _ = sw.read_datadog(self.hub.docs[DD_US1_URL], feed, T0)
        self.assertTrue(item.resolved, "its status is the Resolved below the Update")

    def test_datadog_an_update_over_a_told_item_keeps_its_real_status(self):
        cfg = {"providers": {"datadog": {}}}
        self.one(cfg)
        uuid, base, history = "0b1e7f00-0000-4000-8000-0000000000ab", self.hub.docs[DD_US1_URL], []
        for label, said in (("Investigating", ["new"]), ("Update", []), ("Resolved", ["resolved"]), ("Update", []),
                            ("Update", [])):
            self.hub.docs[DD_US1_URL] = base.replace(
                "<item>", dd_item(uuid, "Delayed Logs", label, older=history) + "<item>", 1)
            history.insert(0, label)
            self.assertEqual(states_of(self.one(cfg)), said, "%s over %s" % (label, history[1:]))

    def test_datadog_an_update_longer_than_the_cap_does_not_hide_the_status_below_it(self):
        """The status is read from the whole description; only the text matched against is cut."""
        cfg = {"providers": {"datadog": {}}}
        self.one(cfg)
        uuid, base = "0b1e7f00-0000-4000-8000-0000000000ac", self.hub.docs[DD_US1_URL]
        self.hub.docs[DD_US1_URL] = base.replace("<item>", dd_item(uuid, "Delayed Logs", "Investigating") + "<item>", 1)
        self.assertEqual(states_of(self.one(cfg)), ["new"])
        self.hub.docs[DD_US1_URL] = base.replace("<item>", dd_item(
            uuid, "Delayed Logs", "Resolved", older=("Investigating",)) + "<item>", 1)
        self.assertEqual(states_of(self.one(cfg)), ["resolved"])
        body = "A long follow-up on the cause. " * 150
        self.assertGreater(len(body), sw.DESCRIPTION_CAP)
        self.hub.docs[DD_US1_URL] = base.replace("<item>", dd_item(
            uuid, "Delayed Logs", "Update", older=("Resolved", "Investigating"), body=body) + "<item>", 1)
        for _ in range(3):
            self.assertEqual(self.one(cfg), [], "still resolved: not reopened")

    def test_datadog_a_status_is_a_short_label_whatever_its_case_and_spacing(self):
        """Over a Resolved entry: an Update label in any case or spacing, an empty bold and bold prose
        longer than a label are not a status, so the item stays resolved."""
        feed = sw.feeds_for(sw.provider_rules("datadog", {}, []), False)[0]
        uuid = "0b1e7f00-0000-4000-8000-0000000000ad"
        for label in ("UPDATE", "  Update  ", "update\n", " ", "A note on what we learned while we fixed it"):
            with self.subTest(label=label):
                doc = EMPTY_RSS.replace("</channel>", dd_item(uuid, "Delayed Logs", label, older=("Resolved",))
                                        + "</channel>")
                (item,), _ = sw.read_datadog(doc, feed, T0)
                self.assertTrue(item.resolved)
        doc = EMPTY_RSS.replace("</channel>", dd_item(uuid, "Delayed Logs", "  Monitoring \n", older=("Resolved",))
                                + "</channel>")
        (item,), _ = sw.read_datadog(doc, feed, T0)
        self.assertFalse(item.resolved, "a real label, its spacing trimmed, is the status")

    def test_datadog_labels_are_read_in_linear_time(self):
        """The whole description is scanned for labels, so the pattern must not backtrack over a long
        run: a <strong> followed by 10,000 spaces, then many of them."""
        feed = sw.feeds_for(sw.provider_rules("datadog", {}, []), False)[0]
        uuid = "0b1e7f00-0000-4000-8000-0000000000ae"
        started = time.monotonic()
        for flood in ("&lt;strong&gt;" + " " * 10000 + "x", ("&lt;strong&gt;" + " " * 300) * 20000):
            doc = EMPTY_RSS.replace("</channel>", dd_item(uuid, "Delayed Logs", "Investigating", body="b")
                                    .replace("&lt;p&gt;", "&lt;p&gt;" + flood, 1) + "</channel>")
            (item,), _ = sw.read_datadog(doc, feed, T0)
            self.assertFalse(item.resolved)
        self.assertLess(time.monotonic() - started, 2.0)

    def test_datadog_maintenance_is_not_an_incident_when_maintenance_is_off(self):
        self.one({"providers": {"datadog": {}}})
        base = self.hub.docs[DD_US1_URL]
        for status in ("Scheduled", "In progress", "Verifying", "Completed"):
            self.hub.docs[DD_US1_URL] = base.replace("<item>", dd_item(
                "0b1e7f00-0000-4000-8000-0000000000cc", "Database upgrade", status, category="maintenance")
                + "<item>", 1)
            self.assertEqual(self.one({"providers": {"datadog": {}}}), [], status)

    def test_datadog_maintenance_starts_in_progress(self):
        cfg = {"providers": {"datadog": {}}, "maintenance": True}
        self.one(cfg)
        uuid = "0b1e7f00-0000-4000-8000-0000000000bb"
        base = self.hub.docs[DD_US1_URL]
        for status, told in (("Scheduled", []), ("In progress", ["new"]), ("Completed", ["resolved"])):
            self.hub.docs[DD_US1_URL] = base.replace(
                "<item>", dd_item(uuid, "Database upgrade", status, category="maintenance") + "<item>", 1)
            self.assertEqual(states_of(self.one(cfg)), told, status)


class Stripe(Base):
    """Stripe's Statuspage API is on www.stripestatus.com (status.stripe.com has none: a 404). The
    feed recorded on 2026-12-02 held 50 incidents, all resolved, 49 with components; the fixture keeps
    four that cover every component name seen and an incident with none."""

    STRIPE = {"providers": {"stripe": {"components": ["Stripe API", "Global payments"]}}}

    def test_the_recorded_feed_reads_with_its_component_names(self):
        feed = sw.feeds_for(sw.provider_rules("stripe", {}, []), False)[0]
        self.assertEqual(feed.url, STRIPE_URL)
        items, bad = sw.read_statuspage(fixture_json("stripe_incidents.json"), feed, T0)
        self.assertEqual(bad, 0)
        self.assertEqual([(i.id, i.impact, i.open, i.resolved) for i in items], [
            ("v59bpmjvwstb", "none", False, True), ("k0m9vtfvkcjz", "minor", False, True),
            ("drn27663z90v", "none", False, True), ("7lr9lwxqj3c0", "major", False, True)])
        self.assertEqual([[p.display for p in i.parts] for i in items], [
            ["Global payments", "Acquirers and payment methods"], ["Stripe API", "Banking-as-a-service"], [],
            ["Stripe API", "Stripe core components"]])

    def test_the_first_look_is_silent_and_a_reopened_incident_is_told_on_its_named_component(self):
        self.assertEqual(self.one(self.STRIPE), [], "all resolved: nothing to tell")
        self.assertIn("[acme] stripe: first look — 0 open remembered, none announced", self.notes)
        inc = self.hub.sp_get(STRIPE_URL, "k0m9vtfvkcjz")
        inc.update(status="investigating", resolved_at=None)
        self.assertEqual(self.one(self.STRIPE), [
            'type=status_incident src=stripe id=k0m9vtfvkcjz state=new impact=minor components="Stripe API" '
            '| Elevated Issuing errors from 17:13 - 20:41 UTC'], "Banking-as-a-service is not named")
        inc.update(status="resolved", resolved_at="2026-12-02T20:00:00Z")
        self.assertEqual(states_of(self.one(self.STRIPE)), ["resolved"])

    def test_components_filter_on_stripes_own_names(self):
        self.one(self.STRIPE)
        self.hub.sp_add(STRIPE_URL, "strp00000001", "Elevated card declines",
                        components=["Acquirers and payment methods"], recorded="stripe_incidents.json")
        self.assertEqual(self.one(self.STRIPE), [], "not a component the profile names")
        self.hub.sp_add(STRIPE_URL, "strp00000002", "Dashboard and API errors", impact="major",
                        components=["Stripe core components", "Stripe API"], recorded="stripe_incidents.json")
        self.assertEqual(self.one(self.STRIPE), [
            'type=status_incident src=stripe id=strp00000002 state=new impact=major components="Stripe API" '
            '| Dashboard and API errors'])
        self.setUp()
        wide = {"providers": {"stripe": {"components": ["stripe*"]}}}
        self.one(wide)
        self.hub.sp_add(STRIPE_URL, "strp00000003", "Payouts delayed", components=[
            "Global payments", "Stripe core components", "Stripe API"], recorded="stripe_incidents.json")
        self.assertEqual(self.one(wide), [
            'type=status_incident src=stripe id=strp00000003 state=new impact=minor '
            'components="Stripe core components; Stripe API" | Payouts delayed'], "a glob, case-insensitive")

    def test_an_incident_with_no_components_is_matched_on_its_title(self):
        cfg = {"providers": {"stripe": {"keywords": ["visa"]}}, "min_impact": "none"}
        self.one(cfg)
        self.hub.sp_get(STRIPE_URL, "drn27663z90v").update(status="investigating", resolved_at=None)
        self.assertEqual(self.one(cfg), [
            'type=status_incident src=stripe id=drn27663z90v state=new impact=none components="Visa" '
            '| Visa authorization errors'])

    def test_maintenance_is_read_from_active_json_and_told_when_it_starts(self):
        """active.json answered on 2026-12-02 (an empty list), so a maintenance in progress is read
        as on any Statuspage provider."""
        cfg = {"providers": {"stripe": {"components": ["Stripe API"]}}, "maintenance": True}
        self.assertEqual(self.one(cfg), [])
        self.assertEqual(self.hub.asked(STRIPE_MAINT_URL), 1)
        started = copy.deepcopy(self.hub.zoom_later)
        started["status"] = "in_progress"
        started["components"] = [dict(started["components"][0], name="Stripe API")]
        self.hub.doc(STRIPE_MAINT_URL)["scheduled_maintenances"].append(started)
        out = self.one(cfg)
        self.assertEqual(states_of(out), ["new"])
        self.assertTrue(out[0].startswith('type=status_incident src=stripe id=l5qcg1bm3z2z state=new '
                                          'impact=maintenance components="Stripe API" | '), out)


class LookedUpById(Base):
    """A told Statuspage incident pushed out of the 50 the list holds is read by its id."""

    HOST = "www.githubstatus.com"

    def setUp(self):
        super(LookedUpById, self).setUp()
        self.one(GITHUB)
        self.inc = self.hub.sp_add(GITHUB_URL, "push00000001", "Actions slow", components=["Actions"])
        self.assertEqual(len(self.one(GITHUB)), 1)
        self.hub.sp_remove(GITHUB_URL, "push00000001")

    def test_still_open_by_id_says_nothing_and_resolved_by_id_is_told(self):
        self.hub.docs[one_url(self.HOST, "push00000001")] = {"page": {}, "incident": self.inc}
        self.assertEqual(self.one(GITHUB), [])
        self.assertEqual(self.hub.asked(one_url(self.HOST, "push00000001")), 1)
        self.inc["status"] = "resolved"
        self.assertEqual(self.one(GITHUB), [
            'type=status_incident src=github id=push00000001 state=resolved impact=minor components="Actions" '
            '| Actions slow'])
        self.assertEqual(self.one(GITHUB), [])
        self.assertEqual(self.hub.asked(one_url(self.HOST, "push00000001")), 2, "not asked once resolved")

    def test_a_404_twice_is_a_resolution(self):
        self.assertEqual(self.one(GITHUB), [])
        self.assertEqual(states_of(self.one(GITHUB)), ["resolved"])

    def test_a_404_then_an_answer_starts_the_count_again(self):
        url = one_url(self.HOST, "push00000001")
        self.assertEqual(self.one(GITHUB), [], "a 404: one")
        self.hub.docs[url] = {"page": {}, "incident": self.inc}
        self.assertEqual(self.one(GITHUB), [], "answered, still open: the count starts again")
        del self.hub.docs[url]
        self.assertEqual(self.one(GITHUB), [], "a 404: one again, not two")
        self.assertEqual(states_of(self.one(GITHUB)), ["resolved"], "two in a row")

    def test_lookups_are_bounded_per_feed_per_cycle(self):
        for i in range(7):
            self.hub.sp_add(GITHUB_URL, "many%08d" % i, "Webhooks %d" % i, components=["Webhooks"])
        self.one(GITHUB)
        for i in range(7):
            self.hub.sp_remove(GITHUB_URL, "many%08d" % i)
        self.hub.calls = []
        self.one(GITHUB)
        self.assertEqual(self.hub.asked("/api/v2/incidents/"), sw.LOOKUPS_PER_FEED)

    def test_incident_io_pages_are_not_looked_up(self):
        cfg = {"providers": {"openai": {}}}
        self.one(cfg)
        recorded = self.hub.docs[OPENAI_URL]["incidents"]
        fresh = dict(copy.deepcopy(recorded[0]), id="01M8OPENOPENOPENOPENOPEN00", status="investigating",
                     resolved_at=None)
        recorded.insert(0, fresh)
        self.assertEqual(len(self.one(cfg)), 1)
        recorded.remove(fresh)
        self.hub.calls = []
        for _ in range(3):
            self.assertEqual(self.one(cfg), [])
        self.assertEqual(self.hub.asked("/api/v2/incidents/"), 0, "incident.io answers no such document")


# --------------------------------------------------------------------------
# hostile feeds
# --------------------------------------------------------------------------

class HostileText(Base):
    """Status text is written by whoever runs the page."""

    NASTY = ("Pwn\r\nerror: watchdog: forged type=status_incident src=github\x1b[2J\x1b]0;t\x07"
             "‮esrever​ \ud800 " + "A" * 400)

    def test_text_is_one_capped_line_with_nothing_a_terminal_acts_on(self):
        s = sw.text(self.NASTY)
        for bad in ("\n", "\r", " ", "\x1b", "\x07", "‮", "​", "\ud800"):
            self.assertNotIn(bad, s)
        self.assertLessEqual(len(s), sw.TITLE_CAP)
        self.assertTrue(s.startswith("Pwn error: watchdog: forged type=status_incident"), s)
        self.assertEqual((sw.text(None), sw.text(3), sw.text(["x"])), ("", "3", ""))

    def test_names_cannot_end_their_field_the_list_or_the_line(self):
        self.assertEqual(sw.names_field(['Act"ions\n|x', "Web;hooks ", "​", "Actions", "ACT'IONS /X"]),
                         '"Act\'ions /x; Web,hooks; Actions"')
        self.assertEqual(sw.names_field(["a", "b", "c", "d", "e", "f"]), '"a; b; c; d; +2"')
        self.assertEqual(sw.names_field([]), '""')
        long = sw.names_field(["x" * 500])
        self.assertLessEqual(len(long), 90)

    def test_ids_must_have_their_whole_format(self):
        self.assertEqual(sw.checked_id(" abc123def456 ", sw.SP_ID), "abc123def456")
        for bad in ("abc123\nerror: x", "abc 123456", "a" * 41, "abc12", None, True, ["abc123"]):
            self.assertIsNone(sw.checked_id(bad, sw.SP_ID), bad)
        self.assertEqual(sw.checked_id(1583, sw.SLACK_ID), "1583")
        self.assertIsNone(sw.checked_id("arn:aws:health:us-east-1::event/X Y", sw.AWS_ARN))

    def _a_hostile_statuspage_incident(self, name, url, recorded):
        cfg = {"providers": {name: {}}}
        self.one(cfg)
        self.hub.sp_add(url, "evil00000001", self.NASTY, components=['Act"ions\n|x', "Web;hooks "],
                        recorded=recorded)
        self.hub.sp_add(url, "evil\nerror: forged", "x", components=["Actions"], recorded=recorded)
        out = self.one(cfg)
        self.assertEqual(len(out), 1, out)
        line = out[0]
        self.assertTrue(line.startswith('type=status_incident src=%s id=evil00000001 state=new impact=minor '
                                        'components="Act\'ions /x; Web,hooks" | Pwn error: watchdog: forged '
                                        % name), line)
        for bad in ("\n", "\r", "\x1b", "‮", " ", "​"):
            self.assertNotIn(bad, line)
        self.assertEqual(line.count(" | "), 1)
        self.assertLessEqual(len(line.split(" | ", 1)[1]), sw.TITLE_CAP)
        self.assertTrue(any("%s: 1 row(s) not readable" % name in n for n in self.notes), self.notes)

    def test_a_hostile_incident_is_one_safe_line(self):
        self._a_hostile_statuspage_incident("github", GITHUB_URL, "github_incidents.json")

    def test_a_hostile_stripe_incident_is_one_safe_line_too(self):
        self._a_hostile_statuspage_incident("stripe", STRIPE_URL, "stripe_incidents.json")

    def test_a_hostile_rss_item_is_one_safe_line(self):
        cfg = {"providers": {"azure": {}}}
        self.one(cfg)
        self.hub.docs[sw.AZURE_URL] = (
            '<?xml version="1.0" encoding="utf-8"?><rss version="2.0"><channel><title>Azure Status</title>'
            '<item><guid isPermaLink="false">evil-item</guid><category>Virtual "Machines"&#x0A;|x</category>'
            '<title>Active - Down&#x0D;&#x0A;error: forged‮ type=x​</title><description>x</description>'
            '</item><item><guid>bad guid\nerror:</guid><title>skipped</title></item></channel></rss>')
        out = self.one(cfg)
        self.assertEqual(out, ['type=status_incident src=azure id=evil-item state=new impact=unknown '
                               'components="Virtual \'Machines\' /x" | Active - Down error: forged type=x'])

    def test_a_feed_that_is_not_well_formed_is_a_failure_not_a_line(self):
        cfg = {"providers": {"azure": {}}}
        self.one(cfg)
        self.hub.docs[sw.AZURE_URL] = ('<rss version="2.0"><channel><item><guid>x</guid>'
                                       '<title>a &#x1B;[2J escape is not XML</title></item></channel></rss>')
        self.assertEqual(self.one(cfg), [])
        self.assertIn("ParseError", self.backoff["azure"]["detail"])

    def test_markup_full_of_unclosed_angle_brackets_is_stripped_in_linear_time(self):
        hostile = "<" * 150000 + "x" + "<b" * 50000
        started = time.monotonic()
        stripped = sw.html_text(hostile)
        self.assertLess(time.monotonic() - started, 1.0, "with [^>]* this is seconds; at 8 MiB, hours")
        self.assertTrue(stripped.startswith("<" * 1000))

    def test_an_rss_description_is_cut_before_it_is_stripped(self):
        cfg = {"providers": {"azure": {"keywords": ["needle"]}, "datadog": {"keywords": ["needle"]}}}
        self.one(cfg)
        flood = "&lt;" * 500000                         # 500,000 unclosed "<" once the XML is read
        self.hub.docs[sw.AZURE_URL] = azure_feed("flooded", "Active - Something", description=flood + " needle")
        self.hub.docs[DD_US1_URL] = self.hub.docs[DD_US1_URL].replace("<item>", dd_item(
            "0b1e7f00-0000-4000-8000-0000000000dd", "Something", "Investigating", body=flood + " needle")
            + "<item>", 1)
        started = time.monotonic()
        self.assertEqual(self.one(cfg), [], "the needle is past DESCRIPTION_CAP in both, so it is never read")
        self.assertLess(time.monotonic() - started, 5.0)
        self.assertEqual(self.backoff, {}, "both feeds read")
        self.hub.docs[sw.AZURE_URL] = azure_feed("near", "Active - Else", description="needle " + flood)
        self.assertEqual(ids_of(self.one(cfg)), ["near.20261202T1800Z"], "within the cap it is read")

    def _flood_both(self, cfg, description, title="Something"):
        """Seed ``cfg`` (Azure and Datadog), then give each one item with this description (XML-escaped
        markup): the lines told."""
        self.one(cfg)
        self.hub.docs[sw.AZURE_URL] = azure_feed("described", "Active - " + title, description=description)
        self.hub.docs[DD_US1_URL] = self.hub.docs[DD_US1_URL].replace("<item>", dd_item(
            "0b1e7f00-0000-4000-8000-0000000000ef", title, "Investigating", body=description) + "<item>", 1)
        return self.one(cfg)

    def test_markup_counts_toward_the_cap(self):
        """The raw description is cut before it is stripped: 1,000 bold x's are 8,000 characters of
        markup and 3,000 of text, so a word after them is past the cap. Stripped first, it would not be."""
        cfg = {"providers": {"azure": {"keywords": ["needle"]}, "datadog": {"keywords": ["needle"]}}}
        self.assertEqual(self._flood_both(cfg, "&lt;b&gt;x&lt;/b&gt;" * 1000 + " needle"), [])
        self.setUp()
        self.assertEqual(len(self._flood_both(cfg, "&lt;b&gt;x&lt;/b&gt;" * 300 + " needle")), 2,
                         "2,400 characters of markup: within the cap, read")

    def test_a_long_numeric_reference_drops_nothing(self):
        started = time.monotonic()
        self.assertEqual(sw.html_text("&#" + "1" * 1000000 + ";needle").strip(), "needle")
        self.assertEqual(sw.html_text("a&#x" + "f" * 100000 + ";b").replace(" ", ""), "ab")
        self.assertLess(time.monotonic() - started, 1.0, "int() over a million digits is not run")
        self.assertEqual(sw.html_text("&#65;&#x42;&#128512;&#0000067;&amp;"), "AB\U0001f600C&",
                         "a real reference, up to 7 digits, still reads")
        self.assertEqual(sw.html_text("&#12345678;"), " ", "8 significant digits is no code point's")
        self.assertEqual(sw.html_text("&#x123456789;"), " ")
        cfg = {"providers": {"azure": {"keywords": ["Central US"]}, "datadog": {"keywords": ["Central US"]}}}
        out = self._flood_both(cfg, "&amp;#" + "9" * 5000 + ";", title="Outage in Central US")
        self.assertEqual(len(out), 2, "an item whose description is one huge reference is still read: %r" % out)

    def test_zero_padding_is_not_a_long_reference(self):
        self.assertEqual(sw.html_text("&#0000000065;"), "A", "a zero-padded A")
        self.assertEqual(sw.html_text("&#x0000000041;&#X00042;"), "AB")
        self.assertEqual(sw.html_text("&#00000068;"), "D")
        started = time.monotonic()
        self.assertEqual(sw.html_text("&#" + "0" * 100000 + "66;"), "B",
                         "3.14's int() limit counts leading zeros: the padding goes before it is read")
        self.assertLess(time.monotonic() - started, 1.0)
        self.assertEqual(sw.html_text("&#0;").strip("�"), "", "all zeros is still a reference")
        self.assertEqual(sw.html_text("&#x0000;"), "�", "in hex too: one zero is kept")
        self.assertEqual(sw.html_text("&#x00;&#X0;"), "��")

    def test_zero_padding_never_changes_how_a_reference_reads(self):
        """However many zeros pad it, a reference reads as it does unpadded. The cases that tell:
        seven significant digits (one under the long-reference bar) whose first is a hex LETTER, so a
        zero left in front would make eight; and an upper-case X."""
        for bare in ("&#65;", "&#x41;", "&#X41;", "&#xA;", "&#xF000000;", "&#XF000000;", "&#xA12345;",
                     "&#xFFFFFFF;", "&#1000000;", "&#9999999;"):
            for zeros in (1, 2, 7, 8, 100):
                padded = re.sub(r"^&#([xX]?)", lambda m: "&#" + m.group(1) + "0" * zeros, bare)
                with self.subTest(padded=padded):
                    self.assertEqual(sw.html_text(padded), sw.html_text(bare))
        self.assertEqual(sw.html_text("&#x0F000000;"), "�", "seven digits: a reference, out of range")
        self.assertEqual(sw.html_text("&#xF0000000;"), " ", "eight: a long reference")

    def test_a_tag_the_cap_splits_leaves_no_attribute_text(self):
        cfg = {"providers": {"azure": {"keywords": ["needle"]}, "datadog": {"keywords": ["needle"]}}}
        split = "y " * 1900 + "&lt;a title='needle " + "z" * 1000 + "'&gt;link&lt;/a&gt;"
        self.assertEqual(self._flood_both(cfg, split), [], "the tag the cut splits is dropped, attribute and all")
        long = "x" * (sw.DESCRIPTION_CAP - 15) + "<i>c</i><a title='needle"
        self.assertEqual(sw.cut_markup(long), "x" * (sw.DESCRIPTION_CAP - 15) + "<i>c</i>")

    def test_only_a_tag_shaped_tail_is_dropped(self):
        """An unclosed tag at the end ('<' then a letter, '/', '!' or '?') is dropped, whether the cap
        cut it or the feed sent it so. A bare '<' is text, kept even when the cap cuts after it."""
        cap = sw.DESCRIPTION_CAP
        bare = "Latency < 5 ms in Central US " + "z" * 8000
        self.assertEqual(sw.cut_markup(bare), bare[:cap], "a bare '<' before the cut: kept, and what follows")
        self.assertEqual(sw.cut_markup("x" * (cap - 5) + "a < b" + "y" * 10), "x" * (cap - 5) + "a < b",
                         "'a < b' at the cut")
        for tail in ("<a title='Central US", "</a", "<!-- Central US", "<?xml Central US"):
            with self.subTest(tail=tail):
                self.assertEqual(sw.cut_markup("Errors " + tail), "Errors ", "a tag the feed left unclosed")
        cfg = {"providers": {"azure": {"keywords": ["Central US"]}, "datadog": {"keywords": ["Central US"]}}}
        self.assertEqual(len(self._flood_both(cfg, "Latency &lt; 5 ms in Central US" + " z" * 4000)), 2,
                         "the region after a bare '<' is read though the cap cuts the text after it")
        self.setUp()
        azure = {"providers": {"azure": {"keywords": ["Central US"]}}}
        self.one(azure)
        self.hub.docs[sw.AZURE_URL] = azure_feed("truncated", "Active - Errors",
                                                 description="Errors &lt;a href='x' title='Central US")
        self.assertEqual(self.one(azure), [], "an attribute of a tag Azure left unclosed is not read as words")

    def test_text_that_is_not_cut_keeps_an_unescaped_angle_bracket_and_what_follows(self):
        self.assertEqual(sw.cut_markup("Latency < 5 ms in Central US"), "Latency < 5 ms in Central US")
        self.assertEqual(sw.cut_markup("x" * sw.DESCRIPTION_CAP), "x" * sw.DESCRIPTION_CAP, "at the cap: not cut")
        cfg = {"providers": {"azure": {"keywords": ["Central US"]}, "datadog": {"keywords": ["Central US"]}}}
        self.assertEqual(len(self._flood_both(cfg, "Latency &lt; 5 ms in Central US")), 2,
                         "the region after a bare '<' is still read")

    def test_a_feed_with_a_dtd_is_refused(self):
        bomb = ('<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;">]>'
                '<rss version="2.0"><channel><item><guid>x</guid><title>&lol2;</title></item></channel></rss>')
        with self.assertRaises(ValueError):
            sw.parse_xml(bomb)
        cfg = {"providers": {"azure": {}}}
        self.hub.docs[sw.AZURE_URL] = bomb
        self.one(cfg)
        self.assertIn("DTD", self.backoff["azure"]["detail"])


# --------------------------------------------------------------------------
# fetching
# --------------------------------------------------------------------------

class _Resp(object):
    """A response that serves ``body`` (or ``endless`` bytes) a chunk at a time through ``read1``; an
    unbounded ``read()`` is a test failure, since a body that never ends would hang it."""

    def __init__(self, body=b"", headers=None, endless=False, tick=None):
        self.body, self.headers, self.endless, self.tick = body, headers or {}, endless, tick
        self.pos = self.served = 0

    def read1(self, n):
        if self.tick:
            self.tick()
        chunk = (b"x" * n) if self.endless else self.body[self.pos:self.pos + n]
        self.pos += len(chunk)
        self.served += len(chunk)
        return chunk

    def read(self, n=-1):
        if n is None or n < 0:
            raise AssertionError("an unbounded read")
        return self.read1(n)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class Fetching(unittest.TestCase):

    def _get(self, resp):
        seen = []

        def opener(req, timeout=None):
            seen.append((req, timeout))
            return resp
        with mock.patch.object(sw._OPENER, "open", opener):
            return sw.http_get("https://www.githubstatus.com/api/v2/incidents.json"), seen

    def test_the_request_names_itself_asks_for_no_compression_and_times_out(self):
        (body, ctype), seen = self._get(_Resp(b"{}", {"Content-Type": "application/json"}))
        (req, timeout), = seen
        self.assertEqual(req.get_header("User-agent"), "watchtower-status/1")
        self.assertEqual(req.get_header("Accept-encoding"), "identity")
        self.assertEqual(timeout, sw.HTTP_TIMEOUT_SECS)
        self.assertEqual((body, ctype), (b"{}", "application/json"))

    def test_a_compressed_answer_is_refused(self):
        with self.assertRaises(ValueError):
            self._get(_Resp(b"\x1f\x8b...", {"Content-Encoding": "gzip"}))

    def test_an_oversized_answer_is_refused_without_reading_it_all(self):
        with mock.patch.object(sw, "HTTP_MAX_BYTES", 10):
            with self.assertRaises(ValueError):
                self._get(_Resp(b"x" * 11))
            self.assertEqual(self._get(_Resp(b"x" * 10))[0][0], b"x" * 10)
        endless = _Resp(endless=True)
        with mock.patch.object(sw, "HTTP_MAX_BYTES", 200000):
            with self.assertRaises(ValueError):
                self._get(endless)
        self.assertLessEqual(endless.served, 200000 + sw.READ_CHUNK, "stopped at the cap")

    def test_a_server_that_drips_is_cut_off_at_the_deadline(self):
        clock = {"t": 0.0}

        def tick():
            clock["t"] += 11

        drip = _Resp(b"x" * 1000, tick=tick)
        drip.read1 = (lambda real: lambda n: real(1))(drip.read1)    # one byte a read, 11 s apart
        with mock.patch.object(sw, "_monotonic", lambda: clock["t"]):
            with self.assertRaises(TimeoutError) as cut:
                self._get(drip)
        self.assertLessEqual(drip.served, 3)
        self.assertEqual(sw.describe(cut.exception), "timed out: no whole answer in 30 s")

    def test_tls_is_verified_and_a_redirect_must_stay_on_https(self):
        self.assertEqual(sw.TLS.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(sw.TLS.check_hostname)
        https = [h for h in sw._OPENER.handlers if isinstance(h, urllib.request.HTTPSHandler)]
        self.assertEqual(len(https), 1)
        self.assertIs(https[0]._context, sw.TLS)
        req = urllib.request.Request("https://status.anthropic.com/api/v2/incidents.json")
        handler = sw._HttpsOnlyRedirect()

        class Fp(object):
            closed = False

            def close(self):
                self.closed = True
        fp = Fp()
        with self.assertRaises(ValueError) as refused:
            handler.redirect_request(req, fp, 301, "Moved", {}, "http://status.claude.com/api/v2/incidents.json")
        self.assertEqual(sw.describe(refused.exception), "ValueError: HTTP 301 redirect away from https refused")
        self.assertTrue(fp.closed)
        follow = handler.redirect_request(req, Fp(), 301, "Moved", {},
                                          "https://status.claude.com/api/v2/incidents.json")
        self.assertEqual(follow.full_url, "https://status.claude.com/api/v2/incidents.json")

    def test_every_feed_is_https_and_its_host_is_a_constant(self):
        for name in sw.PROVIDERS:
            pr = sw.provider_rules(name, {}, [])
            if name == "atlassian":
                pr.pages = sorted(sw.ATLASSIAN_PAGES)
            if name == "datadog":
                pr.sites = sorted(sw.DATADOG_SITES)
            for feed in sw.feeds_for(pr, True):
                self.assertTrue(feed.url.startswith("https://"), feed.url)
                self.assertNotIn("/scheduled-maintenances.json", feed.url)
        self.assertEqual(len(sw.PROVIDERS), 16)

    def test_aws_utf16_is_decoded_by_its_bom_or_charset(self):
        raw = fixture_bytes("aws_currentevents.json")
        self.assertEqual(raw[:2], codecs.BOM_UTF16_BE, "as AWS served it on 2026-12-02")
        events = json.loads(sw.decode_body(raw, "application/json;charset=utf-16"))
        self.assertEqual(events[0]["region_name"], "UAE")
        text = json.dumps(events)
        for body, ctype in ((codecs.BOM_UTF16_LE + text.encode("utf-16-le"), ""),
                            (text.encode("utf-16-be"), "application/json;charset=utf-16"),
                            (text.encode("utf-16-le"), "application/json; charset=UTF-16LE"),
                            (codecs.BOM_UTF8 + text.encode("utf-8"), "application/json;charset=utf-16"),
                            (text.encode("utf-8"), "")):
            with self.subTest(ctype=ctype, head=body[:2]):
                self.assertEqual(json.loads(sw.decode_body(body, ctype)), events)
        with self.assertRaises(ValueError):
            sw.decode_body(b"{}", "application/json; charset=klingon")

    def test_the_recorded_aws_event_reads_as_one_open_regional_event(self):
        feed = sw.feeds_for(sw.provider_rules("aws", {}, []), False)[0]
        events = json.loads(sw.decode_body(fixture_bytes("aws_currentevents.json"), ""))
        (item,), bad = sw.read_aws(events, feed, T0)
        self.assertEqual(bad, 0)
        self.assertTrue(item.open)
        self.assertEqual(item.impact, "critical")
        self.assertEqual(item.regions, ["me-central-1"])
        self.assertEqual([p.display for p in item.parts], [
            "me-central-1/multipleservices", "me-central-1/cloudwatchsynthetics", "me-central-1/ec2",
            "me-central-1/lambda", "me-central-1/rds", "me-central-1/s3"])

    def test_a_failure_is_described_without_its_url(self):
        url = "https://www.githubstatus.com/api/v2/incidents.json?token=secret"
        for e in (http_error(url, 503), urllib.error.URLError("refused " + "x" * 300),
                  ValueError("bad")):
            self.assertNotIn("githubstatus", sw.describe(e))
            if isinstance(e, urllib.error.HTTPError):
                e.close()


# --------------------------------------------------------------------------
# config
# --------------------------------------------------------------------------

class ConfigValidation(unittest.TestCase):

    def test_a_string_where_a_list_is_expected_is_one_name(self):
        rules, problems = sw.rules_of({"providers": {"github": {"components": "Actions"},
                                                     "atlassian": {"page": "confluence"},
                                                     "aws": {"regions": "us-east-1", "services": "ec2"}}})
        self.assertEqual(problems, [])
        by = dict((p.name, p) for p in rules.providers)
        self.assertEqual(by["github"].components, ["actions"])
        self.assertEqual(by["atlassian"].pages, ["confluence"])
        self.assertEqual((by["aws"].regions, by["aws"].services), (["us-east-1"], ["ec2"]))

    def test_bad_values_are_named_and_the_rest_still_works(self):
        rules, problems = sw.rules_of({
            "providers": {"github": {"components": ["Actions", "", 5, "ACTIONS"]}, "eset": {"region": ["eu"]},
                          "bogus": {}, "slack": [], "zoom": {"components": 7}, "datadog": {"site": ["mars", "eu1"]},
                          "atlassian": {"page": ["jira", "jira-software"]}, "_comment": "fine"},
            "min_impact": "apocalyptic", "maintenance": "yes", "provider": {}})
        self.assertEqual([p.name for p in rules.providers], ["atlassian", "datadog", "github"])
        by = dict((p.name, p) for p in rules.providers)
        self.assertEqual(by["github"].components, ["actions"], "a duplicate is one")
        self.assertEqual(by["datadog"].sites, ["eu"])
        self.assertEqual(by["atlassian"].pages, ["jira-software"])
        self.assertEqual((rules.min_rank, rules.maintenance), (sw.IMPACT_RANK["minor"], False))
        joined = "\n".join(problems)
        for needle in ("key 'provider' ignored", "provider 'bogus' ignored: not one of", "provider slack ignored: "
                       "its filter [] is not an object", "provider zoom: components ignored: 7 is not a list",
                       "provider zoom ignored: components has no usable entry",
                       "provider eset ignored: key 'region' is not one of components, keywords",
                       "github: components entry '' ignored", "github: components entry 5 ignored",
                       "site 'mars' ignored", "page 'jira' ignored", "min_impact 'apocalyptic'",
                       "maintenance 'yes'"):
            self.assertIn(needle, joined)
        self.assertEqual(len(problems), 12, problems)

    def test_a_misspelled_filter_key_skips_the_provider_rather_than_widen_it(self):
        for spec in ({"component": ["Actions"]}, {"components": ["Actions"], "keyword": ["x"]},
                     {"regions": ["us-east-1"]}):
            with self.subTest(spec=spec):
                rules, problems = sw.rules_of({"providers": {"github": spec}})
                self.assertIsNone(rules)
                self.assertIn("provider github ignored: key", problems[0])
                self.assertIn("nothing to poll", problems[-1])
        rules, _ = sw.rules_of({"providers": {"github": {"_note": "a comment is not a filter"}}})
        self.assertIsNotNone(rules)

    def test_a_filter_with_no_usable_entry_skips_the_provider_rather_than_widen_it(self):
        for spec in ({"components": []}, {"components": [""]}, {"keywords": {"a": 1}}, {"site": "mars"},
                     {"page": []}):
            with self.subTest(spec=spec):
                name = "datadog" if "site" in spec else ("atlassian" if "page" in spec else "slack")
                rules, problems = sw.rules_of({"providers": {name: spec}})
                self.assertIsNone(rules)
                self.assertTrue(any("ignored" in p for p in problems), problems)

    def test_nothing_to_watch_is_none_and_a_block_with_nothing_valid_says_so(self):
        for cfg in (None, "x", {}, {"providers": {}}, {"providers": []}, {"providers": {"_c": {}}},
                    {"providers": {"bogus": {}}}):
            rules, problems = sw.rules_of(cfg)
            self.assertIsNone(rules, cfg)
            self.assertEqual(any("nothing to poll" in p for p in problems), isinstance(cfg, dict), cfg)

    def test_the_documented_example_validates_cleanly(self):
        with open(os.path.join(os.path.dirname(HERE), "config.example.json")) as fh:
            example = json.load(fh)
        blocks = [p["status"] for p in example["profiles"].values() if "status" in p]
        self.assertEqual(len(blocks), 1, "the example documents one status block")
        rules, problems = sw.rules_of(blocks[0])
        self.assertEqual(problems, [])
        self.assertEqual(sorted(p.name for p in rules.providers), ["cloudflare", "gcp", "openai", "slack"])
        self.assertEqual(blocks[0]["providers"], EXAMPLE["providers"], "the example the tests document")
        rules, problems = sw.rules_of(EXAMPLE)
        self.assertEqual(problems, [])


# --------------------------------------------------------------------------
# the loop
# --------------------------------------------------------------------------

class TheLoop(unittest.TestCase):
    """``main()``: five-minute cycles, a heartbeat between them, promotion, config problems told, the
    build marker, a state file that cannot be read, and a block that goes away."""

    def setUp(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        self.tmp = tmp
        self.lines, self.notes = {}, []
        for patch in (mock.patch.object(sw, "STATE_DIR", os.path.join(tmp, "state")),
                      mock.patch.object(sw, "LOG_DIR", os.path.join(tmp, "logs")),
                      mock.patch.object(sw, "emit", lambda p, line: self.lines.setdefault(p, []).append(line)),
                      mock.patch.object(sw, "note", self.notes.append),
                      mock.patch.object(sw, "jitter", lambda: 0)):
            patch.start()
            self.addCleanup(patch.stop)
        self.config_path = os.path.join(tmp, "config.json")

    def write_config(self, config):
        with open(self.config_path, "w") as fh:
            json.dump(config, fh)

    def _run(self, config, poll, ticks, on_sleep=None):
        self.write_config(config)
        clock = {"t": 2000000000.0, "sleeps": 0}
        self.clock = clock

        class FakeTime(object):
            @staticmethod
            def time():
                return clock["t"]

            @staticmethod
            def monotonic():
                return clock["t"]

            @staticmethod
            def sleep(secs):
                clock["sleeps"] += 1
                if clock["sleeps"] > ticks:
                    raise KeyboardInterrupt
                clock["t"] += secs
                if on_sleep:
                    on_sleep(clock["sleeps"])

        with mock.patch.object(sw, "CONFIG_PATH", self.config_path), mock.patch.object(sw, "time", FakeTime), \
                mock.patch.object(sw, "poll_profile", poll):
            with self.assertRaises(KeyboardInterrupt):
                sw.main()

    def test_the_delay_is_five_minutes_and_the_jitter_at_most_thirty_seconds(self):
        self.assertEqual(sw.next_delay(), 300)
        with mock.patch.object(sw, "jitter", lambda: sw.JITTER_SECS):
            self.assertEqual(sw.next_delay(), 330)

    def test_a_healthy_daemon_reads_every_five_minutes(self):
        polled = []

        def fine(profile, cfg, state, feeds=None, now=None):
            polled.append(self.clock["t"])
            state["since"] = sw.iso(datetime.fromtimestamp(self.clock["t"], timezone.utc))
            sw.save_state(profile, state)
        self._run({"profiles": {"acme": {"status": EXAMPLE}}}, fine, ticks=10)
        self.assertEqual([t - polled[0] for t in polled], [0, 300, 600])

    def test_three_failed_cycles_are_one_error(self):
        polled = []

        def boom(profile, cfg, state, feeds=None, now=None):
            polled.append(profile)
            raise RuntimeError("the parser fell over")
        self._run({"profiles": {"acme": {"status": EXAMPLE}, "initech": {}}}, boom, ticks=20)
        self.assertEqual(polled, ["acme"] * 5, "every five minutes; never the profile with no block")
        errors = [l for l in self.lines.get("acme", []) if l.startswith("error:")]
        self.assertEqual(errors, ["error: status polling failing repeatedly — last: "
                                  "cycle failed for acme: the parser fell over"])
        self.assertFalse(os.path.exists(sw.state_path("initech")))

    def test_config_problems_reach_the_profile_log_once_per_start(self):
        config = {"profiles": {
            "acme": {"status": {"providers": {"githb": {}, "slack": {"component": ["Calls"]}, "github": {}}}},
            "initech": {"status": {"providers": {"bogus": {}}}},
            "globex": {"github": {"repos": []}}}}
        self._run(config, lambda *a, **k: None, ticks=6)
        acme = self.lines.get("acme", [])
        self.assertEqual(len(acme), 2, acme)
        self.assertTrue(acme[0].startswith("error: status: provider 'githb' ignored: not one of "), acme[0])
        self.assertTrue(acme[1].startswith("error: status: provider slack ignored: key 'component' is not one of"),
                        acme[1])
        self.assertEqual(self.lines.get("initech"), [
            self.lines["initech"][0], "error: status: nothing to poll: no valid provider in the block, so this "
                                      "profile is not watched"])
        self.assertTrue(self.lines["initech"][0].startswith("error: status: provider 'bogus' ignored"))
        self.assertNotIn("globex", self.lines, "no status block, nothing to say")
        self.assertFalse(os.path.exists(sw.state_path("initech")))

    def test_a_start_writes_the_build_marker_before_the_first_cycle(self):
        os.makedirs(os.path.join(self.tmp, "state"))
        recent = sw.iso(datetime.fromtimestamp(2000000000 - 60, timezone.utc))
        with open(sw.state_path("acme"), "w") as fh:
            json.dump({"since": recent, "slices": {"github": recent}, "seen": ["github:abc123def456:new"],
                       "seen_v": 2, "told": {}, "missing": {}, "degraded": {},
                       "build": {"src": "0ld0ld0ld0ld", "head": "deadbee"}}, fh)
        polled = []
        self._run({"profiles": {"acme": {"status": EXAMPLE}}},
                  lambda *a, **k: polled.append(a[0]), ticks=2)
        self.assertEqual(polled, [], "the last cycle was a minute ago: the next is not due yet")
        with open(sw.state_path("acme")) as fh:
            saved = json.load(fh)
        self.assertEqual(saved["build"], sw.BUILD)
        self.assertEqual((saved["since"], saved["seen"], saved["slices"]),
                         (recent, ["github:abc123def456:new"], {"github": recent}), "nothing else changed")

    def test_a_corrupt_state_file_is_moved_aside_and_told(self):
        os.makedirs(os.path.join(self.tmp, "state"))
        with open(sw.state_path("acme"), "w") as fh:
            fh.write('{"since": ')
        self._run({"profiles": {"acme": {"status": EXAMPLE}}}, lambda *a, **k: None, ticks=1)
        self.assertEqual(len(glob.glob(sw.state_path("acme") + ".corrupt-*")), 1)
        errors = self.lines.get("acme", [])
        self.assertEqual(len(errors), 1)
        self.assertTrue(errors[0].startswith("error: status: the state file was not a JSON object"), errors[0])
        with open(sw.state_path("acme")) as fh:
            self.assertEqual(json.load(fh)["build"], sw.BUILD, "a fresh file in its place")

    def test_a_state_file_that_cannot_be_read_is_kept_and_tried_again(self):
        events, real_load = [], sw.load_state
        fails = {"left": 2}

        def flaky(profile):
            if fails["left"]:
                fails["left"] -= 1
                events.append("load failed")
                raise PermissionError(13, "Permission denied")
            events.append("loaded")
            return real_load(profile)

        def saving(profile, state, real=sw.save_state):
            events.append("saved")
            real(profile, state)
        with mock.patch.object(sw, "load_state", flaky), mock.patch.object(sw, "save_state", saving):
            self._run({"profiles": {"acme": {"status": EXAMPLE}}},
                      lambda *a, **k: events.append("polled"), ticks=4)
        self.assertEqual(events[:5], ["load failed", "load failed", "loaded", "saved", "polled"])
        self.assertTrue(any("kept as it is, trying again next tick" in n for n in self.notes))

    def test_a_block_that_goes_away_is_parked_and_back_it_resumes(self):
        polled = []

        def seed(profile, cfg, state, feeds=None, now=None):
            polled.append(self.clock["t"])
            state["slices"]["github"] = state["slices"].get("github") or "2033-05-18T03:33:20Z"
            state["since"] = sw.iso(datetime.fromtimestamp(self.clock["t"], timezone.utc))
            sw.save_state(profile, state)

        with_block = {"profiles": {"acme": {"status": GITHUB}}}

        def edit(tick):
            if tick == 2:
                self.write_config({"profiles": {"acme": {}}})
            if tick == 4:
                with open(sw.state_path("acme")) as fh:
                    self.parked = json.load(fh)
                self.write_config(with_block)
        self._run(with_block, seed, ticks=12, on_sleep=edit)
        self.assertIn("github", self.parked["dropped"], "marked out of the config when the block went")
        self.assertGreaterEqual(len(polled), 2, "polled again once the block was back")

    def test_the_heartbeat_touches_the_file_and_leaves_its_content(self):
        state = sw.fresh_state()
        sw.heartbeat("acme", state)
        path = sw.state_path("acme")
        with open(path) as fh:
            body = fh.read()
        os.utime(path, (1000000000, 1000000000))
        state["since"] = "changed in memory"
        sw.heartbeat("acme", state)
        self.assertGreater(os.path.getmtime(path), 1000000000)
        with open(path) as fh:
            self.assertEqual(fh.read(), body)

    def test_the_first_cycle_after_a_start_waits_for_five_minutes_since_the_last(self):
        start = T0.timestamp()
        states = {"a": {"since": sw.iso(T0)}, "b": {"since": sw.iso(T0 + CYCLE)}}
        self.assertEqual(sw.first_due(states, ["a", "b"], start + 60), start + 300)
        states["c"] = {"since": None}
        self.assertEqual(sw.first_due(states, ["a", "c"], start + 60), start + 60)


# --------------------------------------------------------------------------
# the watchdog
# --------------------------------------------------------------------------

class WatchdogKnowsTheSource(unittest.TestCase):

    def setUp(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        patch = mock.patch.object(watchdog_wake, "STATE_ROOT", tmp)
        patch.start()
        self.addCleanup(patch.stop)

    def classify(self, block):
        return watchdog_wake.classify("acme", "status", {"status": block}, None, 600, 0)[0]

    def test_the_source_is_watched_and_in_the_fleet(self):
        self.assertIn("status", watchdog_wake.SOURCES)
        self.assertIn("status", watchdog_wake.FLEET)
        self.assertEqual(self.classify(EXAMPLE), "missing", "configured, and no state file yet")

    def test_the_watchdog_and_the_daemon_agree_on_what_is_configured(self):
        blocks = (None, {}, "x", {"providers": {}}, {"providers": {"bogus": {}}}, {"min_impact": "major"},
                  {"providers": {"github": {"components": 7}}}, {"providers": {"slack": []}},
                  {"providers": {"slack": {}}}, {"providers": {"bogus": {}, "aws": {"regions": "us-east-1"}}},
                  {"providers": {"datadog": {"site": "mars"}}}, {"providers": {"slack": {"component": "x"}}},
                  EXAMPLE)
        for block in blocks:
            with self.subTest(block=block):
                polled = sw.rules_of(block)[0] is not None
                self.assertEqual(self.classify(block) != "unconfigured", polled)

    def test_if_the_daemon_cannot_be_imported_a_block_with_providers_is_watched(self):
        with mock.patch.dict(sys.modules, {"status_wake": None}):
            self.assertEqual(self.classify({"providers": {"bogus": {}}}), "missing")
            self.assertEqual(self.classify({"providers": {}}), "unconfigured")

    def test_the_other_sources_are_unchanged(self):
        self.assertEqual(watchdog_wake.classify("acme", "stalled", {"stalled": {"days": 3}}, None, 600, 0)[0],
                         "missing")
        self.assertEqual(watchdog_wake.classify("acme", "advisories", {"advisories": {"vendors": ["x"]}},
                                                None, 600, 0)[0], "missing")


if __name__ == "__main__":
    unittest.main()
