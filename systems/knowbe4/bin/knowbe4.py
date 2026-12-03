#!/usr/bin/env python3
"""Read-only KnowBe4 security-awareness training monitor (Reporting API, stdlib only).

  knowbe4.py probe                     one GET /v1/account; prints a one-line summary
  knowbe4.py pull --out <dir>          campaigns + enrollments -> <dir>/<UTC date>/*.json
  knowbe4.py summary <pull dir> [--names]
                                       per-campaign counts and past-due modules, as JSON

Only GET requests, only https://<region>.api.knowbe4.com. The key comes from a mode-0600
JSON file {"api_key": "...", "region": "us"} at $KNOWBE4_CRED, else
~/.config/knowbe4-monitor/<seat directory name>.json, and is never printed.
Exit codes: 0 ok, 1 API or network error, 2 usage or credential problem.
Run it as `python3 -I knowbe4.py ...`.
"""
import argparse
import json
import os
import stat
import sys
import time
import urllib.error
import urllib.request
from collections import Counter
from datetime import date, datetime, timedelta, timezone

SEAT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REGIONS = ("us", "eu", "ca", "uk", "de")
UA = "watchtower-knowbe4/1 (read-only)"
PER_PAGE = 500
MAX_PAGES = 200
PAGE_PAUSE = 0.3
MAX_ATTEMPTS = 5
MAX_BACKOFF = 30
STATUSES = ("Passed", "Past Due", "In Progress", "Not Started")


class UsageError(Exception):
    """Bad arguments or credential file: exit 2."""


class ApiError(Exception):
    """API or network failure: exit 1. Carries the path and status, never the key."""


def cred_path():
    """KNOWBE4_CRED if set, else ~/.config/knowbe4-monitor/<basename of SEAT>.json."""
    env = os.environ.get("KNOWBE4_CRED")
    if env:
        return os.path.abspath(os.path.expanduser(env))
    return os.path.join(os.path.expanduser("~/.config/knowbe4-monitor"),
                        os.path.basename(SEAT) + ".json")


def load_cred():
    path = cred_path()
    try:
        st = os.stat(path)
    except OSError:
        raise UsageError("credential file not found: %s" % path)
    if st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise UsageError("credential file %s is group- or world-accessible; run chmod 600 on it"
                         % path)
    try:
        with open(path) as f:
            cred = json.load(f)
    except (OSError, ValueError):
        raise UsageError("credential file %s is not readable JSON" % path)
    if not isinstance(cred, dict):
        raise UsageError("credential file %s must hold a JSON object" % path)
    key, region = cred.get("api_key"), cred.get("region")
    if not isinstance(key, str) or not key.strip():
        raise UsageError("credential file %s has no api_key" % path)
    if region not in REGIONS:
        raise UsageError("credential file %s: region must be one of %s" % (path, ", ".join(REGIONS)))
    return {"api_key": key.strip(), "region": region}


def get_json(path, cred, params=None):
    """One GET against the Reporting API; retries HTTP 429 with backoff."""
    url = "https://%s.api.knowbe4.com%s" % (cred["region"], path)
    if params:
        url += "?" + "&".join("%s=%s" % kv for kv in params.items())
    for attempt in range(MAX_ATTEMPTS):
        req = urllib.request.Request(url, method="GET", headers={
            "Authorization": "Bearer " + cred["api_key"],
            "Accept": "application/json", "User-Agent": UA})
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            status = e.code
            retry_after = e.headers.get("Retry-After") if getattr(e, "headers", None) else None
            e.close()
            if status == 429 and attempt < MAX_ATTEMPTS - 1:
                try:
                    wait = min(float(retry_after), MAX_BACKOFF)
                except (TypeError, ValueError):
                    wait = min(2 ** attempt, MAX_BACKOFF)
                time.sleep(wait)
                continue
            raise ApiError("GET %s failed: HTTP %d" % (path, status))
        except urllib.error.URLError:
            raise ApiError("GET %s failed: network error" % path)
        except (ValueError, OSError):
            raise ApiError("GET %s failed: unreadable response" % path)
    raise ApiError("GET %s failed: HTTP 429" % path)


def fetch_all(path, cred):
    """Page until an EMPTY page (a short page proves nothing: campaigns return 10 a page
    whatever per_page says), capped at MAX_PAGES."""
    rows = []
    for page in range(1, MAX_PAGES + 1):
        batch = get_json(path, cred, {"page": page, "per_page": PER_PAGE})
        if not isinstance(batch, list):
            raise ApiError("GET %s failed: unexpected response shape" % path)
        if not batch:
            return rows
        rows.extend(batch)
        time.sleep(PAGE_PAUSE)
    print("warning: %s stopped at the %d-page cap" % (path, MAX_PAGES), file=sys.stderr)
    return rows


def cmd_probe(args):
    acct = get_json("/v1/account", load_cred())
    if not isinstance(acct, dict):
        raise ApiError("GET /v1/account failed: unexpected response shape")
    print("ok: account=%s plan=%s seats=%s risk_score=%s" % (
        acct.get("name"), acct.get("subscription_level"),
        acct.get("number_of_seats"), acct.get("current_risk_score")))
    return 0


def write_private(path, obj):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(obj, f, indent=1)
    os.chmod(path, 0o600)


def cmd_pull(args):
    cred = load_cred()
    campaigns = fetch_all("/v1/training/campaigns", cred)
    enrollments = fetch_all("/v1/training/enrollments", cred)
    day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    out = os.path.join(os.path.abspath(os.path.expanduser(args.out)), day)
    os.makedirs(out, mode=0o700, exist_ok=True)
    os.chmod(out, 0o700)
    write_private(os.path.join(out, "campaigns.json"), campaigns)
    write_private(os.path.join(out, "enrollments.json"), enrollments)
    hist = Counter(e.get("status") or "unknown" for e in enrollments)
    print("campaigns: %d" % len(campaigns))
    print("enrollments: %d" % len(enrollments))
    print("statuses: " + ", ".join("%s=%d" % kv for kv in sorted(hist.items())))
    print("saved: %s" % out)
    return 0


def day_of(value):
    """The date part of a KnowBe4 timestamp, or None."""
    try:
        return date.fromisoformat(str(value)[:10])
    except ValueError:
        return None


def person(e):
    u = e.get("user") or {}
    return u.get("email") or str(u.get("id")), u


def label(u):
    name = ("%s %s" % (u.get("first_name", ""), u.get("last_name", ""))).strip()
    return "%s <%s>" % (name, u.get("email")) if u.get("email") else name


def load_pull(d):
    rows = []
    for name in ("campaigns.json", "enrollments.json"):
        try:
            with open(os.path.join(d, name)) as f:
                rows.append(json.load(f))
        except (OSError, ValueError):
            raise UsageError("%s is missing or unreadable in %s" % (name, d))
    return rows


def summarize(campaigns, enrollments, today, names=False):
    horizon = today - timedelta(days=365)
    by_campaign = {}
    for e in enrollments:
        by_campaign.setdefault(e.get("campaign_name"), []).append(e)
    rows = []
    for c in campaigns:
        end, start = day_of(c.get("end_date")), day_of(c.get("start_date"))
        if (end or start or today) < horizon:
            continue
        people = {}
        for e in by_campaign.get(c.get("name"), []):
            people.setdefault(person(e)[0], []).append(e.get("status"))
        row = {"campaign": c.get("name"), "start": start.isoformat() if start else None,
               "end": end.isoformat() if end else None, "people": len(people),
               "completed": 0, "past_due": 0, "in_progress": 0, "not_started": 0}
        for sts in people.values():
            if all(s == "Passed" for s in sts):
                row["completed"] += 1
            elif "Past Due" in sts:
                row["past_due"] += 1
            elif "In Progress" in sts:
                row["in_progress"] += 1
            else:
                row["not_started"] += 1
        rows.append(row)
    groups = {}
    for e in enrollments:
        if e.get("status") != "Past Due":
            continue
        g = groups.setdefault((e.get("campaign_name"), e.get("module_name")),
                              {"people": {}, "assigned": None})
        key, u = person(e)
        g["people"][key] = label(u)
        d = day_of(e.get("enrollment_date"))
        if d and (g["assigned"] is None or d < g["assigned"]):
            g["assigned"] = d
    past_due = []
    for (camp, module), g in sorted(groups.items(), key=lambda kv: (str(kv[0][0]), str(kv[0][1]))):
        item = {"campaign": camp, "module": module, "people": len(g["people"]),
                "assigned": g["assigned"].isoformat() if g["assigned"] else None,
                "days_since_assigned": (today - g["assigned"]).days if g["assigned"] else None}
        if names:
            item["names"] = sorted(g["people"].values())
        past_due.append(item)
    return {"as_of": today.isoformat(), "campaigns": rows, "past_due_modules": past_due}


def cmd_summary(args):
    if not os.path.isdir(args.dir):
        raise UsageError("not a directory: %s" % args.dir)
    campaigns, enrollments = load_pull(args.dir)
    if args.today:
        today = day_of(args.today)
        if today is None:
            raise UsageError("--today must be YYYY-MM-DD")
    else:
        today = datetime.now(timezone.utc).date()
    print(json.dumps(summarize(campaigns, enrollments, today, args.names), indent=1))
    return 0


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise UsageError(message)


def build_parser():
    p = Parser(prog="knowbe4.py", description="Read-only KnowBe4 training monitor.")
    sub = p.add_subparsers(dest="cmd")
    sub.add_parser("probe", help="one GET /v1/account")
    pu = sub.add_parser("pull", help="save campaigns and enrollments")
    pu.add_argument("--out", required=True, help="directory for the dated pull")
    su = sub.add_parser("summary", help="summarise a pull as JSON")
    su.add_argument("dir", help="a <out>/<date> directory from `pull`")
    su.add_argument("--names", action="store_true", help="list people for each past-due module")
    su.add_argument("--today", help=argparse.SUPPRESS)
    return p


def main(argv=None):
    try:
        args = build_parser().parse_args(sys.argv[1:] if argv is None else argv)
        if not args.cmd:
            raise UsageError("a subcommand is required: probe, pull or summary")
        return {"probe": cmd_probe, "pull": cmd_pull, "summary": cmd_summary}[args.cmd](args)
    except UsageError as e:
        print("error: %s" % e, file=sys.stderr)
        return 2
    except ApiError as e:
        print("error: %s" % e, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
