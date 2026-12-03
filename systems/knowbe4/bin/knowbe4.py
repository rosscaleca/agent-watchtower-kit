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
import http.client
import json
import math
import os
import stat
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from datetime import date, datetime, timedelta, timezone

SEAT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REGIONS = ("us", "eu", "ca", "uk", "de")
UA = "watchtower-knowbe4/1 (read-only)"
PER_PAGE = 500
MAX_PAGES = 200
PAGE_PAUSE = 1.2  # the API allows bursts of 50 requests a minute
MAX_ATTEMPTS = 5
MAX_BACKOFF = 30
STATUSES = ("Passed", "Completed", "Past Due", "In Progress", "Not Started")
DONE = ("Passed", "Completed")
# Campaign statuses in the spec: Created, Enrolling, In Progress, Completed, Cancelled.
ACTIVE_CAMPAIGN = ("Created", "Enrolling", "In Progress")
# Extra query parameters per list endpoint. Campaigns return at most 10 rows without
# exclude_percentages; enrollments carry campaign_id only with include_campaign_id.
EXTRA_PARAMS = {"/v1/training/campaigns": {"exclude_percentages": "true"},
                "/v1/training/enrollments": {"include_campaign_id": "true"}}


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


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect: a Location header must never carry the Bearer key off-host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def build_opener(*handlers):
    return urllib.request.build_opener(NoRedirect, *handlers)


def retry_wait(retry_after, attempt):
    """Seconds to wait after a 429: Retry-After if finite, else exponential; clamped."""
    try:
        wait = float(retry_after)
    except (TypeError, ValueError):
        wait = float("nan")
    if not math.isfinite(wait):
        wait = 2 ** attempt
    return max(0.0, min(wait, MAX_BACKOFF))


def _opener():
    """The only opener requests go through: it refuses redirects."""
    return build_opener()


def get_json(path, cred, params=None):
    """One GET against the Reporting API; retries HTTP 429 with backoff."""
    url = "https://%s.api.knowbe4.com%s" % (cred["region"], path)
    if params:
        url += "?" + urllib.parse.urlencode(params, quote_via=urllib.parse.quote)
    opener = _opener()
    for attempt in range(MAX_ATTEMPTS):
        req = urllib.request.Request(url, method="GET", headers={
            "Authorization": "Bearer " + cred["api_key"],
            "Accept": "application/json", "User-Agent": UA})
        try:
            with opener.open(req, timeout=60) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            status = e.code
            retry_after = e.headers.get("Retry-After") if getattr(e, "headers", None) else None
            e.close()
            if status == 429 and attempt < MAX_ATTEMPTS - 1:
                time.sleep(retry_wait(retry_after, attempt))
                continue
            raise ApiError("GET %s failed: HTTP %d" % (path, status))
        except urllib.error.URLError:
            raise ApiError("GET %s failed: network error" % path)
        except (ValueError, OSError, http.client.HTTPException):
            raise ApiError("GET %s failed: unreadable response" % path)
    raise ApiError("GET %s failed: HTTP 429" % path)


def fetch_all(path, cred):
    """Follow the cursor: the first request sends cursor=true, each response is an envelope
    {"data": [...], "pagination": {"nextCursor": ...}}. The envelope and nextCursor were
    observed on the live API (2026-12-03); KnowBe4's published spec declares bare arrays, so
    a shape change must fail loudly: a non-envelope response, or a full page with no
    nextCursor, is an error (nothing written). Stops when nextCursor is missing or empty, or
    data is empty. Capped at MAX_PAGES requests (an error, nothing written)."""
    rows = []
    cursor = "true"
    for n in range(MAX_PAGES):
        params = {"per_page": PER_PAGE, "cursor": cursor}
        params.update(EXTRA_PARAMS.get(path, {}))
        resp = get_json(path, cred, params)
        if not isinstance(resp, dict) or not isinstance(resp.get("data"), list):
            raise ApiError("GET %s failed: unexpected response shape (no data envelope)" % path)
        if not resp["data"]:
            break
        rows.extend(resp["data"])
        pag = resp.get("pagination")
        cursor = pag.get("nextCursor") if isinstance(pag, dict) else None
        if cursor is None or cursor == "":
            if len(resp["data"]) >= PER_PAGE:
                raise ApiError("GET %s failed: full page with no nextCursor; the API's cursor "
                               "field may have changed, or there are exactly %d rows; "
                               "check before trusting a partial pull" % (path, PER_PAGE))
            break
        cursor = str(cursor)
        time.sleep(PAGE_PAUSE)
    else:
        raise ApiError("GET %s failed: still returning rows after the %d-request cap"
                       % (path, MAX_PAGES))
    if ("include_campaign_id" in EXTRA_PARAMS.get(path, {}) and rows
            and not any(isinstance(r, dict) and r.get("campaign_id") is not None for r in rows)):
        print("warning: %s returned no campaign_id on any row although include_campaign_id was "
              "sent; the API may have changed. Matching falls back to campaign names." % path,
              file=sys.stderr)
    return rows


def cmd_probe(args):
    acct = get_json("/v1/account", load_cred())
    if not isinstance(acct, dict):
        raise ApiError("GET /v1/account failed: unexpected response shape")
    print("ok: account=%s plan=%s seats=%s risk_score=%s" % (
        acct.get("name"), acct.get("subscription_level"),
        acct.get("number_of_seats"), acct.get("current_risk_score")))
    return 0


def mkdir_private(path):
    """Create path and any missing parents, each at mode 0700 whatever the umask."""
    path = os.path.abspath(path)
    missing = []
    while not os.path.isdir(path):
        missing.append(path)
        parent = os.path.dirname(path)
        if parent == path:
            break
        path = parent
    for d in reversed(missing):
        try:
            os.mkdir(d, 0o700)
        except FileExistsError:
            continue
        os.chmod(d, 0o700)


def write_private(path, obj):
    """Write via a 0600 temp file and rename, so no looser file ever holds the data."""
    tmp = "%s.tmp%d" % (path, os.getpid())
    fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(obj, f, indent=1)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def cmd_pull(args):
    cred = load_cred()
    campaigns = fetch_all("/v1/training/campaigns", cred)
    enrollments = fetch_all("/v1/training/enrollments", cred)
    day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    out = os.path.join(os.path.abspath(os.path.expanduser(args.out)), day)
    try:
        mkdir_private(out)
        os.chmod(out, 0o700)
        write_private(os.path.join(out, "campaigns.json"), campaigns)
        write_private(os.path.join(out, "enrollments.json"), enrollments)
    except OSError as e:
        raise ApiError("could not write the pull to %s: %s" % (out, e.strerror or "I/O error"))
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


def person(e, n):
    """(key, user dict or None). A row with no usable user is its own person, never merged."""
    u = e.get("user")
    if isinstance(u, dict) and (u.get("email") or u.get("id") is not None):
        return str(u.get("email") or u.get("id")), u
    return "unknown-%s-%d" % (e.get("enrollment_id"), n), None


def label(u):
    if u is None:
        return "(unknown)"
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
    campaigns = [c for c in campaigns if isinstance(c, dict)]
    enrollments = [e for e in enrollments if isinstance(e, dict)]
    by_id, by_name = {}, {}
    for e in enrollments:
        if e.get("campaign_id") is not None:
            by_id.setdefault(e.get("campaign_id"), []).append(e)
        else:  # no id: match by name, the only key left
            by_name.setdefault(e.get("campaign_name"), []).append(e)
    rows = []
    for c in campaigns:
        end, start = day_of(c.get("end_date")), day_of(c.get("start_date"))
        if end is not None:
            if end < horizon:
                continue
        elif (c.get("status") not in ACTIVE_CAMPAIGN and start is not None
              and start < horizon):
            continue  # no end date: kept only while active or started within the window
        cid = c.get("campaign_id")
        mine = (by_id.get(cid, []) if cid is not None else []) + by_name.get(c.get("name"), [])
        people = {}
        for n, e in enumerate(mine):
            people.setdefault(person(e, n)[0], []).append(e.get("status"))
        row = {"campaign": c.get("name"), "start": start.isoformat() if start else None,
               "end": end.isoformat() if end else None, "people": len(people),
               "completed": 0, "past_due": 0, "in_progress": 0, "not_started": 0}
        for sts in people.values():
            if all(s in DONE for s in sts):
                row["completed"] += 1
            elif "Past Due" in sts:
                row["past_due"] += 1
            elif "In Progress" in sts:
                row["in_progress"] += 1
            else:
                row["not_started"] += 1
        rows.append(row)
    groups = {}
    for n, e in enumerate(enrollments):
        if e.get("status") != "Past Due":
            continue
        g = groups.setdefault((e.get("campaign_id"), e.get("campaign_name"), e.get("module_name")),
                              {"people": {}, "assigned": None})
        key, u = person(e, n)
        g["people"][key] = label(u)
        d = day_of(e.get("enrollment_date"))
        if d and (g["assigned"] is None or d < g["assigned"]):
            g["assigned"] = d
    past_due = []
    for (_cid, camp, module), g in sorted(groups.items(),
                                          key=lambda kv: tuple(str(x) for x in kv[0])):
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
