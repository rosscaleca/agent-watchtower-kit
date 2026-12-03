#!/usr/bin/env python3
"""Read-only Microsoft 365 activity poller for a PM seat (stdlib only, Python 3.9+).
Part of agent-watchtower-kit; see docs/systems/microsoft-365.md.

    python3 -I bin/m365_poll.py --probe                 # what can this app read? (no data saved)
    python3 -I bin/m365_poll.py                         # one check: window since last ok run
    python3 -I bin/m365_poll.py --from YYYY-MM-DDTHH:MM:SSZ --to YYYY-MM-DDTHH:MM:SSZ
    python3 -I bin/m365_poll.py --start-subscriptions   # turn on audit-log delivery (admin's word only)

Credentials: the file named by the M365_CRED environment variable if set, else
~/.config/m365-monitor/<seat>.json, where <seat> is the name of the directory that holds
bin/ (one credential file per seat; two seats never share one). Mode 600, fields
tenant_id, client_id, client_secret; write it with bin/setup_m365_cred.py. It is an Entra
app registration with APPLICATION permissions, admin-consented: Office 365 Management APIs
ActivityFeed.Read; Microsoft Graph AuditLog.Read.All, and IdentityRiskyUser.Read.All if
the tenant has Entra ID P2 (the full list, including the daily posture reads, is in the
docs). The secret is read into memory only and never printed.

Sources:
  ual:<ContentType>   Office 365 Management Activity API (unified audit log):
                      Audit.AzureActiveDirectory, Audit.Exchange, Audit.SharePoint, Audit.General
  graph:signins       beta /auditLogs/signIns, interactiveUser (v1 fallback; needs Entra ID P1/P2)
  graph:signins_ni    beta /auditLogs/signIns, nonInteractiveUser (optional: errors degrade, don't fail)
  graph:signins_sp    beta /auditLogs/signIns, servicePrincipal  (optional)
  graph:directory     /auditLogs/directoryAudits
  graph:risky         /identityProtection/riskyUsers (needs Entra ID P2)

A run writes state/raw/<YYYY-MM-DD>/<HHMM>/ (UTC): one JSON file per source plus meta.json,
and prints counts only. The watermark (state/watermark.json) advances only on an ok run.
Exit 0 = ok (at least one source read, no unexpected errors); 1 = failed; 2 = usage/config.
"""
import json, os, stat, sys, time, urllib.error, urllib.parse, urllib.request
from datetime import datetime, timedelta, timezone

SEAT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def cred_path():
    """M365_CRED if set, else ~/.config/m365-monitor/<basename of SEAT>.json."""
    env = os.environ.get("M365_CRED")
    if env:
        return os.path.abspath(os.path.expanduser(env))
    return os.path.join(os.path.expanduser("~/.config/m365-monitor"), os.path.basename(SEAT) + ".json")


CRED = cred_path()
STATE = os.path.join(SEAT, "state")
WATERMARK = os.path.join(STATE, "watermark.json")
GRAPH = "https://graph.microsoft.com/v1.0"
BETA = "https://graph.microsoft.com/beta"
# Sign-in sources: interactive via beta for authenticationRequirement /
# authenticationDetails / userAgent / sessionId (v1 fallback); non-interactive (token
# refresh — where stolen-token replay shows up) and service-principal (app credential)
# sign-ins are beta-only. Same AuditLog.Read.All permission.
SIGNIN_TYPES = {"graph:signins": "interactiveUser", "graph:signins_ni": "nonInteractiveUser",
                "graph:signins_sp": "servicePrincipal"}
OPTIONAL = {"graph:signins_ni", "graph:signins_sp"}  # an error here degrades, never fails, a run
MANAGE = "https://manage.office.com/api/v1.0"
UAL_TYPES = ["Audit.AzureActiveDirectory", "Audit.Exchange", "Audit.SharePoint", "Audit.General"]
OVERLAP = timedelta(minutes=15)
MAX_BACK = timedelta(hours=24)
UA = "watchtower-m365-monitor/1"


def die(msg, code=2):
    print("error:", msg)
    sys.exit(code)


def load_cred():
    if not os.path.exists(CRED):
        die(f"no credential file at {CRED} (write it with bin/setup_m365_cred.py, or set M365_CRED)")
    mode = stat.S_IMODE(os.stat(CRED).st_mode)
    if mode & 0o077:
        die(f"{CRED} is mode {oct(mode)}; run chmod 600 on it first")
    c = json.load(open(CRED))
    missing = [k for k in ("tenant_id", "client_id", "client_secret") if not c.get(k)]
    if missing:
        die(f"credential file is missing {missing}")
    return c


def iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(s):
    return datetime.strptime(s.replace("Z", ""), "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)


def token(cred, scope):
    url = f"https://login.microsoftonline.com/{cred['tenant_id']}/oauth2/v2.0/token"
    body = urllib.parse.urlencode({"grant_type": "client_credentials", "client_id": cred["client_id"],
                                   "client_secret": cred["client_secret"], "scope": scope}).encode()
    req = urllib.request.Request(url, data=body, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.load(r)["access_token"]
    except urllib.error.HTTPError as e:
        try:
            err = json.load(e)
            detail = f"{err.get('error')}: {(err.get('error_description') or '').splitlines()[0][:200]}"
        except Exception:
            detail = f"HTTP {e.code}"
        die(f"token request for {scope} failed: {detail}", 1)


def call(method, url, tok, retries=4):
    """Returns (status, parsed_json_or_None, headers). Retries 429/503 with Retry-After."""
    for attempt in range(retries + 1):
        req = urllib.request.Request(url, method=method, data=b"" if method == "POST" else None,
                                     headers={"Authorization": "Bearer " + tok, "User-Agent": UA,
                                              "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                raw = r.read()
                return r.status, (json.loads(raw) if raw else None), dict(r.headers)
        except urllib.error.HTTPError as e:
            raw = e.read()
            if e.code in (429, 503) and attempt < retries:
                time.sleep(min(int(e.headers.get("Retry-After") or 5 * (attempt + 1)), 60))
                continue
            try:
                body = json.loads(raw)
            except Exception:
                body = {"raw": raw[:300].decode("utf-8", "replace")}
            return e.code, body, dict(e.headers)
        except urllib.error.URLError as e:
            if attempt < retries:
                time.sleep(5 * (attempt + 1))
                continue
            return 0, {"error": {"code": "network", "message": str(e.reason)[:200]}}, {}
        except OSError as e:  # socket.timeout on read (not wrapped in URLError), resets mid-body
            if attempt < retries:
                time.sleep(5 * (attempt + 1))
                continue
            return 0, {"error": {"code": "network", "message": f"{type(e).__name__}: {e}"[:200]}}, {}


def err_text(body):
    e = (body or {}).get("error") or {}
    if isinstance(e, dict):
        return f"{e.get('code', '')}: {str(e.get('message', ''))[:200]}".strip(": ")
    return str(e)[:200]


def graph_pages(tok, url, limit=20000):
    out, status, note = [], 200, ""
    while url and len(out) < limit:
        status, body, _ = call("GET", url, tok)
        if status != 200:
            return out, status, err_text(body)
        out += body.get("value", [])
        url = body.get("@odata.nextLink")
    if url:
        note = f"stopped at {limit} records"
    return out, status, note


MIN_SLICE = timedelta(minutes=1)


def graph_window(tok, make_url, frm, to, depth=0, max_depth=10):
    """Read [frm, to] with make_url(f, t). If a read hits graph_pages' cap, split the window in
    half and read each half, down to MIN_SLICE (1 minute). A flood of noise then cannot push real
    events past the cap, and a held watermark cannot leave the run stuck on an ever-larger window.
    Returns (rows deduped by id, status, note); the note keeps "stopped at" only when even a
    1-minute slice overflowed, which the caller treats as truncated."""
    data, st, note = graph_pages(tok, make_url(iso(frm), iso(to)).replace(" ", "%20"))
    if st != 200 or "stopped at" not in note or depth >= max_depth or to - frm <= MIN_SLICE:
        return data, st, note
    mid = frm + (to - frm) / 2
    a, st_a, note_a = graph_window(tok, make_url, frm, mid, depth + 1, max_depth)
    if st_a != 200:
        return a, st_a, note_a
    b, st_b, note_b = graph_window(tok, make_url, mid, to, depth + 1, max_depth)
    if st_b != 200:
        return a + b, st_b, note_b
    rows, ids = [], set()
    for r in a + b:
        rid = r.get("id")
        if rid is None or rid not in ids:
            rows.append(r)
            ids.add(rid)
    left = [n[n.index("stopped at"):] for n in (note_a, note_b) if "stopped at" in n]
    return rows, 200, (f"split into slices; {left[0]}" if left else "split into slices to stay under the cap")


def ual_subscriptions(cred, mtok):
    st, body, _ = call("GET", f"{MANAGE}/{cred['tenant_id']}/activity/feed/subscriptions/list", mtok)
    if st != 200:
        return None, f"HTTP {st} {err_text(body)}"
    return {s.get("contentType"): s.get("status") for s in (body or [])}, ""


def probe(cred):
    rows = []
    gtok = token(cred, "https://graph.microsoft.com/.default")
    st, body, _ = call("GET", f"{GRAPH}/organization?$select=displayName,id", gtok)
    org = (body or {}).get("value", [{}])[0].get("displayName") if st == 200 else None
    rows.append(("graph:organization", "ok" if st == 200 else f"HTTP {st}", org or err_text(body)))
    since = iso(datetime.now(timezone.utc) - timedelta(hours=1))
    beta_probe = [(n, BETA, f"/auditLogs/signIns?$filter=createdDateTime ge {since} and "
                            f"signInEventTypes/any(t: t eq '{t}')&$top=1".replace(" ", "%20"))
                  for n, t in SIGNIN_TYPES.items()]
    for name, base, path in beta_probe + [
            ("graph:signins(v1)", GRAPH, "/auditLogs/signIns?$top=1"),
            ("graph:directory", GRAPH, "/auditLogs/directoryAudits?$top=1"),
            ("graph:risky", GRAPH, "/identityProtection/riskyUsers?$top=1")]:
        st, body, _ = call("GET", base + path, gtok)
        note = ""
        if st != 200:
            note = err_text(body)
            if "NonPremium" in note or "license" in note.lower() or "Premium" in note:
                note = "not licensed for this tenant (" + note[:120] + ")"
        rows.append((name, "ok" if st == 200 else f"HTTP {st}", note))
    mtok = token(cred, "https://manage.office.com/.default")
    subs, note = ual_subscriptions(cred, mtok)
    if subs is None:
        rows.append(("ual:subscriptions", "fail", note))
    else:
        for ct in UAL_TYPES:
            rows.append(("ual:" + ct, subs.get(ct) or "not started",
                         "" if subs.get(ct) == "enabled" else "run --start-subscriptions on the admin's word"))
    print("probe", iso(datetime.now(timezone.utc)))
    for r in rows:
        print("  %-30s %-14s %s" % r)


def start_subscriptions(cred):
    mtok = token(cred, "https://manage.office.com/.default")
    subs, note = ual_subscriptions(cred, mtok)
    if subs is None:
        die("cannot list subscriptions: " + note, 1)
    for ct in UAL_TYPES:
        if subs.get(ct) == "enabled":
            print(f"  {ct}: already enabled")
            continue
        st, body, _ = call("POST", f"{MANAGE}/{cred['tenant_id']}/activity/feed/subscriptions/start?contentType={ct}", mtok)
        print(f"  {ct}: HTTP {st} {(body or {}).get('status') or err_text(body)}")
    print("note: the first content can take up to 12 hours to appear after a subscription starts")


def ual_window(cred, mtok, ct, start, end):
    """Content blobs made available in [start, end] (each call max 24 h, within the last 7 days)."""
    events, blobs = [], 0
    url = (f"{MANAGE}/{cred['tenant_id']}/activity/feed/subscriptions/content?contentType={ct}"
           f"&startTime={start.strftime('%Y-%m-%dT%H:%M:%S')}&endTime={end.strftime('%Y-%m-%dT%H:%M:%S')}")
    while url:
        st, body, hdr = call("GET", url, mtok)
        if st != 200:
            return events, blobs, f"HTTP {st} {err_text(body)}"
        for b in body or []:
            st2, items, _ = call("GET", b["contentUri"], mtok)
            if st2 != 200:
                return events, blobs, f"content HTTP {st2} {err_text(items)}"
            events += items or []
            blobs += 1
        url = hdr.get("NextPageUri") or hdr.get("Nextpageuri")
    return events, blobs, ""


def run(cred, frm, to):
    now = datetime.now(timezone.utc)
    out = os.path.join(STATE, "raw", now.strftime("%Y-%m-%d"), now.strftime("%H%M"))
    os.makedirs(out, exist_ok=True)
    meta = {"run_utc": iso(now), "window_from": iso(frm), "window_to": iso(to), "sources": {}}
    unexpected, read_ok = [], 0

    def save(name, data, status, note=""):
        nonlocal read_ok
        fn = name.replace(":", "_").replace(".", "_") + ".json"
        if data is not None:
            json.dump(data, open(os.path.join(out, fn), "w"))
        meta["sources"][name] = {"status": status, "count": len(data) if data is not None else 0, "note": note}
        if status == "ok":
            read_ok += 1

    gtok = token(cred, "https://graph.microsoft.com/.default")

    def signins_url(kind):
        return lambda f, t: (f"{BETA}/auditLogs/signIns?$filter=createdDateTime ge {f} and createdDateTime le {t}"
                             f" and signInEventTypes/any(x: x eq '{kind}')&$top=999")

    def signins_v1_url(f, t):
        return f"{GRAPH}/auditLogs/signIns?$filter=createdDateTime ge {f} and createdDateTime le {t}&$top=999"

    def directory_url(f, t):
        return f"{GRAPH}/auditLogs/directoryAudits?$filter=activityDateTime ge {f} and activityDateTime le {t}&$top=999"

    # (name, url builder taking the window, or None for a point-in-time read; licensed_only)
    sources = [(name, signins_url(kind), True) for name, kind in SIGNIN_TYPES.items()]
    sources += [("graph:directory", directory_url, False), ("graph:risky", None, True)]
    for name, make_url, licensed_only in sources:
        if make_url is None:
            data, st, note = graph_pages(gtok, f"{GRAPH}/identityProtection/riskyUsers?$filter=riskState eq 'atRisk'&$top=500"
                                         .replace(" ", "%20"))
        else:
            data, st, note = graph_window(gtok, make_url, frm, to)
        if st != 200 and name == "graph:signins":
            # beta trouble must not blind the core signal: fall back to v1 (fewer fields)
            data, st, note2 = graph_window(gtok, signins_v1_url, frm, to)
            note = f"v1 fallback (beta: {note}) {note2}".strip()
        if st == 200 and "stopped at" in (note or ""):
            # Even 1-minute slices overflowed the cap. Never pass that as complete: rows past the
            # cap would be lost when the watermark moves. Keep what was read (the summarizer still
            # analyzes it and flags the source truncated), fail the run, and hold the watermark.
            # This fails closed for the optional sources too: non-interactive sign-ins carry the
            # token-replay evidence, which must not be dropped silently.
            save(name, data, "partial", f"TRUNCATED, watermark held: {note}")
            unexpected.append(name)
        elif st == 200:
            save(name, data, "ok", note)
        elif st == 403 and licensed_only:
            save(name, None, "unlicensed", note)
        else:
            save(name, None, "error", f"HTTP {st} {note}")
            if name not in OPTIONAL:
                unexpected.append(name)

    mtok = token(cred, "https://manage.office.com/.default")
    subs, note = ual_subscriptions(cred, mtok)
    if subs is None:
        save("ual:subscriptions", None, "error", note)
        unexpected.append("ual:subscriptions")
        subs = {}
    for ct in UAL_TYPES:
        if subs.get(ct) != "enabled":
            save("ual:" + ct, None, "not-started")
            continue
        events, blobs, note = ual_window(cred, mtok, ct, frm, to)
        if note:
            save("ual:" + ct, events, "error", note)
            unexpected.append("ual:" + ct)
        else:
            save("ual:" + ct, events, "ok", f"{blobs} blobs")

    ok = read_ok > 0 and not unexpected
    meta["status"] = "ok" if ok else "failed"
    json.dump(meta, open(os.path.join(out, "meta.json"), "w"), indent=2)
    if ok:
        json.dump({"window_to": iso(to), "run_dir": out}, open(WATERMARK, "w"))
    print(f"run {meta['run_utc']} window {meta['window_from']} -> {meta['window_to']} status {meta['status']}")
    print("dir", out)
    for k, v in meta["sources"].items():
        print("  %-30s %-12s %6d  %s" % (k, v["status"], v["count"], v["note"]))
    return 0 if ok else 1


def main():
    a = sys.argv[1:]
    cred = load_cred()
    if "--probe" in a:
        return probe(cred)
    if "--start-subscriptions" in a:
        return start_subscriptions(cred)
    os.makedirs(STATE, exist_ok=True)
    now = datetime.now(timezone.utc)
    to = parse_iso(a[a.index("--to") + 1]) if "--to" in a else now
    if "--from" in a:
        frm = parse_iso(a[a.index("--from") + 1])
    elif os.path.exists(WATERMARK):
        frm = parse_iso(json.load(open(WATERMARK))["window_to"]) - OVERLAP
    else:
        frm = to - timedelta(hours=1, minutes=15)
    frm = max(frm, to - MAX_BACK)
    if frm >= to:
        die("empty window")
    sys.exit(run(cred, frm, to))


if __name__ == "__main__":
    main()
