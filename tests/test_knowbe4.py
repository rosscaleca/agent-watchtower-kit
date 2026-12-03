#!/usr/bin/env python3
"""``systems/knowbe4/bin/knowbe4.py``: the read-only KnowBe4 Reporting API monitor.

``urllib.request.urlopen`` is patched everywhere: no test touches the network or
``~/.local/state/watchtower``. Credentials live in temp files named by ``KNOWBE4_CRED``.
All data is invented.

Run: `just test` (or `python3 -m unittest discover -s tests`).
"""
import contextlib
import io
import json
import os
import stat
import sys
import tempfile
import unittest
import urllib.error
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "systems", "knowbe4", "bin"))

import knowbe4  # noqa: E402

KEY = "KB4-SECRET-KEY-0123456789abcdef"
PAT = {"id": 1, "first_name": "Pat", "last_name": "Lee", "email": "pat.lee@acme.example"}
SAM = {"id": 2, "first_name": "Sam", "last_name": "Ortiz", "email": "sam.ortiz@acme.example"}
ACCOUNT = {"name": "Acme Example", "subscription_level": "Platinum",
           "number_of_seats": 25, "current_risk_score": 21.5}


class FakeResp:
    def __init__(self, payload):
        self._b = json.dumps(payload).encode()

    def read(self):
        return self._b

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def http_error(code):
    return urllib.error.HTTPError("https://us.api.knowbe4.com/v1/x", code, "boom", {},
                                  io.BytesIO(b""))


def enr(user, campaign, module, status, assigned="2026-09-01T00:00:00.000Z"):
    return {"enrollment_id": 1, "campaign_name": campaign, "module_name": module,
            "status": status, "enrollment_date": assigned, "user": user}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cred = os.path.join(self.tmp.name, "cred.json")
        self.write_cred({"api_key": KEY, "region": "us"})
        env = mock.patch.dict(os.environ, {"KNOWBE4_CRED": self.cred})
        env.start()
        self.addCleanup(env.stop)
        sl = mock.patch.object(knowbe4.time, "sleep")
        self.sleep = sl.start()
        self.addCleanup(sl.stop)

    def write_cred(self, obj, mode=0o600):
        with open(self.cred, "w") as f:
            json.dump(obj, f)
        os.chmod(self.cred, mode)

    def run_cli(self, *argv, responses=None):
        """Run main() with urlopen patched; returns (code, stdout, stderr, urlopen mock)."""
        out, err = io.StringIO(), io.StringIO()
        with mock.patch("urllib.request.urlopen", side_effect=responses or []) as uo, \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = knowbe4.main(list(argv))
        return code, out.getvalue(), err.getvalue(), uo

    def assert_no_key(self, *texts):
        for t in texts:
            self.assertNotIn(KEY, t)


class Paging(Base):
    def test_continues_past_short_pages_and_stops_on_empty(self):
        # the campaigns endpoint returns 10 rows a page whatever per_page says
        p1, p2 = [{"n": i} for i in range(10)], [{"n": i} for i in range(10, 14)]
        with mock.patch("urllib.request.urlopen",
                        side_effect=[FakeResp(p1), FakeResp(p2), FakeResp([])]) as uo:
            rows = knowbe4.fetch_all("/v1/training/campaigns", knowbe4.load_cred())
        self.assertEqual(len(rows), 14)
        self.assertEqual(uo.call_count, 3)

    def test_caps_at_200_pages(self):
        with mock.patch("urllib.request.urlopen",
                        side_effect=lambda *a, **k: FakeResp([{"n": 1}])) as uo, \
                contextlib.redirect_stderr(io.StringIO()):
            rows = knowbe4.fetch_all("/v1/training/enrollments", knowbe4.load_cred())
        self.assertEqual(uo.call_count, 200)
        self.assertEqual(len(rows), 200)

    def test_requests_per_page_500_and_incrementing_page(self):
        with mock.patch("urllib.request.urlopen",
                        side_effect=[FakeResp([{"n": 1}]), FakeResp([])]) as uo:
            knowbe4.fetch_all("/v1/training/enrollments", knowbe4.load_cred())
        urls = [c.args[0].full_url for c in uo.call_args_list]
        self.assertIn("per_page=500", urls[0])
        self.assertIn("page=1", urls[0])
        self.assertIn("page=2", urls[1])
        self.assertTrue(urls[0].startswith("https://us.api.knowbe4.com/v1/training/enrollments?"))

    def test_sleeps_between_pages(self):
        with mock.patch("urllib.request.urlopen",
                        side_effect=[FakeResp([{"n": 1}]), FakeResp([])]):
            knowbe4.fetch_all("/v1/training/enrollments", knowbe4.load_cred())
        self.sleep.assert_called_with(0.3)


class Requests(Base):
    def test_only_get_with_bearer_and_generic_user_agent(self):
        code, _, _, uo = self.run_cli("probe", responses=[FakeResp(ACCOUNT)])
        req = uo.call_args.args[0]
        self.assertEqual(req.get_method(), "GET")
        self.assertIsNone(req.data)
        self.assertEqual(req.get_header("Authorization"), "Bearer " + KEY)
        self.assertEqual(req.get_header("User-agent"), "watchtower-knowbe4/1 (read-only)")

    def test_probe_prints_account_line(self):
        code, out, err, _ = self.run_cli("probe", responses=[FakeResp(ACCOUNT)])
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(),
                         "ok: account=Acme Example plan=Platinum seats=25 risk_score=21.5")

    def test_429_retries_then_succeeds(self):
        code, out, _, uo = self.run_cli("probe", responses=[http_error(429), http_error(429),
                                                            FakeResp(ACCOUNT)])
        self.assertEqual(code, 0)
        self.assertEqual(uo.call_count, 3)
        self.assertTrue(self.sleep.called)
        self.assertIn("ok: account=Acme Example", out)

    def test_429_forever_exits_1(self):
        code, out, err, _ = self.run_cli("probe", responses=[http_error(429)] * 10)
        self.assertEqual(code, 1)
        self.assertIn("429", err)

    def test_non_429_error_exits_1_names_path_and_status_not_key(self):
        code, out, err, uo = self.run_cli("probe", responses=[http_error(500)])
        self.assertEqual(code, 1)
        self.assertIn("/v1/account", err)
        self.assertIn("500", err)
        self.assertEqual(uo.call_count, 1)
        self.assert_no_key(out, err)

    def test_network_error_exits_1_without_key(self):
        code, out, err, _ = self.run_cli("probe", responses=[urllib.error.URLError("down")])
        self.assertEqual(code, 1)
        self.assertIn("/v1/account", err)
        self.assert_no_key(out, err)


class Credentials(Base):
    def test_region_selects_host(self):
        for region in ("us", "eu", "ca", "uk", "de"):
            self.write_cred({"api_key": KEY, "region": region})
            _, _, _, uo = self.run_cli("probe", responses=[FakeResp(ACCOUNT)])
            self.assertTrue(uo.call_args.args[0].full_url.startswith(
                "https://%s.api.knowbe4.com/v1/account" % region))

    def test_bad_region_is_usage_error_and_no_request(self):
        for bad in ("au", "evil.example/x#", "US", "", None):
            self.write_cred({"api_key": KEY, "region": bad})
            code, out, err, uo = self.run_cli("probe")
            self.assertEqual(code, 2, bad)
            self.assertEqual(uo.call_count, 0)
            self.assert_no_key(out, err)

    def test_group_or_world_readable_cred_refused(self):
        for mode in (0o640, 0o604, 0o644, 0o660):
            self.write_cred({"api_key": KEY, "region": "us"}, mode=mode)
            code, out, err, uo = self.run_cli("probe")
            self.assertEqual(code, 2, oct(mode))
            self.assertEqual(uo.call_count, 0)
            self.assertIn("600", err)
            self.assert_no_key(out, err)

    def test_missing_cred_or_key_is_exit_2(self):
        os.remove(self.cred)
        code, out, err, uo = self.run_cli("probe")
        self.assertEqual(code, 2)
        self.write_cred({"region": "us"})
        code, out, err, uo = self.run_cli("probe")
        self.assertEqual(code, 2)
        self.assertEqual(uo.call_count, 0)

    def test_malformed_cred_is_exit_2_without_leaking_contents(self):
        with open(self.cred, "w") as f:
            f.write('{"api_key": "%s", oops' % KEY)
        os.chmod(self.cred, 0o600)
        code, out, err, _ = self.run_cli("probe")
        self.assertEqual(code, 2)
        self.assert_no_key(out, err)

    def test_usage_error_is_exit_2(self):
        code, _, _, _ = self.run_cli("bogus")
        self.assertEqual(code, 2)
        code, _, _, _ = self.run_cli()
        self.assertEqual(code, 2)

    def test_default_path_uses_seat_basename(self):
        with mock.patch.dict(os.environ):
            os.environ.pop("KNOWBE4_CRED")
            p = knowbe4.cred_path()
        seat = os.path.basename(os.path.dirname(os.path.dirname(os.path.abspath(knowbe4.__file__))))
        self.assertEqual(p, os.path.join(os.path.expanduser("~/.config/knowbe4-monitor"),
                                         seat + ".json"))

    def test_env_path_expanded(self):
        with mock.patch.dict(os.environ, {"KNOWBE4_CRED": "~/x/y.json"}):
            self.assertEqual(knowbe4.cred_path(), os.path.expanduser("~/x/y.json"))


class Pull(Base):
    def pull(self, camps=None, enrs=None):
        self.out_dir = os.path.join(self.tmp.name, "pulls")
        camps = camps if camps is not None else [{"campaign_id": 1, "name": "Fall 2026",
                                                  "start_date": "2026-09-01", "end_date": "2026-10-15"}]
        enrs = enrs if enrs is not None else [enr(PAT, "Fall 2026", "Phishing 101", "Passed"),
                                              enr(SAM, "Fall 2026", "Phishing 101", "Past Due")]
        return self.run_cli("pull", "--out", self.out_dir, responses=[
            FakeResp(camps), FakeResp([]), FakeResp(enrs), FakeResp([])])

    def test_pull_writes_files_0600_in_0700_dir(self):
        code, out, err, _ = self.pull()
        self.assertEqual(code, 0, err)
        days = os.listdir(self.out_dir)
        self.assertEqual(len(days), 1)
        d = os.path.join(self.out_dir, days[0])
        self.assertEqual(stat.S_IMODE(os.stat(d).st_mode), 0o700)
        for name in ("campaigns.json", "enrollments.json"):
            self.assertEqual(stat.S_IMODE(os.stat(os.path.join(d, name)).st_mode), 0o600)
        with open(os.path.join(d, "enrollments.json")) as f:
            self.assertEqual(len(json.load(f)), 2)

    def test_pull_prints_counts_and_histogram_but_no_names_or_key(self):
        code, out, err, _ = self.pull()
        self.assertIn("campaigns: 1", out)
        self.assertIn("enrollments: 2", out)
        self.assertIn("Passed=1", out)
        self.assertIn("Past Due=1", out)
        for bad in ("Pat", "Sam", "acme.example"):
            self.assertNotIn(bad, out)
        self.assert_no_key(out, err)

    def test_pull_error_exits_1_and_writes_nothing_and_hides_key(self):
        self.out_dir = os.path.join(self.tmp.name, "pulls")
        code, out, err, _ = self.run_cli("pull", "--out", self.out_dir,
                                         responses=[http_error(403)])
        self.assertEqual(code, 1)
        self.assertIn("/v1/training/campaigns", err)
        self.assertIn("403", err)
        self.assert_no_key(out, err)

    def test_pull_requires_out(self):
        code, _, _, _ = self.run_cli("pull")
        self.assertEqual(code, 2)


class Summary(Base):
    TODAY = "2026-12-03"

    def make_pull(self, camps, enrs):
        d = os.path.join(self.tmp.name, "pull")
        os.makedirs(d)
        for name, rows in (("campaigns.json", camps), ("enrollments.json", enrs)):
            with open(os.path.join(d, name), "w") as f:
                json.dump(rows, f)
        return d

    def summary(self, camps, enrs, *extra):
        d = self.make_pull(camps, enrs)
        code, out, err, uo = self.run_cli("summary", d, "--today", self.TODAY, *extra)
        self.assertEqual(code, 0, err)
        self.assertEqual(uo.call_count, 0)
        return json.loads(out), out

    CAMPS = [
        {"name": "Fall 2026", "start_date": "2026-09-01T00:00:00Z", "end_date": "2026-10-15T00:00:00Z"},
        {"name": "Old 2024", "start_date": "2024-01-01T00:00:00Z", "end_date": "2024-02-01T00:00:00Z"},
    ]

    def test_person_with_past_due_module_is_not_completed(self):
        enrs = [enr(PAT, "Fall 2026", "A", "Passed"), enr(PAT, "Fall 2026", "B", "Past Due"),
                enr(SAM, "Fall 2026", "A", "Passed"), enr(SAM, "Fall 2026", "B", "Passed")]
        s, _ = self.summary(self.CAMPS, enrs)
        c = [x for x in s["campaigns"] if x["campaign"] == "Fall 2026"][0]
        self.assertEqual((c["people"], c["completed"], c["past_due"]), (2, 1, 1))
        self.assertEqual((c["in_progress"], c["not_started"]), (0, 0))
        self.assertEqual((c["start"], c["end"]), ("2026-09-01", "2026-10-15"))

    def test_in_progress_and_not_started_counts(self):
        enrs = [enr(PAT, "Fall 2026", "A", "In Progress"), enr(SAM, "Fall 2026", "A", "Not Started")]
        s, _ = self.summary(self.CAMPS, enrs)
        c = s["campaigns"][0]
        self.assertEqual((c["completed"], c["in_progress"], c["not_started"], c["past_due"]),
                         (0, 1, 1, 0))

    def test_only_last_12_months_of_campaigns(self):
        s, _ = self.summary(self.CAMPS, [])
        self.assertEqual([c["campaign"] for c in s["campaigns"]], ["Fall 2026"])

    def test_past_due_grouped_by_campaign_and_module_with_age_even_if_old(self):
        enrs = [enr(PAT, "Old 2024", "Passwords", "Past Due", "2024-01-05T00:00:00Z"),
                enr(SAM, "Old 2024", "Passwords", "Past Due", "2024-01-02T00:00:00Z"),
                enr(SAM, "Fall 2026", "A", "Past Due", "2026-09-01T00:00:00Z")]
        s, _ = self.summary(self.CAMPS, enrs)
        groups = {(g["campaign"], g["module"]): g for g in s["past_due_modules"]}
        self.assertEqual(len(groups), 2)
        old = groups[("Old 2024", "Passwords")]
        self.assertEqual(old["people"], 2)
        self.assertEqual(old["assigned"], "2024-01-02")
        self.assertEqual(old["days_since_assigned"], 1066)

    def test_enrollment_whose_campaign_is_not_listed_is_tolerated(self):
        enrs = [enr(PAT, "Deleted Campaign", "A", "Past Due")]
        s, _ = self.summary(self.CAMPS, enrs)
        self.assertEqual(s["past_due_modules"][0]["campaign"], "Deleted Campaign")

    def test_names_off_by_default(self):
        enrs = [enr(PAT, "Fall 2026", "A", "Past Due")]
        s, out = self.summary(self.CAMPS, enrs)
        for bad in ("Pat", "Lee", "acme.example"):
            self.assertNotIn(bad, out)
        self.assertNotIn("names", s["past_due_modules"][0])

    def test_names_flag_lists_people_per_past_due_module(self):
        enrs = [enr(PAT, "Fall 2026", "A", "Past Due"), enr(SAM, "Fall 2026", "A", "Passed")]
        s, _ = self.summary(self.CAMPS, enrs, "--names")
        g = s["past_due_modules"][0]
        self.assertEqual(g["names"], ["Pat Lee <pat.lee@acme.example>"])

    def test_summary_missing_dir_is_exit_2(self):
        code, _, _, _ = self.run_cli("summary", os.path.join(self.tmp.name, "nope"))
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
