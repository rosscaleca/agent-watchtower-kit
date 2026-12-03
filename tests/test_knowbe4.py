#!/usr/bin/env python3
"""``systems/knowbe4/bin/knowbe4.py``: the read-only KnowBe4 Reporting API monitor.

The module's opener (``knowbe4._opener``) is patched everywhere: no test touches the network or
``~/.local/state/watchtower``. Credentials live in temp files named by ``KNOWBE4_CRED``.
All data is invented.

Run: `just test` (or `python3 -m unittest discover -s tests`).
"""
import contextlib
import email
import http.client
import io
import json
import os
import stat
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
import urllib.response
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "systems", "knowbe4", "bin"))

import knowbe4  # noqa: E402

KEY = "KB4-SECRET-KEY-0123456789abcdef"
PAT = {"id": 1, "first_name": "Pat", "last_name": "Lee", "email": "pat.lee@acme.example"}
SAM = {"id": 2, "first_name": "Sam", "last_name": "Ortiz", "email": "sam.ortiz@acme.example"}
ACCOUNT = {"name": "Acme Example", "subscription_level": "ExamplePlan",
           "number_of_seats": 40, "current_risk_score": 21.5}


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


def env(rows, nxt=None):
    """A cursor-paged response envelope."""
    return {"data": rows, "pagination": {"perPage": 500, "nextCursor": nxt}}


def enr(user, campaign, module, status, assigned="2026-09-01T00:00:00.000Z", campaign_id=None):
    row = {"enrollment_id": 1, "campaign_name": campaign, "module_name": module,
           "status": status, "enrollment_date": assigned, "user": user}
    if campaign_id is not None:
        row["campaign_id"] = campaign_id
    return row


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
        """Run main() with the opener patched; returns (code, stdout, stderr, open mock)."""
        out, err = io.StringIO(), io.StringIO()
        with self.fake_open([] if responses is None else responses) as uo, \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = knowbe4.main(list(argv))
        return code, out.getvalue(), err.getvalue(), uo

    @contextlib.contextmanager
    def fake_open(self, responses):
        """Patch knowbe4._opener; yields the mock standing for opener.open."""
        opener = mock.Mock()
        opener.open.side_effect = responses
        with mock.patch.object(knowbe4, "_opener", return_value=opener), \
                mock.patch("urllib.request.urlopen",
                           side_effect=AssertionError("urlopen must not be used")):
            yield opener.open

    def assert_no_key(self, *texts):
        for t in texts:
            self.assertNotIn(KEY, t)


class Paging(Base):
    def fetch(self, path, responses):
        with self.fake_open(responses) as op:
            rows = knowbe4.fetch_all(path, knowbe4.load_cred())
        return rows, op

    def test_follows_next_cursor_until_it_is_missing(self):
        p1, p2 = [{"n": i} for i in range(10)], [{"n": i} for i in range(10, 14)]
        rows, op = self.fetch("/v1/training/campaigns",
                              [FakeResp(env(p1, "851810721")), FakeResp(env(p2))])
        self.assertEqual(len(rows), 14)
        self.assertEqual(op.call_count, 2)

    def test_stops_on_null_or_empty_cursor_or_empty_data(self):
        for resp in (env([{"n": 1}], None), env([{"n": 1}], ""),
                     {"data": [{"n": 1}], "pagination": {"perPage": 500}},
                     {"data": [{"n": 1}], "pagination": None}):
            rows, op = self.fetch("/v1/training/enrollments", [FakeResp(resp)])
            self.assertEqual(rows, [{"n": 1}])
            self.assertEqual(op.call_count, 1)
        rows, op = self.fetch("/v1/training/enrollments", [FakeResp(env([], "99"))])
        self.assertEqual(rows, [])
        self.assertEqual(op.call_count, 1)

    def test_first_request_cursor_true_then_cursor_value_no_page_param(self):
        _, op = self.fetch("/v1/training/enrollments",
                           [FakeResp(env([{"n": 1}], "abc123")), FakeResp(env([{"n": 2}]))])
        urls = [c.args[0].full_url for c in op.call_args_list]
        self.assertTrue(urls[0].startswith("https://us.api.knowbe4.com/v1/training/enrollments?"))
        self.assertIn("cursor=true", urls[0])
        self.assertIn("per_page=500", urls[0])
        self.assertIn("cursor=abc123", urls[1])
        self.assertNotIn("cursor=true", urls[1])
        for u in urls:
            self.assertNotIn("page=", u.replace("per_page=", ""))

    def test_next_cursor_is_url_quoted(self):
        _, op = self.fetch("/v1/training/enrollments",
                           [FakeResp(env([{"n": 1}], "a b&c=d")), FakeResp(env([]))])
        url = op.call_args_list[1].args[0].full_url
        self.assertIn("cursor=a%20b%26c%3Dd", url)

    def test_campaigns_send_exclude_percentages_and_enrollments_include_campaign_id(self):
        _, op = self.fetch("/v1/training/campaigns", [FakeResp(env([]))])
        self.assertIn("exclude_percentages=true", op.call_args.args[0].full_url)
        self.assertNotIn("include_campaign_id", op.call_args.args[0].full_url)
        _, op = self.fetch("/v1/training/enrollments", [FakeResp(env([]))])
        self.assertIn("include_campaign_id=true", op.call_args.args[0].full_url)
        self.assertNotIn("exclude_percentages", op.call_args.args[0].full_url)

    def test_response_without_envelope_is_an_error_naming_the_path(self):
        for bad in ([{"n": 1}], {"rows": []}, {"data": "x"}):
            with self.assertRaises(knowbe4.ApiError) as cm:
                self.fetch("/v1/training/campaigns", [FakeResp(bad)])
            self.assertIn("/v1/training/campaigns", str(cm.exception))

    def test_bare_list_is_an_error_not_a_single_page(self):
        with self.assertRaises(knowbe4.ApiError) as cm:
            self.fetch("/v1/training/enrollments", [FakeResp([{"n": 1}])])
        self.assertIn("/v1/training/enrollments", str(cm.exception))

    def test_full_page_with_no_next_cursor_is_an_error(self):
        full = [{"n": i} for i in range(knowbe4.PER_PAGE)]
        for resp in (env(full, None), env(full, ""),
                     {"data": full, "pagination": {"perPage": 500}}, {"data": full}):
            with self.assertRaises(knowbe4.ApiError) as cm:
                self.fetch("/v1/training/enrollments", [FakeResp(resp)])
            self.assertIn("full page with no nextCursor", str(cm.exception))
            self.assertIn("exactly %d rows" % knowbe4.PER_PAGE, str(cm.exception))
            self.assertIn("check before trusting a partial pull", str(cm.exception))
            self.assertIn("/v1/training/enrollments", str(cm.exception))

    def test_cli_full_page_without_cursor_exits_1_and_writes_nothing(self):
        out_dir = os.path.join(self.tmp.name, "pulls")
        full = [{"campaign_id": i, "name": "C"} for i in range(knowbe4.PER_PAGE)]
        code, out, err, _ = self.run_cli("pull", "--out", out_dir, responses=[FakeResp(env(full))])
        self.assertEqual(code, 1)
        self.assertIn("nextCursor", err)
        self.assertFalse(os.path.exists(out_dir))

    def test_short_final_page_is_fine(self):
        rows, _ = self.fetch("/v1/training/enrollments",
                             [FakeResp(env([{"n": i} for i in range(knowbe4.PER_PAGE - 1)]))])
        self.assertEqual(len(rows), knowbe4.PER_PAGE - 1)

    def test_enrollments_without_any_campaign_id_warn_once_on_stderr(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rows, _ = self.fetch("/v1/training/enrollments", [
                FakeResp(env([enr(PAT, "C", "A", "Passed")], "c1")),
                FakeResp(env([enr(SAM, "C", "A", "Passed")]))])
        self.assertEqual(len(rows), 2)
        self.assertEqual(err.getvalue().count("warning:"), 1)
        self.assertIn("campaign_id", err.getvalue())
        self.assertIn("campaign names", err.getvalue())

    def test_no_campaign_id_warning_when_present_or_not_applicable(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.fetch("/v1/training/enrollments",
                       [FakeResp(env([enr(PAT, "C", "A", "Passed", campaign_id=7),
                                      enr(SAM, "C", "A", "Passed")]))])
            self.fetch("/v1/training/enrollments", [FakeResp(env([]))])
            self.fetch("/v1/training/campaigns", [FakeResp(env([{"name": "C"}]))])
        self.assertEqual(err.getvalue(), "")

    def test_caps_at_200_requests_as_an_error(self):
        with self.assertRaises(knowbe4.ApiError):
            with self.fake_open(lambda *a, **k: FakeResp(env([{"n": 1}], "more"))) as op:
                try:
                    knowbe4.fetch_all("/v1/training/enrollments", knowbe4.load_cred())
                finally:
                    self.assertEqual(op.call_count, 200)

    def test_cli_cap_exits_1_and_pull_writes_nothing(self):
        out_dir = os.path.join(self.tmp.name, "pulls")
        code, out, err, uo = self.run_cli("pull", "--out", out_dir,
                                          responses=lambda *a, **k: FakeResp(env([{"n": 1}], "more")))
        self.assertEqual(code, 1)
        self.assertIn("cap", err)
        self.assertEqual(uo.call_count, 200)
        self.assertFalse(os.path.exists(out_dir))
        self.assert_no_key(out, err)

    def test_cli_pull_follows_cursor_across_pages(self):
        out_dir = os.path.join(self.tmp.name, "pulls")
        p1 = [{"campaign_id": i, "name": "C%d" % i} for i in range(10)]
        p2 = [{"campaign_id": 10, "name": "C10"}]
        code, out, err, uo = self.run_cli("pull", "--out", out_dir, responses=[
            FakeResp(env(p1, "c1")), FakeResp(env(p2)),
            FakeResp(env([enr(PAT, "C1", "A", "Passed")]))])
        self.assertEqual(code, 0, err)
        self.assertEqual(uo.call_count, 3)
        self.assertIn("campaigns: 11", out)

    def test_paces_requests_at_least_1_2_seconds(self):
        self.assertGreaterEqual(knowbe4.PAGE_PAUSE, 1.2)
        self.fetch("/v1/training/enrollments",
                   [FakeResp(env([{"n": 1}], "c1")), FakeResp(env([{"n": 2}]))])
        self.sleep.assert_called_with(knowbe4.PAGE_PAUSE)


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
                         "ok: account=Acme Example plan=ExamplePlan seats=40 risk_score=21.5")

    def test_429_retries_then_succeeds(self):
        code, out, _, uo = self.run_cli("probe", responses=[http_error(429), http_error(429),
                                                            FakeResp(ACCOUNT)])
        self.assertEqual(code, 0)
        self.assertEqual(uo.call_count, 3)
        self.assertTrue(self.sleep.called)
        self.assertIn("ok: account=Acme Example", out)

    def test_retry_after_nan_negative_and_huge_are_safe(self):
        for val, expect in (("nan", 1), ("-5", 0.0), ("inf", 1), ("999999", knowbe4.MAX_BACKOFF),
                            ("abc", 1)):
            self.sleep.reset_mock()
            e = urllib.error.HTTPError("https://us.api.knowbe4.com/v1/x", 429, "x",
                                       {"Retry-After": val}, io.BytesIO(b""))
            code, out, err, _ = self.run_cli("probe", responses=[e, FakeResp(ACCOUNT)])
            self.assertEqual(code, 0, val)
            self.assertNotIn("Traceback", err)
            self.sleep.assert_called_once_with(expect)

    def test_redirect_handler_refuses_and_does_not_follow(self):
        calls = []

        class Fake(urllib.request.HTTPHandler):
            def http_open(self, req):
                calls.append(req.full_url)
                hdrs = email.message_from_string("Location: http://evil.example/x\n")
                resp = urllib.response.addinfourl(io.BytesIO(b""), hdrs, req.full_url, 302)
                resp.msg = "Found"
                return resp

        opener = knowbe4.build_opener(Fake)
        with self.assertRaises(urllib.error.HTTPError) as cm:
            opener.open("http://us.api.knowbe4.com/v1/account")
        cm.exception.close()
        self.assertEqual(cm.exception.code, 302)
        self.assertEqual(calls, ["http://us.api.knowbe4.com/v1/account"])

    def test_get_json_really_refuses_redirects(self):
        """End to end: remove the refusal from the real request path and this fails."""
        calls = []

        class Fake(urllib.request.HTTPSHandler):
            def https_open(self, req):
                calls.append(req.full_url)
                hdrs = email.message_from_string("Location: https://evil.example/x\n")
                resp = urllib.response.addinfourl(io.BytesIO(b""), hdrs, req.full_url, 302)
                resp.msg = "Found"
                return resp

        real = knowbe4.build_opener
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(knowbe4, "build_opener",
                               side_effect=lambda *h: real(Fake, *h)), \
                mock.patch("urllib.request.urlopen",
                           side_effect=AssertionError("urlopen must not be used")), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = knowbe4.main(["probe"])
        self.assertEqual(code, 1)
        self.assertEqual(calls, ["https://us.api.knowbe4.com/v1/account"])
        self.assertIn("302", err.getvalue())
        self.assert_no_key(out.getvalue(), err.getvalue())

    def test_opener_has_refusing_redirect_handler(self):
        handlers = [type(h) for h in knowbe4._opener().handlers]
        self.assertIn(knowbe4.NoRedirect, handlers)
        self.assertNotIn(urllib.request.HTTPRedirectHandler, handlers)

    def test_truncated_response_is_clean_exit_1(self):
        for exc in (http.client.IncompleteRead(b"par"), http.client.BadStatusLine("x")):
            code, out, err, _ = self.run_cli("probe", responses=[exc])
            self.assertEqual(code, 1)
            self.assertIn("error:", err)
            self.assertIn("/v1/account", err)
            self.assertNotIn("Traceback", err)
            self.assert_no_key(out, err)

    def test_probe_success_keeps_key_out_of_stderr(self):
        code, out, err, _ = self.run_cli("probe", responses=[FakeResp(ACCOUNT)])
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assert_no_key(out, err)

    def test_redirect_status_is_exit_1_naming_path_only(self):
        code, out, err, _ = self.run_cli("probe", responses=[http_error(302)])
        self.assertEqual(code, 1)
        self.assertIn("/v1/account", err)
        self.assert_no_key(out, err)

    def test_429_forever_exits_1(self):
        code, out, err, uo = self.run_cli("probe", responses=[http_error(429)] * 10)
        self.assertEqual(code, 1)
        self.assertIn("429", err)
        self.assertEqual(uo.call_count, knowbe4.MAX_ATTEMPTS)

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

    def test_symlink_to_0600_file_is_accepted(self):
        link = os.path.join(self.tmp.name, "link.json")
        os.symlink(self.cred, link)
        with mock.patch.dict(os.environ, {"KNOWBE4_CRED": link}):
            code, out, err, _ = self.run_cli("probe", responses=[FakeResp(ACCOUNT)])
        self.assertEqual(code, 0, err)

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
            FakeResp(env(camps)), FakeResp(env(enrs))])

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
        self.assertFalse(os.path.exists(self.out_dir))

    def test_pull_write_failure_is_clean_exit_1(self):
        blocker = os.path.join(self.tmp.name, "afile")
        with open(blocker, "w") as f:
            f.write("x")
        code, out, err, _ = self.run_cli("pull", "--out", os.path.join(blocker, "sub"),
                                         responses=[FakeResp(env([])), FakeResp(env([]))])
        self.assertEqual(code, 1)
        self.assertIn("error:", err)
        self.assertNotIn("Traceback", err)
        self.assert_no_key(out, err)

    def test_pull_modes_under_permissive_umask_and_existing_loose_file(self):
        out_dir = os.path.join(self.tmp.name, "a", "b", "pulls")
        day = knowbe4.datetime.now(knowbe4.timezone.utc).strftime("%Y-%m-%d")
        old = os.umask(0)
        self.addCleanup(os.umask, old)
        os.makedirs(os.path.join(out_dir, day), mode=0o755)
        loose = os.path.join(out_dir, day, "enrollments.json")
        with open(loose, "w") as f:
            f.write("[]")
        os.chmod(loose, 0o644)
        code, _, err, _ = self.run_cli("pull", "--out", out_dir, responses=[
            FakeResp(env([])), FakeResp(env([enr(PAT, "C", "A", "Passed")]))])
        self.assertEqual(code, 0, err)
        d = os.path.join(out_dir, day)
        self.assertEqual(stat.S_IMODE(os.stat(d).st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.stat(loose).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(d, "campaigns.json")).st_mode), 0o600)

    def test_created_directories_are_0700_under_umask_0(self):
        out_dir = os.path.join(self.tmp.name, "a", "b", "pulls")
        old = os.umask(0)
        self.addCleanup(os.umask, old)
        code, _, err, _ = self.run_cli("pull", "--out", out_dir, responses=[
            FakeResp(env([])), FakeResp(env([]))])
        self.assertEqual(code, 0, err)
        for sub in ("a", "a/b", "a/b/pulls"):
            self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.tmp.name, sub)).st_mode),
                             0o700, sub)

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

    def test_missing_user_rows_are_not_merged_into_one_person(self):
        rows = [dict(enr(PAT, "Fall 2026", "A", "Past Due"), user=None, enrollment_id=10),
                dict(enr(PAT, "Fall 2026", "A", "Past Due"), enrollment_id=11),
                dict(enr(PAT, "Fall 2026", "A", "Past Due"), user="oops", enrollment_id=12)]
        for r in rows[1:2]:
            r.pop("user")
        s, out = self.summary(self.CAMPS, rows, "--names")
        self.assertEqual(s["campaigns"][0]["people"], 3)
        self.assertEqual(s["past_due_modules"][0]["people"], 3)
        self.assertEqual(s["past_due_modules"][0]["names"], ["(unknown)"] * 3)
        self.assertNotIn("None", out)

    def test_missing_user_without_enrollment_id_still_distinct(self):
        rows = [{"campaign_name": "Fall 2026", "module_name": "A", "status": "Past Due"},
                {"campaign_name": "Fall 2026", "module_name": "A", "status": "Past Due"}]
        s, _ = self.summary(self.CAMPS, rows)
        self.assertEqual(s["past_due_modules"][0]["people"], 2)

    def test_non_dict_rows_and_missing_campaign_name_tolerated(self):
        rows = ["junk", None, 5, {"status": "Past Due", "module_name": "A", "user": PAT},
                enr(PAT, "Fall 2026", "A", "Passed")]
        s, _ = self.summary(self.CAMPS + ["junk", None], rows)
        self.assertEqual(s["past_due_modules"][0]["campaign"], None)
        self.assertEqual(s["campaigns"][0]["completed"], 1)

    def test_completed_status_counts_as_done(self):
        camps = [{"campaign_id": 7, "name": "Policy Ack", "start_date": "2026-10-01T00:00:00Z",
                  "end_date": None}]
        enrs = [enr(PAT, "Policy Ack", "Ack", "Completed", campaign_id=7),
                enr(SAM, "Policy Ack", "Ack", "Passed", campaign_id=7),
                enr(SAM, "Policy Ack", "Ack2", "Completed", campaign_id=7)]
        s, _ = self.summary(camps, enrs)
        c = s["campaigns"][0]
        self.assertEqual((c["people"], c["completed"], c["not_started"]), (2, 2, 0))
        self.assertIn("Completed", knowbe4.STATUSES)

    def test_same_name_campaigns_are_keyed_by_campaign_id(self):
        camps = [{"campaign_id": 1, "name": "Annual Training", "start_date": "2025-11-01T00:00:00Z",
                  "end_date": "2026-01-15T00:00:00Z"},
                 {"campaign_id": 2, "name": "Annual Training", "start_date": "2026-09-01T00:00:00Z",
                  "end_date": "2026-12-31T00:00:00Z"}]
        enrs = [enr(PAT, "Annual Training", "A", "Passed", campaign_id=1),
                enr(SAM, "Annual Training", "A", "Past Due", campaign_id=2),
                enr(PAT, "Annual Training", "B", "Past Due", campaign_id=2)]
        s, _ = self.summary(camps, enrs)
        first, second = s["campaigns"]
        self.assertEqual((first["people"], first["completed"], first["past_due"]), (1, 1, 0))
        self.assertEqual((second["people"], second["completed"], second["past_due"]), (2, 0, 2))
        self.assertEqual(len(s["past_due_modules"]), 2)

    def test_enrollment_without_campaign_id_falls_back_to_name(self):
        camps = [{"campaign_id": 1, "name": "Fall 2026", "start_date": "2026-09-01T00:00:00Z",
                  "end_date": "2026-10-15T00:00:00Z"}]
        s, _ = self.summary(camps, [enr(PAT, "Fall 2026", "A", "Passed")])
        self.assertEqual(s["campaigns"][0]["completed"], 1)

    def test_no_end_date_kept_when_active_status_or_recent_start(self):
        camps = [{"name": "Always On", "status": "In Progress", "start_date": "2024-01-01T00:00:00Z"},
                 {"name": "Queued", "status": "Created", "start_date": "2024-01-01T00:00:00Z"},
                 {"name": "Enrolling", "status": "Enrolling", "start_date": "2024-01-01T00:00:00Z"},
                 {"name": "Recent Done", "status": "Completed", "start_date": "2026-06-01T00:00:00Z"},
                 {"name": "Recent Unstated", "start_date": "2026-06-01T00:00:00Z"}]
        s, _ = self.summary(camps + self.CAMPS, [])
        self.assertEqual([c["campaign"] for c in s["campaigns"]],
                         ["Always On", "Queued", "Enrolling", "Recent Done", "Recent Unstated",
                          "Fall 2026"])

    def test_no_end_date_and_unreadable_start_is_kept_even_when_completed(self):
        camps = [{"name": "Undated", "status": "Completed"},
                 {"name": "Bad Start", "status": "Cancelled", "start_date": "not a date"}]
        s, _ = self.summary(camps, [])
        self.assertEqual([c["campaign"] for c in s["campaigns"]], ["Undated", "Bad Start"])

    def test_no_end_date_dropped_when_old_and_not_active(self):
        camps = [{"name": "Old Done", "status": "Completed", "start_date": "2024-01-01T00:00:00Z"},
                 {"name": "Old Cancelled", "status": "Cancelled", "start_date": "2024-01-01T00:00:00Z"},
                 {"name": "Old Unstated", "start_date": "2024-01-01T00:00:00Z", "end_date": None}]
        s, _ = self.summary(camps + self.CAMPS, [])
        self.assertEqual([c["campaign"] for c in s["campaigns"]], ["Fall 2026"])

    def test_summary_missing_dir_is_exit_2(self):
        code, _, _, _ = self.run_cli("summary", os.path.join(self.tmp.name, "nope"))
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
