#!/usr/bin/env python3
"""``hooks/outbound_guard.py``: the PreToolUse guard for connector sends.

Pins that it fails CLOSED (an unreadable config still blocks send-shaped tools), that SMS is
off unless a seat turns it on, that every recipient must be a listed number whatever its
spelling, and that reasons never print a full number or address. Temp trees and ``--state-dir``
only; nothing here touches the live state directory.
"""
import contextlib
import io
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "hooks"))

import outbound_guard as og  # noqa: E402

NOW = datetime(2026, 12, 3, 12, 0, 0, tzinfo=timezone.utc)
SMS_TOOL = "mcp__sms-connector__send_message"
MAIL_TOOL = "mcp__mail-connector__send_email"
NUM = "+15550100123"


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.top = os.path.realpath(tmp.name)
        self.root = os.path.join(self.top, "acme")
        self.state = os.path.join(self.top, "state")
        os.makedirs(self.root)
        self.cfg = {
            "deny": [],
            "send": [
                {"tool": "mcp__sms-connector__send_*", "channel": "sms",
                 "to_fields": ["to", "recipients"], "text_fields": ["text", "body"],
                 "allowed_fields": []},
                {"tool": MAIL_TOOL, "channel": "email", "to_fields": ["to", "cc", "bcc"],
                 "text_fields": ["body"], "allowed_fields": ["subject"]},
            ],
            "seats": {self.root: {}},
        }
        self.policy(sms={"enabled": True, "numbers": [NUM], "default_country_code": "1"})

    def policy(self, sms=None, email_owner=("owner@example.com", "me@acme.example")):
        seat = {"email_owner": list(email_owner)}
        if sms is not None:
            seat["sms"] = sms
        self.cfg["seats"] = {self.root: seat}

    def event(self, tool=SMS_TOOL, cwd=None, **tool_input):
        return {"tool_name": tool, "cwd": cwd or self.root, "tool_input": tool_input}

    def decide(self, event, now=NOW, cfg="default"):
        """Decision only: records nothing."""
        cfg = self.cfg if cfg == "default" else cfg
        return og.decide(event, cfg, self.state, now)

    def send(self, event, now=NOW):
        """Decision plus the recording main() does when the send is allowed."""
        return og.evaluate(event, self.cfg, self.state, now)


class TestGuard(Base):
    def test_campaign_tool_always_denied_even_without_config(self):
        for tool in ("mcp__x__send_campaign", "mcp__x__create_campaign_now", "mcp__x__bulk_sms",
                     "mcp__x__broadcast", "mcp__x__subscribe_user", "mcp__x__start_campaign"):
            self.assertIsNotNone(self.decide(self.event(tool=tool), cfg=None), tool)
            self.assertIsNotNone(self.decide(self.event(tool=tool)), tool)

    # I1: spellings that are not snake_case
    def test_name_spellings_cannot_dodge_the_built_in_lists(self):
        for tool in ("mcp__x__BulkSend", "mcp__x__createCampaign", "mcp__x__SEND_CAMPAIGN",
                     "mcp__x__Start-Campaign", "mcp__x__BroadCast", "mcp__x__SubscribeAll"):
            self.assertIn("never allowed", self.decide(self.event(tool=tool)), tool)
            self.assertIn("never allowed", self.decide(self.event(tool=tool), cfg=None), tool)
        for tool in ("mcp__x__SendSMS", "mcp__x__sendText-Message", "mcp__x__Send_Message"):
            self.assertIsNotNone(self.decide(self.event(tool=tool), cfg=None), tool)

    def test_server_name_is_not_part_of_the_builtin_match(self):
        self.assertIsNone(self.decide(self.event(tool="mcp__bulk-sms__list_messages")))
        self.assertIsNone(self.decide(self.event(tool="mcp__bulk-sms__get_status"), cfg=None))
        self.assertIsNotNone(self.decide(self.event(tool="mcp__bulk-sms__send_message"), cfg=None))

    def test_unreadable_config_fails_closed_for_send_tools_only(self):
        self.assertIsNotNone(self.decide(self.event(tool="mcp__x__send_message"), cfg=None))
        self.assertIsNotNone(self.decide(self.event(tool="mcp__x__post_sms"), cfg=None))
        self.assertIsNotNone(self.decide(self.event(tool="mcp__x__text_message_user"), cfg=None))
        self.assertIsNone(self.decide(self.event(tool="mcp__x__get_messages"), cfg=None))

    # S4
    def test_send_shaped_tool_without_a_rule_is_denied(self):
        self.assertIn("no send rule", self.decide(self.event(tool="mcp__other__send_text", to=NUM)))
        self.assertIsNone(self.decide(self.event(tool="mcp__other__get_thread")))

    def test_host_deny_glob(self):
        self.cfg["deny"] = ["mcp__sms-connector__send_message"]
        self.assertIsNotNone(self.decide(self.event(to=NUM, text="hi")))

    def test_no_seat_for_cwd_denied(self):
        reason = self.decide(self.event(cwd=self.top, to=NUM, text="hi"))
        self.assertIn("no seat config: outbound sends are off here", reason)

    def test_cwd_missing_or_relative_denied(self):
        ev = self.event(to=NUM, text="hi")
        del ev["cwd"]
        self.assertIsNotNone(self.decide(ev))
        self.assertIsNotNone(self.decide(self.event(cwd="acme", to=NUM, text="hi")))

    def test_longest_root_wins(self):
        inner = os.path.join(self.root, "inner")
        os.makedirs(inner)
        self.cfg["seats"][inner] = {"sms": {"enabled": False, "numbers": [NUM]}}
        self.assertIn("not enabled", self.decide(self.event(cwd=inner, to=NUM, text="hi")))
        self.assertIsNone(self.decide(self.event(to=NUM, text="hi")))

    def test_sms_disabled_denied(self):
        for sms in (None, {"enabled": False, "numbers": [NUM]}, {"numbers": [NUM]}):
            self.policy(sms=sms)
            self.assertIsNotNone(self.decide(self.event(to=NUM, text="hi")), sms)

    # S1
    def test_seat_files_are_never_read(self):
        seat = os.path.join(self.root, "context")
        os.makedirs(seat)
        with open(os.path.join(seat, "notices.json"), "w") as fh:
            json.dump({"sms": {"enabled": True, "max_chars": 9999}}, fh)
        with open(os.path.join(seat, "recipients.json"), "w") as fh:
            json.dump({"sms_numbers": ["+15550100999"], "owner": ["x@example.net"]}, fh)
        self.policy(sms={"enabled": False, "numbers": [NUM]})
        self.assertIn("not enabled", self.decide(self.event(to="+15550100999", text="hi")))
        self.policy(sms={"enabled": True, "numbers": [NUM]})
        self.assertIn("not in", self.decide(self.event(to="+15550100999", text="hi")))
        self.assertIsNotNone(self.decide(self.event(tool=MAIL_TOOL, to="x@example.net")))

    def test_phone_spellings(self):
        for spelling in ("(555) 010-0123", "+1 555-010-0123", NUM, "555.010.0123"):
            self.assertIsNone(self.decide(self.event(to=spelling, text="hi")), spelling)
        self.policy(sms={"enabled": True, "numbers": [NUM]})
        self.assertIsNotNone(self.decide(self.event(to="555-0123", text="hi")))
        self.assertIsNotNone(self.decide(self.event(to="5550100123", text="hi")))
        self.assertIsNone(self.decide(self.event(to="+1 555 010 0123", text="hi")))

    def test_normalize_number(self):
        n = og.normalize_number
        self.assertEqual(n("(555) 010-0123", "1"), NUM)
        self.assertEqual(n("+1 555-010-0123", None), NUM)
        self.assertIsNone(n("555-0123", None))
        self.assertIsNone(n("+1555010012x", "1"))
        self.assertIsNone(n("*67 555 010 0123", "1"))
        self.assertIsNone(n("5550100123 ext 5", "1"))
        self.assertIsNone(n("+1234567", "1"))
        self.assertIsNone(n("+1234567890123456", "1"))
        self.assertIsNone(n("", "1"))

    def test_recipient_field_shapes(self):
        self.assertIsNone(self.decide(self.event(to=NUM, text="a")))
        self.assertIsNone(self.decide(self.event(to=[NUM], text="a")))
        self.assertIsNone(self.decide(self.event(to=[{"phone": NUM}], text="a")))
        self.assertIsNone(self.decide(self.event(to=[{"number": NUM}], text="a")))
        self.assertIsNotNone(self.decide(self.event(text="a")))                      # missing
        self.assertIsNotNone(self.decide(self.event(to="", text="a")))               # empty
        self.assertIsNotNone(self.decide(self.event(to=[], text="a")))
        self.assertIsNotNone(self.decide(self.event(to=[[NUM]], text="a")))          # nested
        self.assertIsNotNone(self.decide(self.event(to=[{"phone": [NUM]}], text="a")))
        self.assertIsNotNone(self.decide(self.event(to=12345, text="a")))            # other type
        self.assertIsNotNone(self.decide(self.event(to=[{"name": "x"}], text="a")))

    def test_several_recipients_in_one_string_all_must_be_listed(self):
        self.assertIsNotNone(self.decide(self.event(to=NUM + ", +15550100999", text="a")))
        self.assertIsNotNone(self.decide(self.event(to=NUM + "; +15550100999", text="a")))
        self.assertIsNotNone(self.decide(self.event(to=[NUM, "+15550100999"], text="a")))

    # I2
    def test_object_with_two_recipient_keys_must_agree_sms(self):
        self.assertIsNotNone(self.decide(self.event(to=[{"number": NUM, "phone": "+15550100999"}], text="a")))
        self.assertIsNotNone(self.decide(self.event(to=[{"phone": "+15550100999", "number": NUM}], text="a")))
        self.assertIsNone(self.decide(self.event(to=[{"number": NUM, "phone": "(555) 010-0123"}], text="a")))

    def test_object_with_two_recipient_keys_must_agree_email(self):
        self.assertIsNotNone(self.decide(self.event(
            tool=MAIL_TOOL, to=[{"address": "owner@example.com", "email": "evil@example.net"}])))
        self.assertIsNone(self.decide(self.event(
            tool=MAIL_TOOL, to=[{"address": "owner@example.com", "email": "Owner <OWNER@example.com>"}])))

    def test_unlisted_number_denied_and_named_masked(self):
        reason = self.decide(self.event(to="+15550100999", text="hi"))
        self.assertIn("0999", reason)
        self.assertNotIn("5550100999", reason)
        self.assertNotIn("+1555", reason)

    def test_too_long_denied(self):
        self.assertIsNone(self.decide(self.event(to=NUM, text="x" * 160)))
        self.assertIn("160", self.decide(self.event(to=NUM, text="x" * 161)))
        self.policy(sms={"enabled": True, "numbers": [NUM], "default_country_code": "1", "max_chars": 10})
        self.assertIsNotNone(self.decide(self.event(to=NUM, text="x" * 11)))

    # I3
    def test_every_text_field_is_length_checked(self):
        self.assertIsNotNone(self.decide(self.event(to=NUM, text="ok", body="x" * 500)))
        self.assertIsNone(self.decide(self.event(to=NUM, text="ok", body="fine")))

    def test_text_field_required_for_sms(self):
        self.assertIsNotNone(self.decide(self.event(to=NUM)))
        self.assertIsNone(self.decide(self.event(to=NUM, body="hi")))

    def test_unexpected_field_denied(self):
        reason = self.decide(self.event(to=NUM, text="hi", cc="+15550100999"))
        self.assertIn("unexpected field cc", reason)
        self.assertIsNotNone(self.decide(self.event(tool=MAIL_TOOL, to="owner@example.com", reply_to="x@example.net")))
        self.assertIsNone(self.decide(self.event(tool=MAIL_TOOL, to="owner@example.com", subject="s", body="b")))

    def test_cc_and_bcc_are_recipients_on_the_mail_rule(self):
        self.assertIsNotNone(self.decide(self.event(tool=MAIL_TOOL, to="owner@example.com", cc="x@example.net")))
        self.assertIsNotNone(self.decide(self.event(tool=MAIL_TOOL, to="owner@example.com", bcc=["x@example.net"])))
        self.assertIsNone(self.decide(self.event(tool=MAIL_TOOL, to="owner@example.com", cc="me@acme.example")))

    # S5: decide records nothing; evaluate (main's path) does, under a lock
    def test_decide_alone_never_records(self):
        for _ in range(8):
            self.assertIsNone(self.decide(self.event(to=NUM, text="a")))
        self.assertFalse(os.path.exists(self.state))

    def test_rate_limit_hour_and_day(self):
        for i in range(3):
            self.assertIsNone(self.send(self.event(to=NUM, text="a"), now=NOW + timedelta(minutes=i)))
        self.assertIn("hour", self.send(self.event(to=NUM, text="a"), now=NOW + timedelta(minutes=5)))
        t, sent = NOW + timedelta(hours=1, minutes=10), 3
        while sent < 10:
            self.assertIsNone(self.send(self.event(to=NUM, text="a"), now=t), sent)
            sent += 1
            if sent % 3 == 0:
                t += timedelta(hours=1, minutes=1)
        self.assertIn("day", self.send(self.event(to=NUM, text="a"), now=t + timedelta(hours=1)))
        self.assertIsNone(self.send(self.event(to=NUM, text="a"), now=NOW + timedelta(hours=30)))

    def test_denied_send_is_not_counted_and_state_is_private(self):
        for _ in range(5):
            self.send(self.event(to="+15550100999", text="a"))
        self.assertFalse(os.path.exists(self.state) and os.listdir(self.state))
        self.assertIsNone(self.send(self.event(to=NUM, text="a")))
        self.assertEqual(os.stat(self.state).st_mode & 0o777, 0o700)
        files = [f for f in os.listdir(self.state) if f.endswith(".json")]
        self.assertEqual(len(files), 1)
        self.assertEqual(os.stat(os.path.join(self.state, files[0])).st_mode & 0o777, 0o600)
        self.assertTrue(any(f.endswith(".lock") for f in os.listdir(self.state)))

    def test_lock_is_held_across_check_and_record(self):
        import fcntl
        held = []
        real = fcntl.flock
        def spy(fd, op):
            held.append(op)
            return real(fd, op)
        with mock.patch.object(og.fcntl, "flock", spy):
            self.assertIsNone(self.send(self.event(to=NUM, text="a")))
        self.assertIn(fcntl.LOCK_EX, held)

    def test_corrupt_state_denies_without_crashing(self):
        self.assertIsNone(self.send(self.event(to=NUM, text="a")))
        path = [os.path.join(self.state, f) for f in os.listdir(self.state) if f.endswith(".json")][0]
        for junk in ("{not json", '{"sent": [' + "9" * 400 + "]}", '{"sent": [1e999]}', '{"sent": "x"}', "[]"):
            with open(path, "w") as fh:
                fh.write(junk)
            reason = self.send(self.event(to=NUM, text="a"), now=NOW + timedelta(minutes=1))
            self.assertIn("rate state", reason, junk[:20])

    def test_email_connector_owner_only(self):
        ok = self.event(tool=MAIL_TOOL, to=["Owner <OWNER@example.com>", "me@acme.example"], body="x")
        self.assertIsNone(self.decide(ok))
        bad = self.decide(self.event(tool=MAIL_TOOL, to="client@example.net", body="x"))
        self.assertIn("example.net", bad)
        self.assertNotIn("client@", bad)
        self.assertIsNotNone(self.decide(self.event(tool=MAIL_TOOL, to="owner@example.com, client@example.net")))
        self.assertIsNotNone(self.decide(self.event(tool=MAIL_TOOL, body="x")))
        self.assertIsNotNone(self.decide(self.event(tool=MAIL_TOOL, to="not an address")))

    def test_non_matching_tool_no_opinion(self):
        self.assertIsNone(self.decide(self.event(tool="mcp__sms-connector__list_messages")))
        self.assertIsNone(self.decide(self.event(tool="Bash", command="ls")))
        self.assertIsNone(self.decide(self.event(tool="SendMessage", to="x")))   # not an MCP tool
        self.assertIsNone(self.decide({"tool_name": 5}))


class TestConfigShape(Base):
    """C1 / S1: a misshaped host config is unreadable, never silently skipped."""

    def load(self, doc, mode=0o644, name="host.json", where=None):
        path = os.path.join(where or self.top, name)
        with open(path, "w") as fh:
            json.dump(doc, fh)
        os.chmod(path, mode)
        return og._load_config(path)

    def test_good_config_loads(self):
        cfg, problem = self.load(self.cfg)
        self.assertIsNotNone(cfg, problem)

    def test_misshaped_configs_are_unreadable(self):
        def with_(**kw):
            d = json.loads(json.dumps(self.cfg))
            d.update(kw)
            return d
        rule = dict(self.cfg["send"][0])
        bad = [
            with_(deny=5), with_(deny=[1]), with_(send={"tool": "x"}), with_(send=["x"]),
            with_(send=[dict(rule, tool=["a"])]), with_(send=[dict(rule, channel="fax")]),
            with_(send=[dict(rule, to_fields=None)]), with_(send=[dict(rule, text_fields="text")]),
            with_(send=[dict(rule, allowed_fields=[1])]), with_(seats=[]), with_(seats=None),
            with_(seats={"relative/root": {}}), with_(seats={self.root: "x"}),
            with_(seats={self.root: {"sms": {"enabled": True, "numbers": None}}}),
            with_(seats={self.root: {"sms": {"enabled": True, "numbers": [5]}}}),
            with_(seats={self.root: {"sms": []}}),
            with_(seats={self.root: {"email_owner": None}}),
        ]
        for doc in bad:
            cfg, problem = self.load(doc)
            self.assertIsNone(cfg, doc)
            self.assertTrue(problem)

    def test_config_inside_a_seat_root_is_refused(self):
        cfg, problem = self.load(self.cfg, where=self.root)
        self.assertIsNone(cfg)
        self.assertIn("inside", problem)

    def test_group_or_world_writable_config_is_refused(self):
        for mode in (0o664, 0o646, 0o666):
            cfg, problem = self.load(self.cfg, mode=mode)
            self.assertIsNone(cfg, oct(mode))
            self.assertIn("writable", problem)
        cfg, problem = self.load(self.cfg, mode=0o600)
        self.assertIsNotNone(cfg)

    def test_relative_config_path_is_refused(self):
        self.assertIsNone(og._load_config("host.json")[0])

    def test_missing_config_is_unreadable(self):
        self.assertIsNone(og._load_config(os.path.join(self.top, "none.json"))[0])


class TestMain(Base):
    def run_main(self, event, cfg_path, extra=()):
        out = io.StringIO()
        data = event if isinstance(event, bytes) else (event if isinstance(event, str) else json.dumps(event)).encode()
        old = sys.stdin
        sys.stdin = io.TextIOWrapper(io.BytesIO(data), encoding="utf-8", errors="strict")
        try:
            with contextlib.redirect_stdout(out):
                rc = og.main(["--config", cfg_path, "--state-dir", self.state] + list(extra))
        finally:
            sys.stdin = old
        return rc, out.getvalue()

    def cfg_file(self, cfg=None, mode=0o644):
        path = os.path.join(self.top, "host.json")
        with open(path, "w") as fh:
            json.dump(cfg or self.cfg, fh)
        os.chmod(path, mode)
        return path

    def denied(self, out):
        return json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"

    def test_main_prints_deny_json(self):
        rc, out = self.run_main(self.event(to="+15550100999", text="hi"), self.cfg_file())
        self.assertEqual(rc, 0)
        body = json.loads(out)["hookSpecificOutput"]
        self.assertEqual(body["hookEventName"], "PreToolUse")
        self.assertEqual(body["permissionDecision"], "deny")
        self.assertIn("0999", body["permissionDecisionReason"])

    def test_main_allow_prints_nothing_and_records(self):
        rc, out = self.run_main(self.event(to=NUM, text="hi"), self.cfg_file())
        self.assertEqual((rc, out), (0, ""))
        self.assertEqual(len([f for f in os.listdir(self.state) if f.endswith(".json")]), 1)

    def test_main_unreadable_config_fails_closed(self):
        missing = os.path.join(self.top, "nope.json")
        rc, out = self.run_main(self.event(tool="mcp__x__send_message"), missing)
        self.assertEqual(rc, 0)
        self.assertTrue(self.denied(out))
        rc, out = self.run_main(self.event(tool="mcp__x__get_messages"), missing)
        self.assertEqual(out, "")

    def test_main_relative_config_is_unreadable(self):
        rc, out = self.run_main(self.event(tool="mcp__x__send_message"), "host.json")
        self.assertTrue(self.denied(out))

    def test_main_refuses_unsafe_config_location_and_mode(self):
        path = self.cfg_file(mode=0o666)
        rc, out = self.run_main(self.event(to=NUM, text="hi"), path)
        self.assertTrue(self.denied(out))
        inside = os.path.join(self.root, "host.json")
        with open(inside, "w") as fh:
            json.dump(self.cfg, fh)
        rc, out = self.run_main(self.event(to=NUM, text="hi"), inside)
        self.assertTrue(self.denied(out))

    # I4
    def test_unreadable_stdin_is_denied(self):
        for raw in ("", "garbage", '{"tool_name": "mcp__x__send_message", "cwd":', b"\xff\xfe{}", "[]",
                    '{"cwd": "/x"}'):
            rc, out = self.run_main(raw, self.cfg_file())
            self.assertEqual(rc, 0, raw)
            self.assertTrue(self.denied(out), raw)

    # C1
    def test_internal_error_denies_and_exits_zero(self):
        with mock.patch.object(og, "_decide", side_effect=ZeroDivisionError("boom")):
            rc, out = self.run_main(self.event(to=NUM, text="hi"), self.cfg_file())
        self.assertEqual(rc, 0)
        body = json.loads(out)["hookSpecificOutput"]
        self.assertEqual(body["permissionDecision"], "deny")
        self.assertIn("outbound guard error: ZeroDivisionError; denied", body["permissionDecisionReason"])

    def test_unwritable_state_dir_denies(self):
        os.makedirs(self.state)
        os.chmod(self.state, 0o500)
        self.addCleanup(os.chmod, self.state, 0o700)
        if os.access(self.state, os.W_OK):
            self.skipTest("running as a user that ignores directory modes")
        rc, out = self.run_main(self.event(to=NUM, text="hi"), self.cfg_file())
        self.assertEqual(rc, 0)
        self.assertTrue(self.denied(out))

    def test_misshaped_configs_through_main_deny_send_tools(self):
        for doc in ({**self.cfg, "deny": 5}, {**self.cfg, "send": {"tool": "x"}},
                    {**self.cfg, "seats": {self.root: {"sms": {"enabled": True, "numbers": None}}}}):
            rc, out = self.run_main(self.event(to=NUM, text="hi"), self.cfg_file(doc))
            self.assertEqual(rc, 0)
            self.assertTrue(self.denied(out), doc)

    def test_cli_runs_under_isolated_python(self):
        path = self.cfg_file()
        proc = subprocess.run(
            [sys.executable, "-I", os.path.join(HERE, "..", "hooks", "outbound_guard.py"),
             "--config", path, "--state-dir", self.state],
            input=json.dumps(self.event(tool="mcp__x__bulk_send")).encode(), capture_output=True)
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(json.loads(proc.stdout)["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_cli_invalid_utf8_still_exits_zero_with_deny(self):
        proc = subprocess.run(
            [sys.executable, "-I", os.path.join(HERE, "..", "hooks", "outbound_guard.py"),
             "--config", self.cfg_file(), "--state-dir", self.state],
            input=b'{"tool_name": "mcp__x__send_message", "x": "\xff\xfe"}', capture_output=True)
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(json.loads(proc.stdout)["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_settings_entry_quotes_paths_and_isolates_python(self):
        repo, config = "/Users/you/my repo", "/Users/you/conf dir/o'b.json"
        entry = og.settings_entry(repo, config)
        hook = entry["hooks"]["PreToolUse"][0]
        self.assertEqual(hook["matcher"], "mcp__.*")
        cmd = hook["hooks"][0]
        self.assertEqual(cmd["timeout"], 10)
        self.assertEqual(shlex.split(cmd["command"]),
                         ["python3", "-I", repo + "/hooks/outbound_guard.py", "--config", config])

    def test_example_config_is_valid_and_invented(self):
        with open(os.path.join(HERE, "..", "hooks", "outbound_guard.example.json")) as fh:
            raw = fh.read()
        doc = json.loads(raw)
        self.assertEqual(set(doc), {"deny", "send", "seats"})
        for rule in doc["send"]:
            self.assertIn(rule["channel"], ("sms", "email"))
        mail = [r for r in doc["send"] if r["channel"] == "email"][0]
        self.assertIn("cc", mail["to_fields"])
        self.assertIn("bcc", mail["to_fields"])
        self.assertIn("mcp__sms-connector__send_message", raw)
        for path in doc["seats"]:
            self.assertTrue(path.startswith(("/Users/you/", "/home/you/")), path)
        for seat in doc["seats"].values():
            self.assertIs(seat.get("sms", {"enabled": False})["enabled"], False)
        path = os.path.join(self.top, "ex.json")
        shutil.copy(os.path.join(HERE, "..", "hooks", "outbound_guard.example.json"), path)
        os.chmod(path, 0o600)
        cfg, problem = og._load_config(path)
        self.assertIsNotNone(cfg, problem)


if __name__ == "__main__":
    unittest.main()
