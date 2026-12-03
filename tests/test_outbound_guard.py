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
import subprocess
import sys
import tempfile
import unittest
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
        self.seat = os.path.join(self.root, "seat")
        self.state = os.path.join(self.top, "state")
        os.makedirs(os.path.join(self.seat, "context"))
        self.cfg = {
            "deny": [],
            "send": [
                {"tool": "mcp__sms-connector__send_*", "channel": "sms",
                 "to_fields": ["to", "recipients"], "text_fields": ["text", "body"]},
                {"tool": MAIL_TOOL, "channel": "email", "to_fields": ["to"],
                 "text_fields": ["body"]},
            ],
            "seats": {self.root: self.seat},
        }
        self.write_seat(sms={"enabled": True, "default_country_code": "1"})

    def write_seat(self, sms=None, recipients=None):
        notices = {"sms": sms} if sms is not None else {}
        rec = {"owner": ["owner@example.com"], "owner_other": ["me@acme.example"],
               "sms_numbers": [NUM]}
        rec.update(recipients or {})
        for name, doc in (("notices.json", notices), ("recipients.json", rec)):
            with open(os.path.join(self.seat, "context", name), "w") as fh:
                json.dump(doc, fh)

    def event(self, tool=SMS_TOOL, cwd=None, **tool_input):
        return {"tool_name": tool, "cwd": cwd or self.root, "tool_input": tool_input}

    def decide(self, event, now=NOW, cfg="default"):
        cfg = self.cfg if cfg == "default" else cfg
        return og.decide(event, cfg, self.state, now)


class TestGuard(Base):
    def test_campaign_tool_always_denied_even_without_config(self):
        for tool in ("mcp__x__send_campaign", "mcp__x__create_campaign_now", "mcp__x__bulk_sms",
                     "mcp__x__broadcast", "mcp__x__subscribe_user", "mcp__x__start_campaign"):
            self.assertIsNotNone(self.decide(self.event(tool=tool), cfg=None), tool)
            self.assertIsNotNone(self.decide(self.event(tool=tool)), tool)

    def test_unreadable_config_fails_closed_for_send_tools_only(self):
        self.assertIsNotNone(self.decide(self.event(tool="mcp__x__send_message"), cfg=None))
        self.assertIsNotNone(self.decide(self.event(tool="mcp__x__post_sms"), cfg=None))
        self.assertIsNotNone(self.decide(self.event(tool="mcp__x__text_message_user"), cfg=None))
        self.assertIsNone(self.decide(self.event(tool="mcp__x__get_messages"), cfg=None))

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
        inner_seat = os.path.join(self.top, "seat2")
        os.makedirs(os.path.join(inner_seat, "context"))
        os.makedirs(inner)
        with open(os.path.join(inner_seat, "context", "notices.json"), "w") as fh:
            json.dump({"sms": {"enabled": False}}, fh)
        with open(os.path.join(inner_seat, "context", "recipients.json"), "w") as fh:
            json.dump({"sms_numbers": [NUM]}, fh)
        self.cfg["seats"][inner] = inner_seat
        self.assertIn("not enabled", self.decide(self.event(cwd=inner, to=NUM, text="hi")))
        self.assertIsNone(self.decide(self.event(to=NUM, text="hi")))

    def test_sms_disabled_denied(self):
        for sms in (None, {"enabled": False}, {"enabled": "yes"}):
            self.write_seat(sms=sms)
            self.assertIsNotNone(self.decide(self.event(to=NUM, text="hi")), sms)

    def test_phone_spellings(self):
        for spelling in ("(555) 010-0123", "+1 555-010-0123", NUM, "555.010.0123"):
            self.assertIsNone(self.decide(self.event(to=spelling, text="hi"), now=NOW + timedelta(days=len(spelling))),
                              spelling)
        self.write_seat(sms={"enabled": True})
        self.assertIsNotNone(self.decide(self.event(to="555-0123", text="hi")))
        self.assertIsNotNone(self.decide(self.event(to="5550100123", text="hi")))
        self.assertIsNone(self.decide(self.event(to="+1 555 010 0123", text="hi"),
                                      now=NOW + timedelta(days=99)))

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
        self.assertIsNone(self.decide(self.event(to=NUM, text="a"), now=NOW))
        self.assertIsNone(self.decide(self.event(to=[NUM], text="a"), now=NOW + timedelta(days=1)))
        self.assertIsNone(self.decide(self.event(to=[{"phone": NUM}], text="a"), now=NOW + timedelta(days=2)))
        self.assertIsNone(self.decide(self.event(to=[{"number": NUM}], text="a"), now=NOW + timedelta(days=3)))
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

    def test_unlisted_number_denied_and_named_masked(self):
        reason = self.decide(self.event(to="+15550100999", text="hi"))
        self.assertIn("0999", reason)
        self.assertNotIn("5550100999", reason)
        self.assertNotIn("+1555", reason)

    def test_too_long_denied(self):
        self.assertIsNone(self.decide(self.event(to=NUM, text="x" * 160)))
        self.assertIn("160", self.decide(self.event(to=NUM, text="x" * 161), now=NOW + timedelta(days=1)))
        self.write_seat(sms={"enabled": True, "max_chars": 10})
        self.assertIsNotNone(self.decide(self.event(to=NUM, text="x" * 11), now=NOW + timedelta(days=2)))

    def test_text_field_required_for_sms(self):
        self.assertIsNotNone(self.decide(self.event(to=NUM)))
        self.assertIsNone(self.decide(self.event(to=NUM, body="hi")))

    def test_rate_limit_hour_and_day(self):
        for i in range(3):
            self.assertIsNone(self.decide(self.event(to=NUM, text="a"), now=NOW + timedelta(minutes=i)))
        reason = self.decide(self.event(to=NUM, text="a"), now=NOW + timedelta(minutes=5))
        self.assertIn("hour", reason)
        # an hour later the hourly window has room again; the daily cap (10) takes over
        t = NOW + timedelta(hours=1, minutes=10)
        sent = 3
        while sent < 10:
            self.assertIsNone(self.decide(self.event(to=NUM, text="a"), now=t), sent)
            sent += 1
            if sent % 3 == 0:
                t += timedelta(hours=1, minutes=1)
        self.assertIn("day", self.decide(self.event(to=NUM, text="a"), now=t + timedelta(hours=1)))
        # after 24 h from the first sends the day is clear again
        self.assertIsNone(self.decide(self.event(to=NUM, text="a"), now=NOW + timedelta(hours=30)))

    def test_denied_send_is_not_counted_and_state_is_private(self):
        for _ in range(5):
            self.decide(self.event(to="+15550100999", text="a"))
        self.assertFalse(os.path.exists(self.state) and os.listdir(self.state))
        self.assertIsNone(self.decide(self.event(to=NUM, text="a")))
        files = os.listdir(self.state)
        self.assertEqual(len(files), 1)
        self.assertEqual(os.stat(os.path.join(self.state, files[0])).st_mode & 0o777, 0o600)

    def test_corrupt_state_denies_without_crashing(self):
        self.assertIsNone(self.decide(self.event(to=NUM, text="a")))
        path = os.path.join(self.state, os.listdir(self.state)[0])
        with open(path, "w") as fh:
            fh.write("{not json")
        reason = self.decide(self.event(to=NUM, text="a"), now=NOW + timedelta(minutes=1))
        self.assertIn("rate state", reason)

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
        self.assertIsNone(self.decide({"tool_name": 5}))


class TestMain(Base):
    def run_main(self, event, cfg_path, extra=()):
        out = io.StringIO()
        stdin = io.StringIO(event if isinstance(event, str) else json.dumps(event))
        old = sys.stdin
        sys.stdin = stdin
        try:
            with contextlib.redirect_stdout(out):
                rc = og.main(["--config", cfg_path, "--state-dir", self.state] + list(extra))
        finally:
            sys.stdin = old
        return rc, out.getvalue()

    def cfg_file(self):
        path = os.path.join(self.top, "host.json")
        with open(path, "w") as fh:
            json.dump(self.cfg, fh)
        return path

    def test_main_prints_deny_json(self):
        rc, out = self.run_main(self.event(to="+15550100999", text="hi"), self.cfg_file())
        self.assertEqual(rc, 0)
        body = json.loads(out)["hookSpecificOutput"]
        self.assertEqual(body["hookEventName"], "PreToolUse")
        self.assertEqual(body["permissionDecision"], "deny")
        self.assertIn("0999", body["permissionDecisionReason"])

    def test_main_allow_prints_nothing(self):
        rc, out = self.run_main(self.event(to=NUM, text="hi"), self.cfg_file())
        self.assertEqual((rc, out), (0, ""))

    def test_main_unreadable_config_fails_closed(self):
        missing = os.path.join(self.top, "nope.json")
        rc, out = self.run_main(self.event(tool="mcp__x__send_message"), missing)
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out)["hookSpecificOutput"]["permissionDecision"], "deny")
        rc, out = self.run_main(self.event(tool="mcp__x__get_messages"), missing)
        self.assertEqual(out, "")

    def test_main_relative_config_is_unreadable(self):
        rc, out = self.run_main(self.event(tool="mcp__x__send_message"), "host.json")
        self.assertIn("deny", out)

    def test_main_garbled_stdin(self):
        rc, out = self.run_main('{"tool_name": "mcp__x__send_message", "cwd":', self.cfg_file())
        self.assertIn("deny", out)
        rc, out = self.run_main("garbage", self.cfg_file())
        self.assertEqual((rc, out), (0, ""))

    def test_cli_runs_under_isolated_python(self):
        path = self.cfg_file()
        proc = subprocess.run(
            [sys.executable, "-I", os.path.join(HERE, "..", "hooks", "outbound_guard.py"),
             "--config", path, "--state-dir", self.state],
            input=json.dumps(self.event(tool="mcp__x__bulk_send")), capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(json.loads(proc.stdout)["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_example_config_is_valid_and_invented(self):
        with open(os.path.join(HERE, "..", "hooks", "outbound_guard.example.json")) as fh:
            raw = fh.read()
        doc = json.loads(raw)
        self.assertEqual(set(doc), {"deny", "send", "seats"})
        for rule in doc["send"]:
            self.assertIn(rule["channel"], ("sms", "email"))
        self.assertIn("mcp__sms-connector__send_message", raw)
        for path in list(doc["seats"]) + list(doc["seats"].values()):
            self.assertTrue(path.startswith(("/Users/you/", "/home/you/")), path)


if __name__ == "__main__":
    unittest.main()
