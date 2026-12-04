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
NUM2 = "+15550100124"


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.top = os.path.realpath(tmp.name)
        self.root = os.path.join(self.top, "acme")
        self.state = os.path.join(self.top, "state")
        os.makedirs(self.root)
        # The seat comes from the session's project root, as Claude Code sets it for a hook. The
        # patch also hides any value the test runner itself inherited.
        env = mock.patch.dict(os.environ, {"CLAUDE_PROJECT_DIR": self.root})
        env.start()
        self.addCleanup(env.stop)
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

    def project(self, path):
        """Set (or, with None, unset) the session's CLAUDE_PROJECT_DIR for the rest of the test."""
        if path is None:
            os.environ.pop("CLAUDE_PROJECT_DIR", None)
        else:
            os.environ["CLAUDE_PROJECT_DIR"] = path

    def recorded(self):
        """The timestamps in the seat's rate state, or [] when nothing was recorded."""
        if not os.path.isdir(self.state):
            return []
        files = [f for f in os.listdir(self.state) if f.endswith(".json")]
        if not files:
            return []
        with open(os.path.join(self.state, files[0])) as fh:
            return json.load(fh)["sent"]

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

    def test_no_seat_for_project_dir_denied(self):
        self.project(self.top)
        reason = self.decide(self.event(cwd=self.top, to=NUM, text="hi"))
        self.assertIn("no seat config: outbound sends are off here", reason)

    # OG-3: the event's cwd follows the agent's own `cd`, so it never picks the seat
    def test_seat_comes_from_project_dir_not_cwd(self):
        self.project(self.top)        # a session started outside every seat, then cd'd into one
        reason = self.decide(self.event(cwd=self.root, to=NUM, text="hi"))
        self.assertIn("no seat config", reason)
        self.project(self.root)       # a seat's own session that cd'd out of it keeps its seat
        self.assertIsNone(self.decide(self.event(cwd=self.top, to=NUM, text="hi")))
        ev = self.event(to=NUM, text="hi")
        del ev["cwd"]                 # and needs no cwd at all
        self.assertIsNone(self.decide(ev))

    def test_cd_into_a_more_permissive_nested_seat_does_not_widen(self):
        inner = os.path.join(self.root, "inner")
        os.makedirs(inner)
        self.policy(sms={"enabled": False, "numbers": [NUM]})
        self.cfg["seats"][inner] = {"sms": {"enabled": True, "numbers": [NUM]}}
        self.assertIn("not enabled", self.decide(self.event(cwd=inner, to=NUM, text="hi")))

    def test_project_dir_missing_empty_or_relative_denied(self):
        for value in (None, "", "acme", "./acme"):
            with self.subTest(value=value):
                self.project(value)
                reason = self.decide(self.event(to=NUM, text="hi"))
                self.assertIn("CLAUDE_PROJECT_DIR", reason)
                self.assertIn("no seat", reason)
                reason = self.decide(self.event(tool=MAIL_TOOL, to="owner@example.com"))
                self.assertIn("CLAUDE_PROJECT_DIR", reason)
        # A tool with no send rule is judged by its name alone, seat or not.
        self.project(None)
        self.assertIn("no send rule", self.decide(self.event(tool="mcp__other__send_text", to=NUM)))
        self.assertIsNone(self.decide(self.event(tool="mcp__other__get_thread")))

    def test_longest_root_wins(self):
        inner = os.path.join(self.root, "inner")
        os.makedirs(inner)
        self.cfg["seats"][inner] = {"sms": {"enabled": False, "numbers": [NUM]}}
        self.project(inner)
        self.assertIn("not enabled", self.decide(self.event(cwd=inner, to=NUM, text="hi")))
        self.project(self.root)
        self.assertIsNone(self.decide(self.event(to=NUM, text="hi")))

    # OG-4 (b): a sibling whose name starts with a seat's name is not inside that seat
    def test_prefix_sibling_does_not_get_the_seats_policy(self):
        sibling = self.root + "-two"
        os.makedirs(sibling)
        self.project(sibling)
        self.assertIn("no seat config", self.decide(self.event(cwd=sibling, to=NUM, text="hi")))
        self.cfg["seats"][sibling] = {"sms": {"enabled": False, "numbers": [NUM]}}
        self.assertIn("not enabled", self.decide(self.event(cwd=sibling, to=NUM, text="hi")))
        self.project(self.root)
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

    # OG-2: a recipient object carries a recipient and, at most, a display name
    def test_recipient_object_keys_outside_the_known_set_are_denied(self):
        for extra in ({"cc": "+15550100999"}, {"bcc": ["+15550100999"]}, {"text": "x" * 1000},
                      {"fallback": "+15550100999"}, {"media_url": "https://example.com/a.png"}):
            with self.subTest(extra=extra):
                reason = self.decide(self.event(to=[dict({"number": NUM}, **extra)], text="hi"))
                self.assertIn("a recipient object carries a field the guard does not check", reason)
                self.assertIn(next(iter(extra)), reason)
                self.assertNotIn("0999", reason)
        self.assertIsNone(self.decide(self.event(to=[{"number": NUM, "name": "Pat"}], text="hi")))
        self.assertIsNone(self.decide(self.event(to={"phone": NUM, "name": "Pat"}, text="hi")))
        self.assertIsNotNone(self.decide(self.event(to=[{"number": NUM, "name": {"cc": "x"}}], text="hi")))
        # A name is a display name only: nothing in it can read as another address or a header.
        for name in ("evil@example.net", "Pat <x@example.net>", "Lee, Pat", "a;b", 'Pat "x"', "Pat\r\nBcc: x",
                     "Pat\x00", "Pat\x7f"):
            with self.subTest(name=name):
                reason = self.decide(self.event(to=[{"number": NUM, "name": name}], text="hi"))
                self.assertIn("name", reason)
                reason = self.decide(self.event(tool=MAIL_TOOL, to=[{"email": "owner@example.com", "name": name}]))
                self.assertIn("name", reason)
        self.assertIsNone(self.decide(self.event(to=[{"number": NUM, "name": "Pat O'Lee-Smith (ops)"}], text="hi")))
        for to in ([{"email": "owner@example.com", "cc": "evil@example.net"}],
                   {"address": "owner@example.com", "bcc": ["evil@example.net"]}):
            with self.subTest(to=to):
                self.assertIn("does not check", self.decide(self.event(tool=MAIL_TOOL, to=to)))
        self.assertIsNone(self.decide(self.event(tool=MAIL_TOOL, to=[{"email": "owner@example.com",
                                                                      "name": "Owner"}])))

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
        reason = self.decide(self.event(to=NUM, text="x" * 161))
        self.assertIn("160", reason)
        # OG-8: the limit is in characters; nothing here promises a single SMS segment
        self.assertNotIn("one segment", reason)
        self.assertIn("characters, not SMS segments", reason)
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

    # OG-1: the caps count texts, and every recipient entry in a call is one text
    def test_rate_cap_counts_texts_not_calls(self):
        self.policy(sms={"enabled": True, "numbers": [NUM, NUM2], "per_hour": 3})
        reason = self.send(self.event(to=[NUM, NUM2, NUM, NUM2], text="a"))
        self.assertIn("hour", reason)
        self.assertIn("would send 4 more", reason)
        self.assertEqual(self.recorded(), [])
        # Repeats count, and so does every recipient field the rule names.
        self.assertIn("hour", self.send(self.event(to=NUM, recipients=[NUM] * 3, text="a")))
        self.assertIn("hour", self.send(self.event(to="%s, %s, %s; %s" % (NUM, NUM, NUM2, NUM), text="a")))
        self.assertEqual(self.recorded(), [])
        for i in range(3):
            self.assertIsNone(self.send(self.event(to=[NUM], text="a"), now=NOW + timedelta(minutes=i)), i)
        self.assertIn("hour", self.send(self.event(to=[NUM], text="a"), now=NOW + timedelta(minutes=5)))
        self.assertEqual(len(self.recorded()), 3)

    def test_one_call_records_one_entry_per_text(self):
        self.policy(sms={"enabled": True, "numbers": [NUM, NUM2], "per_hour": 3})
        self.assertIsNone(self.send(self.event(to=[NUM, NUM2], text="a")))
        self.assertEqual(len(self.recorded()), 2)
        self.assertIn("hour", self.send(self.event(to=[NUM, NUM2], text="a"), now=NOW + timedelta(minutes=1)))
        self.assertIsNone(self.send(self.event(to=NUM, text="a"), now=NOW + timedelta(minutes=2)))
        self.assertEqual(len(self.recorded()), 3)
        self.assertIn("hour", self.send(self.event(to=NUM, text="a"), now=NOW + timedelta(minutes=3)))

    def test_day_cap_counts_texts(self):
        self.policy(sms={"enabled": True, "numbers": [NUM], "per_hour": 50, "per_day": 5})
        self.assertIn("day", self.send(self.event(to=[NUM] * 6, text="a")))
        self.assertIsNone(self.send(self.event(to=[NUM] * 5, text="a")))
        self.assertIn("day", self.send(self.event(to=NUM, text="a"), now=NOW + timedelta(hours=2)))
        self.assertEqual(len(self.recorded()), 5)

    # OG-4 (a): the re-check under the lock is what stops two sessions both taking the last slot
    def test_concurrent_sends_take_exactly_the_cap(self):
        import threading
        callers = 12
        gate = threading.Barrier(callers, timeout=20)
        real_lock = og._lock

        def lock_after_everyone_checked(fd):
            gate.wait()       # every caller has passed the unlocked check before any takes the lock
            return real_lock(fd)
        results = []

        def one():
            results.append(og.evaluate(self.event(to=NUM, text="a"), self.cfg, self.state, NOW))
        with mock.patch.object(og, "_lock", lock_after_everyone_checked):
            threads = [threading.Thread(target=one) for _ in range(callers)]
            for th in threads:
                th.start()
            for th in threads:
                th.join(30)
        self.assertEqual(len(results), callers)
        self.assertEqual(sum(1 for r in results if r is None), 3, results)
        self.assertTrue(all("hour" in r for r in results if r is not None), results)
        self.assertEqual(len(self.recorded()), 3)

    def test_concurrent_hook_processes_take_exactly_the_cap(self):
        # The reviewer's shape: parallel hook processes against one state dir, a cap of 3.
        path = os.path.join(self.top, "host.json")
        with open(path, "w") as fh:
            json.dump(self.cfg, fh)
        os.chmod(path, 0o600)
        cmd = [sys.executable, "-I", os.path.join(HERE, "..", "hooks", "outbound_guard.py"),
               "--config", path, "--state-dir", self.state]
        data = json.dumps(self.event(to=NUM, text="a")).encode()
        procs = [subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, env=dict(os.environ)) for _ in range(8)]
        outs = []
        for p in procs:
            with p:
                out, _ = p.communicate(data, timeout=60)
            outs.append(out)
        self.assertEqual(sum(1 for o in outs if not o.strip()), 3, outs)
        self.assertEqual(len(self.recorded()), 3)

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
        self.assertTrue(any(op & fcntl.LOCK_EX for op in held), held)
        self.assertTrue(all(op & fcntl.LOCK_NB for op in held), held)   # never an unbounded wait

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

    # I3: reply, forward and routing tools take recipients from content or reroute future mail
    def test_reply_forward_routing_without_a_rule_are_denied(self):
        for tool in ("mcp__mail-connector__reply_to_message", "mcp__mail-connector__forward_message",
                     "mcp__mail-connector__update_routing", "mcp__mail-connector__set_forwarding",
                     "mcp__x__ReplyAll", "mcp__x__auto-forward", "mcp__x__RoutingRules"):
            with self.subTest(tool=tool):
                self.assertIn("no send rule", self.decide(self.event(tool=tool)))
                self.assertIn("fail closed", self.decide(self.event(tool=tool), cfg=None))

    # I6: tool part parsing and case
    def test_tool_part_is_everything_after_the_server(self):
        self.assertIn("no send rule", self.decide(self.event(tool="mcp__x__send__now")))
        self.assertIsNotNone(self.decide(self.event(tool="mcp__x__send__now"), cfg=None))
        self.assertIn("never allowed", self.decide(self.event(tool="mcp__x__list__campaigns")))

    def test_host_lists_match_case_insensitively(self):
        self.cfg["deny"] = ["MCP__X__Delete_*"]
        self.assertIn("deny list", self.decide(self.event(tool="mcp__x__delete_thread")))
        self.cfg["deny"] = ["mcp__x__delete_*"]
        self.assertIn("deny list", self.decide(self.event(tool="mcp__X__DELETE_Thread")))
        self.cfg["deny"] = []
        self.cfg["allow"] = ["MCP__SMS__Get_SMS_History"]
        self.assertIsNone(self.decide(self.event(tool="mcp__sms__get_sms_history")))
        self.cfg["allow"] = ["mcp__sms__get_sms_history"]
        self.assertIsNone(self.decide(self.event(tool="mcp__SMS__Get_Sms_History")))

    READS = ("mcp__sms__get_sms_history", "mcp__x__get_status_msg", "mcp__x__uses_end_date",
             "mcp__gmail__get_sender_profile")

    def test_read_tools_are_denied_unless_allow_listed(self):
        for tool in self.READS:
            with self.subTest(tool=tool):
                self.assertIn("no send rule", self.decide(self.event(tool=tool)))
        self.cfg["allow"] = list(self.READS)
        for tool in self.READS:
            with self.subTest(tool=tool):
                self.assertIsNone(self.decide(self.event(tool=tool)))
                # Only the exact name: a sibling tool is still judged by its name.
                self.assertIsNotNone(self.decide(self.event(tool=tool + "_now")))

    def test_allow_never_exempts_the_always_denied(self):
        self.cfg["allow"] = ["mcp__x__list_campaigns", "mcp__x__list_subscribers", "mcp__x__bulk_lookup"]
        for tool in self.cfg["allow"]:
            with self.subTest(tool=tool):
                self.assertIn("never allowed", self.decide(self.event(tool=tool)))

    def test_allow_does_not_override_deny_or_a_send_rule(self):
        self.cfg["allow"] = ["mcp__sms-connector__send_message", "mcp__x__get_sms_history"]
        self.cfg["deny"] = ["mcp__x__get_sms_history"]
        self.assertIn("deny list", self.decide(self.event(tool="mcp__x__get_sms_history")))
        # The send rule still applies: an unlisted number is refused.
        self.assertIn("not in", self.decide(self.event(to="+15550100999", text="hi")))

    def test_unreadable_config_has_no_allow_list(self):
        for tool in self.READS:
            self.assertIn("fail closed", self.decide(self.event(tool=tool), cfg=None))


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
        cfg, problem = self.load(dict(self.cfg, allow=["mcp__sms-connector__get_sms_history"]))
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
            with_(allow="mcp__x__get_sms_history"), with_(allow=[1]), with_(allow={"a": 1}),
            with_(allow=None),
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

    def reason(self, out):
        return json.loads(out)["hookSpecificOutput"]["permissionDecisionReason"]

    # Minor 2: the deny says WHY the config was not used
    def test_unusable_config_deny_names_its_cause(self):
        def write(path, doc, mode):
            with open(path, "w") as fh:
                json.dump(doc, fh)
            os.chmod(path, mode)
            return path
        causes = [
            (write(os.path.join(self.top, "group.json"), self.cfg, 0o664), "writable by group or others"),
            (write(os.path.join(self.root, "host.json"), self.cfg, 0o600), "inside a seat root"),
            (write(os.path.join(self.top, "bad.json"), {**self.cfg, "allow": 5}, 0o600), "misshaped"),
            (os.path.join(self.top, "nope.json"), "unreadable"),
            ("host.json", "not absolute"),
        ]
        for path, cause in causes:
            with self.subTest(cause=cause):
                rc, out = self.run_main(self.event(to=NUM, text="hi"), path)
                self.assertEqual(rc, 0)
                self.assertTrue(self.denied(out))
                self.assertIn(cause, self.reason(out))
                self.assertIn("fail closed", self.reason(out))

    def test_malformed_allow_through_main_denies_send_shaped_reads(self):
        path = self.cfg_file({**self.cfg, "allow": "mcp__sms__get_sms_history"}, mode=0o600)
        rc, out = self.run_main(self.event(tool="mcp__sms__get_sms_history"), path)
        self.assertTrue(self.denied(out))
        path = self.cfg_file({**self.cfg, "allow": ["mcp__sms__get_sms_history"]}, mode=0o600)
        rc, out = self.run_main(self.event(tool="mcp__sms__get_sms_history"), path)
        self.assertEqual((rc, out), (0, ""))

    # I6 / final wave: a held lock denies within the bound instead of outliving the hook timeout
    def test_held_lock_denies_within_the_bound(self):
        import fcntl
        import time
        os.makedirs(self.state, mode=0o700)
        fd = os.open(os.path.join(self.state, "outbound.lock"), os.O_CREAT | os.O_RDWR, 0o600)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX)
        start = time.monotonic()
        rc, out = self.run_main(self.event(to=NUM, text="hi"), self.cfg_file(mode=0o600))
        took = time.monotonic() - start
        self.assertEqual(rc, 0)
        self.assertTrue(self.denied(out))
        self.assertIn("rate state is locked", self.reason(out))
        self.assertGreaterEqual(took, og.LOCK_WAIT_SECONDS * 0.9)
        self.assertLess(took, og.LOCK_WAIT_SECONDS + 2)
        self.assertLess(og.LOCK_WAIT_SECONDS, og.HOOK_TIMEOUT_SECONDS / 2)
        self.assertEqual([f for f in os.listdir(self.state) if f.endswith(".json")], [])   # not counted
        fcntl.flock(fd, fcntl.LOCK_UN)
        rc, out = self.run_main(self.event(to=NUM, text="hi"), self.cfg_file(mode=0o600))
        self.assertEqual((rc, out), (0, ""))

    # I2: a broken guard.py must not turn the hook into a non-blocking crash
    def test_import_failure_denies(self):
        kit = os.path.join(self.top, "kit")
        os.makedirs(os.path.join(kit, "hooks"))
        os.makedirs(os.path.join(kit, "notices"))
        shutil.copy(os.path.join(HERE, "..", "hooks", "outbound_guard.py"), os.path.join(kit, "hooks"))
        with open(os.path.join(kit, "notices", "guard.py"), "w") as fh:
            fh.write("def normalize_address(s:\n    return s\n")
        for tool in ("mcp__sms-connector__send_message", "mcp__x__get_messages"):
            with self.subTest(tool=tool):
                proc = subprocess.run(
                    [sys.executable, "-I", os.path.join(kit, "hooks", "outbound_guard.py"),
                     "--config", self.cfg_file(mode=0o600), "--state-dir", self.state],
                    input=json.dumps(self.event(tool=tool, to=NUM, text="hi")).encode(), capture_output=True)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                body = json.loads(proc.stdout)["hookSpecificOutput"]
                self.assertEqual(body["permissionDecision"], "deny")
                self.assertIn("SyntaxError", body["permissionDecisionReason"])
                self.assertIn("denied", body["permissionDecisionReason"])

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
        self.assertEqual(set(hook), {"matcher", "hooks"})
        cmd = hook["hooks"][0]
        self.assertEqual(cmd["timeout"], og.HOOK_TIMEOUT_SECONDS)
        self.assertEqual(cmd["timeout"], 10)
        # A hook that times out or cannot start blocks the call instead of letting it through.
        self.assertEqual(cmd["onFailure"], "block")
        self.assertEqual(shlex.split(cmd["command"]),
                         ["python3", "-I", repo + "/hooks/outbound_guard.py", "--config", config])

    def test_example_config_is_valid_and_invented(self):
        with open(os.path.join(HERE, "..", "hooks", "outbound_guard.example.json")) as fh:
            raw = fh.read()
        doc = json.loads(raw)
        self.assertEqual(set(doc), {"allow", "deny", "send", "seats"})
        self.assertEqual(doc["allow"], [])       # nothing exempted until the owner names a read tool
        # The connector verbs the docs tell owners to deny, and what the hook makes of each.
        for glob, tool in (("mcp__mail-connector__reply_*", "mcp__mail-connector__reply_to_message"),
                           ("mcp__mail-connector__*forward*", "mcp__mail-connector__set_forwarding"),
                           ("mcp__mail-connector__*routing*", "mcp__mail-connector__update_routing")):
            self.assertIn(glob, doc["deny"])
            self.assertIn("deny list", og.decide({"tool_name": tool, "cwd": self.root, "tool_input": {}},
                                                 doc, self.state, NOW))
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
