#!/usr/bin/env python3
"""``notices/guard.py``: who a seat may mail, which kinds each audience gets, and the client leak check."""
import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)

from notices import guard, mask  # noqa: E402

TEMPLATE_SENDERS = os.path.join(ROOT, "templates", "pm-project", "context", "senders.md")
TEMPLATE_HEADING = "## Allowlisted (intake-eligible)"

RECIPIENTS = {
    "owner": ["owner@example.com"],
    "owner_other": ["owner2@example.net"],
    "correspondents": ["pat@acme.example"],
    "clients": ["security@acme.example"],
    "client_senders_file": "context/senders.md",
    "agents": ["claude-dev@example.com"],
    "always_cc": "boss@example.com",
    "sms_numbers": ["+15550100"],          # a retired key: ignored like any unknown one
    "some_future_key": 1,
}

SENDERS = """# Senders

## Allowlisted

| Address | Note |
|---|---|
| Lee@Acme.Example | main contact |
| <!-- addr --> | placeholder |
| not an address | skipped |
| `ops@acme.example` | ticks |

## Blocked

| bad@acme.example | x |
"""


APPROVED_SEAT = "2026-12-03T17:20Z seat"
APPROVED_MAIL = "2026-12-03T17:20Z mail:<abc123@example.com>"


def make_seat(recipients=RECIPIENTS, senders=SENDERS, raw=None):
    d = tempfile.mkdtemp(prefix="guard-test-")
    os.makedirs(os.path.join(d, "context"))
    with open(os.path.join(d, "context", "recipients.json"), "w") as f:
        f.write(raw if raw is not None else json.dumps(recipients))
    if senders is not None:
        with open(os.path.join(d, "context", "senders.md"), "w") as f:
            f.write(senders)
    return d


class GuardTests(unittest.TestCase):
    def setUp(self):
        self.rec = guard.load_recipients(make_seat())

    def check(self, to, kind, text="hello", cc=(), approved=None, settings=None):
        return guard.check_send(self.rec, settings or {}, list(to), list(cc), kind, text, approved)

    def test_owner_default_ok_and_always_cc_added(self):
        r = self.check(["owner@example.com"], "findings")
        self.assertTrue(r.ok, r.reasons)
        self.assertEqual(r.audience, "owner")
        self.assertEqual(r.cc, ["boss@example.com"])
        r = self.check(["owner@example.com"], "quiet", cc=["boss@example.com"])
        self.assertEqual(r.cc, ["boss@example.com"])
        r = self.check(["boss@example.com"], "quiet")
        self.assertEqual(r.cc, [])

    def test_always_cc_null_skipped(self):
        rec = dict(self.rec, always_cc=None)
        r = guard.check_send(rec, {}, ["owner@example.com"], [], "quiet", "x")
        self.assertTrue(r.ok)
        self.assertEqual(r.cc, [])

    def test_owner_all_kinds(self):
        for k in guard.KINDS:
            self.assertTrue(self.check(["owner2@example.net"], k).ok, k)

    def test_normalizes_display_name_and_case(self):
        self.assertEqual(guard.normalize_address("Pat Lee <Pat@Acme.Example>"), "pat@acme.example")
        self.assertIsNone(guard.normalize_address("nobody"))
        self.assertIsNone(guard.normalize_address("a b@acme.example"))
        r = self.check(["Pat Lee <Pat@Acme.Example>"], "ack")
        self.assertTrue(r.ok, r.reasons)
        self.assertEqual(r.audience, "correspondent")

    def test_unknown_address_refused_and_named(self):
        r = self.check(["stranger@example.net"], "quiet")
        self.assertFalse(r.ok)
        self.assertIn("stranger@example.net", " ".join(r.reasons))

    def test_empty_to_refused(self):
        self.assertFalse(self.check([], "quiet").ok)

    def test_mixed_audiences_refused(self):
        r = self.check(["owner@example.com", "pat@acme.example"], "ack")
        self.assertFalse(r.ok)

    def test_cc_rules(self):
        self.assertTrue(self.check(["pat@acme.example"], "ack", cc=["owner@example.com"]).ok)
        self.assertFalse(self.check(["pat@acme.example"], "ack", cc=["security@acme.example"]).ok)
        self.assertFalse(self.check(["pat@acme.example"], "ack", cc=["stranger@example.net"]).ok)
        self.assertFalse(self.check(["owner@example.com"], "quiet", cc=["pat@acme.example"]).ok)

    def test_correspondent_findings_refused(self):
        self.assertFalse(self.check(["pat@acme.example"], "findings").ok)

    def test_correspondent_reply_needs_approved(self):
        self.assertFalse(self.check(["pat@acme.example"], "reply").ok)
        self.assertFalse(self.check(["pat@acme.example"], "reply", approved="  ").ok)
        self.assertTrue(self.check(["pat@acme.example"], "reply", approved=APPROVED_SEAT).ok)

    def test_client_leak_refused(self):
        r = self.check(["security@acme.example"], "findings", text="login from 203.0.113.9 today")
        self.assertFalse(r.ok)
        joined = " ".join(r.reasons)
        self.assertIn("IP address", joined)
        self.assertNotIn("203.0.113.9", joined)

    def test_client_leak_kinds_named_not_values(self):
        cases = [
            ("mail pat@acme.example", "email address"),
            ("ticket 1234567", "long number"),
            ("arn:aws:iam::x", "AWS ARN"),
            ("see /Users/someone/x", "file path"),
            ("see C:\\temp", "file path"),
            ("addr ::1 here", "IP address"),
            ("addr 999.1.1.1 here", "IP address"),
        ]
        for text, kind in cases:
            f = guard.leak_findings(text, {})
            self.assertIn(kind, f, text)
            for v in ("pat@acme.example", "1234567", "someone"):
                self.assertNotIn(v, " ".join(f))

    # A phone number in any common format is a leak, named by kind only
    def test_formatted_phone_number_refused_for_client(self):
        for raw in ("+1 555-010-0123", "(555) 010-0123", "+44 20 7946 0958", "555-010-0123"):
            with self.subTest(raw=raw):
                self.assertIn("phone number", guard.leak_findings("call %s today" % raw, {}))
                r = self.check(["security@acme.example"], "findings", text="call %s today" % raw)
                self.assertFalse(r.ok)
                self.assertIn("client text contains phone number", r.reasons)
                self.assertNotIn(raw, " ".join(r.reasons))

    # A date next to a count, or a row of counts, is no phone number: a client may be told it
    def test_a_date_and_a_count_are_not_refused_for_client(self):
        for text in ("On 2026-12-03 12 checks ran and all passed.", "2026-12-03 412 sign-ins",
                     "Daily counts: 12 15 9 14 20 11"):
            with self.subTest(text=text):
                self.assertEqual(guard.leak_findings(text, {}), [])
                self.assertTrue(self.check(["security@acme.example"], "findings", text=text).ok)
        # Fail closed: a number in pairs, more than one group after a date, or one right before it.
        for text in ("+1 555 010 0123 12 texts", "Call 55 50 10 01 23 today", "12 15 19 14 20",
                     "2026-12-03 555 0123", "555 2026-12-03"):
            with self.subTest(text=text):
                r = self.check(["security@acme.example"], "findings", text=text)
                self.assertFalse(r.ok)
                self.assertTrue(any(x.startswith("client text contains") for x in r.reasons), r.reasons)

    # A word that starts or ends with punctuation still matches as a whole word
    def test_leak_words_with_edge_punctuation_match(self):
        for word, text in (("acme.internal", "see acme.internal today"), ("(acme)", "the (acme) team"),
                           ("#acme-ops", "post it in #acme-ops"), ("C++", "we use C++ here"),
                           (".corp", "on .corp hosts"), ("Project X.", "ask Project X."),
                           ("acme.internal", "ACME.INTERNAL")):
            with self.subTest(word=word):
                self.assertIn("word %r" % word, guard.leak_findings(text, {"leak_words": [word]}))
        # The whole-word test applies only on an edge that is itself a word character, so a word
        # that starts or ends with punctuation also matches glued to text on that side.
        for word, text in (("#ops", "555#ops"), ("C++", "C++host"), ("(acme)", "x(acme)y")):
            with self.subTest(word=word, text=text):
                self.assertIn("word %r" % word, guard.leak_findings(text, {"leak_words": [word]}))
        # Still whole words only: no match glued to a letter, digit or underscore.
        for word, text in (("acme.internal", "xacme.internal"), ("acme.internal", "acme.internals"),
                           ("#acme-ops", "#acme-ops_2"), ("seat", "seated")):
            with self.subTest(word=word, text=text):
                self.assertEqual(guard.leak_findings(text, {"leak_words": [word]}), [])

    # A wrong-typed leak setting fails closed, naming the key, like a bad regex
    def test_wrong_typed_leak_settings_fail_closed(self):
        for key, value in (("leak_words", "watchtower"), ("leak_words", ["ok", 5]), ("leak_words", [""]),
                           ("leak_words", {"a": 1}), ("leak_patterns", r"ACME-INT-\d+"),
                           ("leak_patterns", 7)):
            with self.subTest(key=key, value=value):
                found = guard.leak_findings("nothing here", {key: value})
                self.assertTrue(any(key in f for f in found), found)
                r = self.check(["security@acme.example"], "findings", text="nothing here",
                               settings={key: value})
                self.assertFalse(r.ok)
                self.assertIn(key, " ".join(r.reasons))
        for value in (None, []):
            self.assertEqual(guard.leak_findings("nothing here", {"leak_words": value, "leak_patterns": value}), [])

    def test_leak_clean_text(self):
        self.assertEqual(guard.leak_findings("Everything is fine, 12345 ok.", {}), [])

    # Six digits, the usual length of a one-time code, is already a long number
    def test_six_digit_code_is_a_long_number_and_five_is_not(self):
        self.assertIn("long number", guard.leak_findings("your code is 555010", {}))
        self.assertNotIn("long number", guard.leak_findings("your code is 55501", {}))

    # An address with a quoted local part is still an address
    def test_quoted_local_part_is_an_email_address(self):
        self.assertIn("email address", guard.leak_findings('write to "pat lee"@acme.example', {}))

    def test_config_patterns_and_words(self):
        s = {"leak_patterns": [r"SECRET-\d+"], "leak_words": ["seat"]}
        self.assertTrue(guard.leak_findings("SECRET-9", s))
        self.assertIn("word 'seat'", guard.leak_findings("The SEAT is up", s))
        self.assertEqual(guard.leak_findings("seated", s), [])
        r = self.check(["security@acme.example"], "findings", text="SECRET-9", settings=s)
        self.assertFalse(r.ok)
        self.assertNotIn("SECRET-9", " ".join(r.reasons))

    def test_bad_config_pattern_fails_closed(self):
        f = guard.leak_findings("hello", {"leak_patterns": ["("]})
        self.assertTrue(f)

    def test_client_clean_ok_and_nudge_refused(self):
        self.assertTrue(self.check(["security@acme.example"], "findings", text="All quiet.").ok)
        self.assertFalse(self.check(["security@acme.example"], "nudge").ok)

    def test_client_reply_needs_approved(self):
        self.assertFalse(self.check(["security@acme.example"], "reply").ok)
        self.assertTrue(self.check(["security@acme.example"], "reply", approved=APPROVED_SEAT).ok)

    def test_leak_check_not_applied_to_owner(self):
        self.assertTrue(self.check(["owner@example.com"], "findings", text="from 203.0.113.9").ok)

    def test_client_from_senders_allowlist(self):
        self.assertIn("lee@acme.example", self.rec["clients"])
        self.assertIn("ops@acme.example", self.rec["clients"])
        self.assertNotIn("bad@acme.example", self.rec["clients"])
        self.assertEqual(guard.audience_of(self.rec, "Lee@Acme.Example"), "client")
        self.assertTrue(self.check(["lee@acme.example"], "quiet", text="fine").ok)

    def test_template_heading_text_is_parsed(self):
        # C1: the template's heading carries a parenthetical; the parser matches its first word.
        with open(TEMPLATE_SENDERS, encoding="utf-8") as f:
            self.assertIn(TEMPLATE_HEADING + "\n", f.read())
        md = (TEMPLATE_HEADING + "\n\n| Address | Person |\n|---|---|\n| Lee@Acme.Example | Lee |\n\n"
              "## Known, not allowlisted\n\n| known@acme.example | x |\n")
        d = make_seat(senders=md)
        self.assertEqual(guard.senders_allowlist(os.path.join(d, "context", "senders.md")),
                         ["lee@acme.example"])
        rec = guard.load_recipients(d)
        self.assertEqual(guard.audience_of(rec, "lee@acme.example"), "client")
        self.assertIsNone(guard.audience_of(rec, "known@acme.example"))
        self.assertIsNone(rec["client_senders_problem"])

    def test_heading_prefix_words_do_not_count(self):
        md = "## Allowlistedness\n\n| a |\n|---|\n| lee@acme.example |\n"
        self.assertEqual(guard.senders_allowlist(os.path.join(make_seat(senders=md), "context", "senders.md")), [])

    def test_senders_file_problems_refuse_client_sends_loudly(self):
        outside = make_seat()
        empty = "## Allowlisted (intake-eligible)\n\n| Address |\n|---|\n| <!-- addr --> |\n"
        cases = [
            ("context/senders.md", empty, "no addresses"),
            (os.path.join(outside, "context", "senders.md"), SENDERS, "outside the seat"),
            ("../" + os.path.basename(outside) + "/context/senders.md", SENDERS, "outside the seat"),
            ("context/missing.md", SENDERS, "missing"),
        ]
        for fname, senders, cause in cases:
            with self.subTest(fname=fname):
                rec = guard.load_recipients(make_seat(dict(RECIPIENTS, client_senders_file=fname), senders=senders))
                for to in ("security@acme.example", "lee@acme.example"):
                    r = guard.check_send(rec, {}, [to], [], "ack", "fine")
                    self.assertFalse(r.ok, to)
                    joined = " ".join(r.reasons)
                    self.assertIn("client_senders_file", joined)
                    self.assertIn(fname, joined)
                    self.assertIn(cause, joined)
                # The owner and the other audiences are unaffected.
                self.assertTrue(guard.check_send(rec, {}, ["owner@example.com"], [], "findings", "x").ok)
                self.assertTrue(guard.check_send(rec, {}, ["pat@acme.example"], [], "ack", "x").ok)

    def test_no_senders_file_is_no_problem(self):
        rec = dict(RECIPIENTS)
        del rec["client_senders_file"]
        rec = guard.load_recipients(make_seat(rec))
        self.assertIsNone(rec["client_senders_problem"])
        self.assertTrue(guard.check_send(rec, {}, ["security@acme.example"], [], "ack", "fine").ok)

    def test_sms_numbers_is_no_longer_read(self):
        self.assertNotIn("sms_numbers", self.rec)
        rec = guard.load_recipients(make_seat(dict(RECIPIENTS, sms_numbers="not a list")))
        self.assertNotIn("sms_numbers", rec)

    def test_senders_allowlist_missing_or_malformed(self):
        self.assertEqual(guard.senders_allowlist("/nonexistent/senders.md"), [])
        d = make_seat()
        p = os.path.join(d, "context", "senders.md")
        with open(p, "wb") as f:
            f.write(b"\xff\xfe\x00junk")
        self.assertEqual(guard.senders_allowlist(p), [])

    def test_agent_nudge_ok_findings_refused(self):
        self.assertTrue(self.check(["claude-dev@example.com"], "nudge").ok)
        self.assertTrue(self.check(["claude-dev@example.com"], "reply").ok)
        self.assertFalse(self.check(["claude-dev@example.com"], "findings").ok)

    def test_unknown_kind_refused(self):
        self.assertFalse(self.check(["owner@example.com"], "bogus").ok)

    def test_audience_of(self):
        self.assertEqual(guard.audience_of(self.rec, "owner2@example.net"), "owner")
        self.assertEqual(guard.audience_of(self.rec, "claude-dev@example.com"), "agent")
        self.assertIsNone(guard.audience_of(self.rec, "x@example.net"))
        self.assertIsNone(guard.audience_of(self.rec, "garbage"))

    def test_load_recipients_errors(self):
        with self.assertRaises(ValueError):
            guard.load_recipients(tempfile.mkdtemp(prefix="guard-test-"))
        with self.assertRaises(ValueError):
            guard.load_recipients(make_seat(raw="{not json"))
        with self.assertRaises(ValueError):
            guard.load_recipients(make_seat(raw="[]"))
        with self.assertRaises(ValueError):
            guard.load_recipients(make_seat(raw='{"owner": "owner@example.com"}'))

    # A misspelt known key would silently drop what it carries (the owner's copy, say)
    def test_misspelt_known_key_refused(self):
        for key, known in (("always_CC", "always_cc"), ("alwayscc", "always_cc"), ("Always-Cc", "always_cc"),
                           ("always cc", "always_cc"), ("Owner", "owner"), ("client_senders_File",
                                                                             "client_senders_file")):
            with self.subTest(key=key):
                with self.assertRaises(ValueError) as cm:
                    guard.load_recipients(make_seat({"owner": ["owner@example.com"], key: "owner@example.com"},
                                                    senders=None))
                self.assertIn(repr(key), str(cm.exception))
                self.assertIn(repr(known), str(cm.exception))
        # Unrelated keys are still ignored.
        rec = guard.load_recipients(make_seat({"owner": ["owner@example.com"], "notes": "x"}, senders=None))
        self.assertEqual(rec["owner"], ["owner@example.com"])

    def test_load_recipients_normalizes_and_dedupes(self):
        rec = guard.load_recipients(make_seat({
            "owner": ["Owner <OWNER@example.com>", "owner@example.com"],
            "always_cc": "Boss@Example.com"}))
        self.assertEqual(rec["owner"], ["owner@example.com"])
        self.assertEqual(rec["always_cc"], "boss@example.com")
        self.assertEqual(rec["clients"], [])

    def test_invalid_entries_and_always_cc_raise(self):
        for bad in ("boss(at)example.com", "boss@example.com, x@example.com"):
            with self.assertRaises(ValueError) as cm:
                guard.load_recipients(make_seat({"owner": ["owner@example.com"], "always_cc": bad}))
            self.assertNotIn(bad, str(cm.exception))
        with self.assertRaises(ValueError) as cm:
            guard.load_recipients(make_seat({"owner": ["owner@example.com", "junk"]}))
        self.assertIn("owner", str(cm.exception))
        self.assertNotIn("junk", str(cm.exception))
        rec = guard.load_recipients(make_seat({"owner": ["owner@example.com"], "always_cc": ""}))
        self.assertIsNone(rec["always_cc"])

    def test_sendcheck_to_is_normalized(self):
        r = self.check(["Pat Lee <Pat@Acme.Example>"], "ack")
        self.assertEqual(r.to, ["pat@acme.example"])
        self.assertEqual(self.check(["stranger@example.net"], "ack").to, [])

    def test_normalize_rejects_smuggling(self):
        bad = ["a@example.com, b@example.com", "a@example.com;b@example.com", "a@example.com\r\nBcc: x@example.net",
               "x@evil.example <a@example.com>", "Name, Other <a@example.com>", "Name) <a@example.com>",
               "a@example.com>", "<a@example.com> junk", "<a@example.com><b@example.com>",
               "pat@\u212Aacme.example", "pat@acme.example\x00", "a\x07@example.com", "pat@Ünï.example"]
        for b in bad:
            self.assertIsNone(guard.normalize_address(b), repr(b))
        self.assertEqual(guard.normalize_address("<a@example.com>"), "a@example.com")
        self.assertEqual(guard.normalize_address('"Pat Lee" <A@Example.com>'), "a@example.com")

    def test_kelvin_sign_not_folded(self):
        self.assertFalse(self.check(["pat@\u212Aacme.example"], "ack").ok)

    def test_senders_ignores_comments_and_fences(self):
        md = """## Allowlisted

| a |
|---|
| real@acme.example |
<!--
| hidden@acme.example |
-->
| x@acme.example | <!-- one-line --> |
| <!-- start
| also-hidden@acme.example |
end --> | y |
```
| fenced@acme.example |
```
| after@acme.example |
"""
        d = make_seat(senders=md)
        got = guard.senders_allowlist(os.path.join(d, "context", "senders.md"))
        self.assertEqual(got, ["real@acme.example", "x@acme.example", "after@acme.example"])

    def test_subject_in_text_is_leak_checked(self):
        r = self.check(["security@acme.example"], "findings", text="Login from 203.0.113.9\nAll quiet.")
        self.assertFalse(r.ok)

    def test_approved_structure(self):
        for ok in (APPROVED_SEAT, APPROVED_MAIL):
            self.assertTrue(self.check(["pat@acme.example"], "reply", approved=ok).ok, ok)
        for bad in ("owner ok 12", " ", "", "2026-12-03T17:20Z seat ", "2026-12-03T17:20Z  seat",
                    "2026-12-03T17:20Z mail:", "2026-12-03 17:20 seat", "2026-12-03T17:20Z seat\n"):
            self.assertFalse(self.check(["pat@acme.example"], "reply", approved=bad).ok, repr(bad))

    def test_leak_scan_for_every_non_owner_audience(self):
        self.assertFalse(self.check(["claude-dev@example.com"], "nudge", text="from 203.0.113.9").ok)
        self.assertFalse(self.check(["pat@acme.example"], "ack", text="from 203.0.113.9").ok)
        self.assertTrue(self.check(["claude-dev@example.com"], "nudge", text="check inbox").ok)

    def test_address_in_two_audiences_is_config_error(self):
        seat = make_seat({"owner": ["a@example.com"], "correspondents": ["A@example.com"]})
        with self.assertRaises(ValueError) as cm:
            guard.load_recipients(seat)
        self.assertIn("owner", str(cm.exception))
        self.assertIn("correspondents", str(cm.exception))
        self.assertNotIn("a@example.com", str(cm.exception))

    def test_refused_verbs(self):
        self.assertTrue(guard.is_refused_verb("forward_message"))
        self.assertFalse(guard.is_refused_verb("send_message"))
        self.assertEqual(len(guard.REFUSED_VERBS), 5)


class LeakKindsTests(unittest.TestCase):
    def test_leak_kinds(self):
        self.assertEqual(mask.leak_kinds("a 203.0.113.9 and pat@acme.example"), ["IP address", "email address"])
        self.assertEqual(mask.leak_kinds("nothing here"), [])


if __name__ == "__main__":
    unittest.main()
