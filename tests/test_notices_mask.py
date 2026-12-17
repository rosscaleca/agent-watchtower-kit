#!/usr/bin/env python3
"""``notices/mask.py``: the privacy helpers a seat runs before it uploads a dashboard snapshot.

These pin what is masked (emails, IPs, long digit runs), what is left alone (timestamps,
short numbers), and that ``check_snapshot`` names the path of a leak, never the value.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from notices import mask  # noqa: E402


class MaskTests(unittest.TestCase):
    def test_email(self):
        self.assertEqual(mask.mask_email("contact pat.lee@acme.example now"), "contact p***@acme.example now")

    def test_ipv4(self):
        self.assertEqual(mask.mask_ip("from 203.0.113.45"), "from 203.0.x.x")

    def test_ipv6(self):
        self.assertEqual(mask.mask_ip("from 2001:db8:85a3::8a2e:370:7334"), "from 2001:db8:x::")

    def test_numbers(self):
        self.assertEqual(mask.mask_numbers("account 1234567 ok 1234"), "account [number] ok 1234")

    def test_mask_text_order(self):  # emails and IPs before numbers
        self.assertEqual(mask.mask_text("a 198.51.100.7 b j@acme.example c 99999"),
                         "a 198.51.x.x b j***@acme.example c [number]")

    def test_timestamps_untouched(self):
        s = "2026-12-03T16:05:29Z at 16:05 on 11-23"
        self.assertEqual(mask.mask_text(s), s)

    def test_cut_device_name(self):
        self.assertEqual(mask.cut_device_name("ACME-LT-07 - Pat's laptop"), "ACME-LT-07")
        self.assertEqual(mask.cut_device_name("ACME-LT-07"), "ACME-LT-07")

    def test_snapshot_meta(self):
        self.assertEqual(mask.snapshot_meta("2026-12-03T16:00:00Z", ["runs"]),
                         {"schema": 1, "generated_at": "2026-12-03T16:00:00Z", "sources": ["runs"]})

    def test_check_snapshot_finds_raw_ip_and_email_in_nested_strings(self):
        probs = mask.check_snapshot({"rows": [{"note": "seen 203.0.113.9"}, {"who": "pat@acme.example"}]})
        self.assertEqual(len(probs), 2)
        self.assertTrue(any("203.0.113.9" not in p and "rows[0].note" in p for p in probs))  # path named, value not echoed
        self.assertFalse(any("pat@acme.example" in p for p in probs))

    def test_check_snapshot_size(self):
        self.assertTrue(mask.check_snapshot({"x": "a" * 300000}, max_bytes=256000))

    def test_check_snapshot_clean(self):
        self.assertEqual(mask.check_snapshot({"rows": [{"ip": "203.0.x.x"}]}), [])

    def test_find_ips(self):
        self.assertEqual(mask.find_ips("a 203.0.113.9 b 2001:db8::1 c 16:05:29 d 999.1.1.1"),
                         ["203.0.113.9", "2001:db8::1"])

    def test_find_emails(self):
        self.assertEqual(mask.find_emails("x pat@acme.example, j***@acme.example y a.b@example.net"),
                         ["pat@acme.example", "a.b@example.net"])

    def test_ipv4_punctuation(self):
        for src, want in (("seen 203.0.113.9.", "seen 203.0.x.x."), ("a 203.0.113.9, b", "a 203.0.x.x, b"),
                          ("(203.0.113.9)", "(203.0.x.x)"), ("203.0.113.9:443", "203.0.x.x:443")):
            self.assertEqual(mask.mask_text(src), want)
            self.assertEqual(mask.find_ips(src), ["203.0.113.9"])

    def test_version_string_untouched(self):
        self.assertEqual(mask.mask_text("build 10.0.1.2.3 ok"), "build 10.0.1.2.3 ok")
        self.assertEqual(mask.find_ips("build 10.0.1.2.3 ok"), [])

    def test_ipv4_mapped_ipv6(self):
        self.assertEqual(mask.mask_text("::ffff:203.0.113.9"), "0:0:x::")
        self.assertEqual(mask.find_ips("::ffff:203.0.113.9"), ["::ffff:203.0.113.9"])

    def test_ipv6_glued_to_words(self):
        self.assertEqual(mask.mask_ip("addr:2001:db8::1"), "addr:2001:db8:x::")
        self.assertEqual(mask.mask_ip("x_fe80::1"), "x_fe80:0:x::")

    def test_bare_double_colon_left_alone(self):
        self.assertEqual(mask.mask_text("a :: b"), "a :: b")
        self.assertEqual(mask.find_ips("a :: b"), [])

    def test_unicode_email(self):
        self.assertEqual(mask.mask_email("mail Jos\u00e9@acme.example."), "mail J***@acme.example.")
        self.assertEqual(mask.mask_email("p***@acme.example"), "p***@acme.example")

    def test_check_snapshot_scans_keys_without_echo(self):
        probs = mask.check_snapshot({"203.0.113.9": 3, "pat@acme.example": 2, "ok": {"203.0.113.9": 1}})
        self.assertEqual(len(probs), 3)
        for p in probs:
            self.assertIn("key", p)
            self.assertNotIn("203.0.113.9", p)
            self.assertNotIn("pat@acme.example", p)

    def test_check_snapshot_is_broader_than_masker(self):
        # unvalidated IPv4 shape and an IPv6 glued to text are both flagged
        self.assertTrue(mask.check_snapshot({"a": "999.1.1.1"}))
        self.assertTrue(mask.check_snapshot({"a": "addr:2001:db8::1"}))
        self.assertTrue(mask.check_snapshot({"a": "Jos\u00e9@acme.example"}))
        self.assertEqual(mask.check_snapshot({"a": "p***@acme.example 2001:db8:x::"}), [])

    def test_ipv6_glued_to_long_hex_run(self):
        src = "f" * 210 + ":2001:db8::1"
        self.assertIn("2001:db8::1", mask.find_ips(src)[0])
        self.assertNotIn("2001:db8::1", mask.mask_text(src))
        self.assertTrue(mask.check_snapshot({"a": src}))

    def test_ipv6_in_middle_of_long_run(self):
        src = "f" * 150 + ":2001:db8::1:" + "f" * 130
        self.assertTrue(mask.find_ips(src))
        self.assertNotIn("2001:db8", mask.mask_ip(src))
        self.assertTrue(mask.check_snapshot({"a": src}))

    def test_adversarial_runs_are_fast(self):
        # Catches a return to quadratic behaviour (about 13 s per MB before the fix); not a benchmark.
        import time
        for src in ("a:" * 128000, "a:::" * 64000, ("f" * 40 + ":") * 6000):
            for call in (mask.mask_text, lambda v: mask.check_snapshot({"a": v})):
                t0 = time.time()
                call(src)
                self.assertLess(time.time() - t0, 5.0)

    def test_email_with_star_in_local(self):
        self.assertEqual(mask.mask_email("pa*t@acme.example a*b@acme.example"),
                         "p***@acme.example a***@acme.example")
        self.assertEqual(mask.find_emails("pa*t@acme.example"), ["pa*t@acme.example"])
        self.assertTrue(mask.check_snapshot({"a": "pa*t@acme.example"}))
        self.assertEqual(mask.mask_email("p***@acme.example"), "p***@acme.example")

    def test_check_snapshot_every_at_sign(self):
        self.assertTrue(mask.check_snapshot({"a": "x@y,pat@acme.example"}))
        self.assertTrue(mask.check_snapshot({"a": "p***@y.example,pat@acme.example"}))


class AddressShapeTests(unittest.TestCase):
    # A quoted local part is legal, and the masker and the detector both see it
    def test_quoted_local_part(self):
        s = 'mail "pat lee"@acme.example now'
        self.assertEqual(mask.mask_email(s), "mail p***@acme.example now")
        self.assertEqual(mask.leak_kinds(s), ["email address"])
        self.assertEqual(mask.check_snapshot({"e": '"pat lee"@acme.example'}), ["e: raw email"])
        self.assertEqual(mask.check_snapshot({"e": mask.mask_text(s)}), [])
        self.assertEqual(mask.leak_kinds('he said "hi" and left'), [])
        # The masker takes a quoted local part only where an address can start; the detector
        # takes any, so a glued one is refused rather than half-masked.
        glued = 'x"5"@acme.example'
        self.assertEqual(mask.leak_kinds(glued), ["email address"])
        self.assertEqual(mask.mask_email("a " + glued), "a " + glued)
        # A "domain" that runs straight into another "@" is no domain: the next address takes it.
        self.assertEqual(mask.mask_text('"ab"@5a0.55-5@0+0.55'), '"ab"@5***@0+0.55')
        # A quoted local part that starts with a digit keeps no digit: it was a long number.
        digits = 'mail "5550100"@acme.example now'
        self.assertEqual(mask.mask_text(digits), "mail ****@acme.example now")
        self.assertEqual(mask.mask_email(digits), "mail ****@acme.example now")
        self.assertEqual(mask.check_snapshot({"a": mask.mask_text(digits)}), [])

    # Credentials in a URL are masked whole, user name included
    def test_credentials_in_a_url(self):
        s = "see https://pat.lee:s3cret@host.example/x now"
        self.assertEqual(mask.mask_text(s), "see https://[credentials]@host.example/x now")
        self.assertEqual(mask.check_snapshot({"u": mask.mask_text(s)}), [])
        self.assertIn("u: raw credentials", mask.check_snapshot({"u": s}))
        # The form an earlier masker left behind still shows the user name, and is caught.
        self.assertEqual(mask.check_snapshot({"u": "https://pat.lee:s***@host.example/x"}),
                         ["u: raw credentials"])
        self.assertEqual(mask.leak_kinds("https://pat.lee:s***@host.example/x"), ["credentials in a URL"])
        self.assertEqual(mask.leak_kinds("https://host.example/a@b"), [])


class PhoneTests(unittest.TestCase):
    """A phone number is 10 to 15 digits, an optional leading ``+``, and only spaces, hyphens
    and parentheses between digits. Invented numbers only: 555-01xx, and the UK drama range."""

    FORMATTED = {"+1 555-010-0123": "0123", "(555) 010-0123": "0123", "+44 20 7946 0958": "0958",
                 "555-010-0123": "0123", "+1 (555) 010-0124": "0124",
                 "+1 555 0100 123": "0123", "1-555-010-0199": "0199"}

    def test_formatted_numbers_are_masked_to_their_last_four_digits(self):
        for raw, last4 in self.FORMATTED.items():
            with self.subTest(raw=raw):
                self.assertEqual(mask.mask_text("call %s now" % raw), "call …%s now" % last4)
                self.assertEqual(mask.mask_text("call %s." % raw), "call …%s." % last4)
                self.assertEqual(mask.mask_text("(%s)" % raw), "(\u2026%s)" % last4)

    def test_formatted_numbers_are_detected_and_their_masked_form_is_not(self):
        for raw in self.FORMATTED:
            with self.subTest(raw=raw):
                self.assertEqual(mask.leak_kinds("call %s now" % raw), ["phone number"])
                self.assertEqual(mask.check_snapshot({"n": "call " + raw}), ["n: raw phone"])
                self.assertEqual(mask.check_snapshot({"n": mask.mask_text("call " + raw)}), [])

    # Masking is narrow: only a leading "+" or a separator makes a run a phone number, and masking
    # never shows a digit that the long-number masker hid. Detection is broad: any run of 10 to 15
    # digits is refused, formatted or unbroken, so a snapshot that was never masked cannot pass.
    def test_unbroken_runs_are_masked_whole_and_detected_as_long_numbers(self):
        from notices import guard
        for raw in ("555010012345", "5550100123", "555010012345678"):
            with self.subTest(raw=raw):
                self.assertEqual(mask.mask_text("acct %s ok" % raw), "acct [number] ok")
                self.assertEqual(mask.leak_kinds("acct %s ok" % raw), ["long number"])
                self.assertIn("long number", guard.leak_findings("acct %s ok" % raw, {}))
                self.assertNotIn("phone number", guard.leak_findings("acct %s ok" % raw, {}))
                self.assertEqual(mask.check_snapshot({"a": "acct %s ok" % raw}), ["a: raw number"])
                self.assertEqual(mask.check_snapshot({"a": mask.mask_text("acct %s ok" % raw)}), [])

    def test_compact_and_partly_grouped_numbers_keep_no_digit_they_hid_before(self):
        for raw, want in (("+15550100123", "[number]"), ("(555) 0100123", "[number]"),
                          ("+1 555 0100123", "[number]"), ("555 0100123 4", "[number] 4")):
            with self.subTest(raw=raw):
                self.assertEqual(mask.mask_text("call %s now" % raw), "call %s now" % want)
        self.assertEqual(mask.leak_kinds("call +15550100123"), ["phone number"])

    def test_no_masked_output_shows_a_digit_the_long_number_masker_hid(self):
        from collections import Counter
        corpus = list(self.FORMATTED) + list(self.NOT_PHONES) + [
            "acct 555010012345", "+15550100123", "(555) 0100123", "+1 555 0100123", "id 12345 and 555 010 0123",
            "555-010-0123, 555-010-0124 and +44 20 7946 0958", "pat@acme.example 203.0.113.9 5550100123",
            # Shapes that once tripped the masker, rebuilt from invented digits.
            '0_0"b0000:000b()-x"5"@_5-/55.0@x00._"0@', "card 4111 1111 1111 1111 and 4111 1111 11111",
            '500(5 "5550100"@5.555(0', "555-010-0123 10:00", "55-555-0100 0  5550100-0-555-0100-555 0 0-0-00-0",
            "16:05 0 5550100-555010 555 and 555-0100-0100-555--00", ": 005500:05 0-055--0-5500:-5-05"]
        for s in corpus:
            with self.subTest(s=s):
                before = mask.mask_numbers(mask.mask_ip(mask.mask_email(s)))
                shown = Counter(c for c in mask.mask_text(s) if c.isdigit())
                self.assertFalse(shown - Counter(c for c in before if c.isdigit()), mask.mask_text(s))
                # And what the masker writes, the detector accepts.
                self.assertEqual(mask.check_snapshot({"a": mask.mask_text(s)}), [], mask.mask_text(s))

    # A shorter number in front of a phone number, with a space between (a date, a time, a
    # version), does not hide it: the shape of an SMS log line.
    AFTER_ANOTHER_NUMBER = {
        "at 16:05 555-010-0123 texted STOP": "at 16:05 \u20260123 texted STOP",
        "2026-12-04 555-010-0123 called": "2026-12-04 \u20260123 called",
        "2026-12-04 10:00 555-010-0123": "2026-12-04 10:00 \u20260123",
        "v1.2 555-010-0123": "v1.2 \u20260123",
        "2026-12-04T10:00:00Z +1 (555) 010-0124 replied": "2026-12-04T10:00:00Z \u20260124 replied",
        "16:05:29 (555) 010-0123": "16:05:29 \u20260123",
    }

    def test_a_number_in_front_does_not_hide_a_phone_number(self):
        from notices import guard
        for s, want in self.AFTER_ANOTHER_NUMBER.items():
            with self.subTest(s=s):
                self.assertEqual(mask.mask_text(s), want)
                self.assertIn("phone number", mask.leak_kinds(s))
                self.assertIn("a: raw phone", mask.check_snapshot({"a": s}))
                self.assertIn("phone number", guard.leak_findings(s, {}))
                self.assertEqual(mask.check_snapshot({"a": mask.mask_text(s)}), [])

    # A date that stands alone never joins the digit next to it, and a row of one- and two-digit
    # numbers that a one-digit number breaks is a list: neither is a phone number, so the text passes
    # and mask_text leaves it as it is. Counts written with commas never join at all.
    NOT_A_NUMBER = (
        "On 2026-12-03 12 checks ran and all passed.", "2026-12-03 412 sign-ins", "12 15 9 14 20 11",
        "03-12-2026 412 sign-ins", "12-03-2026 412 sign-ins", "Sign-ins: 2026-12-03 412, 2026-12-04 377.",
        "On 2026-12-03 12 checks; 2026-12-04 9 checks.", "2026-12-03 12.5 hours", "12, 15, 19, 14, 20",
        "Daily counts: 12 15 9 14 20 11 (all fine)", "Counts: 12 15 19 14 7 3",
        # A numbered line: the dot ends the "1", so it is not a number right before the date.
        "1. 2026-12-03 412 sign-ins", "12. 2026-12-03 9 checks",
        # Day first, and a four-digit count after a date.
        "31-12-2026 412 sign-ins", "2026-12-03 1412 sign-ins",
        # What docs/notices.md tells an author to write instead of the two refused below.
        "2026-12-03 24 of 24 checks ran", "2026-11-20 to 2026-12-03 (14 days)",
    )

    # Fail closed: a date with a number right before it, or more than one group after it, stays
    # with those digits, and five two-digit numbers in a row read as a phone number (one written in
    # pairs). The author rephrases: commas between counts, or words between a date and its numbers.
    CROSSES_A_DATE_OR_PAIRED = {
        "2026-12-03 555 0123": "card number", "555 2026-12-03": "phone number",
        "12 2026-12-03": "phone number", "1999-01-31 555 0100": "card number",
        "2026-12-01 9 2026-12-07 14": "phone number", "On 2026-12-03 12 15 9 14 20 11 ran": "card number",
        "2026-12-03 412/555": "phone number", "03-12-2026 555-010-0123 called": "card number",
        "2026-12-03 (555) 010-0123": "card number", "2026-12-03 55501 ok": "card number",
        "55 50 10 01 23": "phone number", "Call 55 50 10 01 23 today": "phone number",
        "12 15 19 14 20": "phone number", "scores 10 20 30 40 50 60": "phone number",
        "9 55 50 10 01 23": "phone number",
        # Five pairs that start inside a list: the search goes on after the list's first segment.
        "3 4 55 50 10 01 23": "phone number", "Seats: 2 1 01 99 00 12 34": "phone number",
        "3-4 55 50 10 01 23": "phone number", "3 4 5 55 50 10 01 23": "card number",
        # A bracket, a slash or a hyphen before a date joins the number before it.
        "(555) 2026-12-03": "phone number", "555 (2026-12-03)": "phone number",
        "555/2026-12-03 412": "phone number", "555 - 2026-12-03": "phone number",
        # Refused as docs/notices.md says: "24 of 24" and "to" pass instead.
        "2026-12-03 24/24 checks ran": "phone number", "2026-11-20 - 2026-12-03 (14 days)": "phone number",
    }

    def test_digits_that_cross_a_date_or_stand_in_pairs_are_refused(self):
        from notices import guard
        for s, kind in self.CROSSES_A_DATE_OR_PAIRED.items():
            with self.subTest(s=s):
                self.assertEqual(mask.leak_kinds(s), [kind])
                self.assertIn(kind, guard.leak_findings(s, {}))
                self.assertTrue(mask.check_snapshot({"a": s}))
                self.assertNotEqual(mask.mask_text(s), s)
                self.assertEqual(mask.check_snapshot({"a": mask.mask_text(s)}), [])
        # A phone number after a date is still masked and found, with the date left as it is.
        self.assertEqual(mask.mask_text("2026-12-04 555-010-0123 called"), "2026-12-04 …0123 called")
        # Pairs that start inside a list: the number starts at the list's second segment.
        self.assertEqual(mask.mask_text("3 4 55 50 10 01 23"), "3 …0123")
        self.assertEqual(mask.mask_text("Seats: 2 1 01 99 00 12 34"), "Seats: 2 …1234")

    def test_a_date_or_a_list_of_counts_is_no_phone_number(self):
        from notices import guard
        for s in self.NOT_A_NUMBER:
            with self.subTest(s=s):
                self.assertEqual(mask.mask_text(s), s)
                self.assertEqual(mask.leak_kinds(s), [])
                self.assertEqual(guard.leak_findings(s, {}), [])
                self.assertEqual(mask.check_snapshot({"a": s}), [])

    def test_what_is_not_a_date_or_a_list_still_counts(self):
        from notices import guard
        # Not a date: a "+" in front of it, a month or a day that does not exist, a slash.
        for s, want in (("+2026-12-03 412", "…3412"), ("2026-13-03 412", "…3412"),
                        ("2026-12-32 412", "…2412"), ("13-13-2026 412", "…6412"),
                        ("2026/12/03 412 555 0100", "2026/12/…0100")):
            with self.subTest(s=s):
                self.assertEqual(mask.mask_text(s), want)
                self.assertIn("phone number", guard.leak_findings(s, {}))
        # A list needs no "+", no segment of three or more digits and a one-digit number at least
        # every five: without any of those it is a number.
        for s, want in (("+1 55 50 10 01 23", "…0123"), ("555 01 00 12 34", "…1234"),
                        ("55-50-10-01-23", "…0123"), ("55 50 10 01 23", "…0123")):
            with self.subTest(s=s):
                self.assertEqual(mask.mask_text(s), want)
                self.assertEqual(mask.leak_kinds(s), ["phone number"])
        # A row of short numbers that makes 13 or more digits is still card-like, as before.
        self.assertEqual(mask.leak_kinds("12 15 9 14 20 11 18"), ["card number"])

    # A "+" starts a number of its own: a time, a version or a label glued in front with a colon or
    # a dot does not hide it, in the masker or the detector.
    PLUS_AFTER_PUNCTUATION = {
        "16:05:+00 0 00 00 01 23": "16:05:\u20260123",
        "16:05:+00 00 00 01 23": "16:05:\u20260123",
        "ref 7.+1 555 010 012": "ref 7.\u20260012",
        "id:42:+1 555 010 0123": "id:42:\u20260123",
        "16:05:29:+15550100123,STOP": "16:05:29:[number],STOP",
    }

    def test_a_plus_number_after_a_colon_or_a_dot_is_found(self):
        from notices import guard
        for s, want in self.PLUS_AFTER_PUNCTUATION.items():
            with self.subTest(s=s):
                self.assertEqual(mask.mask_text(s), want)
                self.assertIn("phone number", mask.leak_kinds(s))
                self.assertIn("a: raw phone", mask.check_snapshot({"a": s}))
                self.assertIn("phone number", guard.leak_findings(s, {}))
                self.assertEqual(mask.check_snapshot({"a": mask.mask_text(s)}), [])
        # A "+" glued to a letter, a digit or another "+" is still no start; the digits after it
        # are a number of their own.
        for s in ("x+1 555 010 0123", "9+1 555 010 0123", "++1 555 010 0123"):
            with self.subTest(s=s):
                self.assertEqual(mask.mask_text(s), s[:3] + " \u20260123")

    # A grouped run of 13 or more digits with no leading "+" is card-like: masked whole, keeping
    # no digit, and detected. Two phone numbers with only a space between them are such a run.
    CARDS = ("4111 1111 1111 1111", "4111-1111-1111-1111", "0000 0000 0000 0000",
             "4111 1111 1111 111", "4111 1111 111 111", "0000 000000 00000", "4111 1111 11111",
             "4111 1111 1111 1111 111", "4111  1111  1111  1111", "(555) 010-0123 4567",
             "555-010-0123 555-010-0124", "555 010 0123 555 010 0124")

    def test_card_like_numbers_are_masked_whole_and_detected(self):
        from notices import guard
        for raw in self.CARDS:
            with self.subTest(raw=raw):
                s = "card %s ok" % raw
                self.assertEqual(mask.mask_text(s), "card [number] ok")
                self.assertIn("card number", mask.leak_kinds(s))
                self.assertIn("a: raw card", mask.check_snapshot({"a": s}))
                self.assertIn("card number", guard.leak_findings(s, {}))
                self.assertEqual(mask.check_snapshot({"a": mask.mask_text(s)}), [])
        # A date, a time or a short number next to a card does not shield any of its digits.
        for s, want in (("at 16:05 4111 1111 1111 1111", "at 16:05 [number]"),
                        ("2026-12-04 4111-1111-1111-1111 paid", "2026-12-04 [number] paid")):
            with self.subTest(s=s):
                self.assertEqual(mask.mask_text(s), want)
        # A window of 13 to 15 digits without a "+" is card-like too, even in short groups.
        for raw in ("55-50-10 05-55-01-00", "5 55 01 00 55 01 00"):
            with self.subTest(raw=raw):
                self.assertEqual(mask.mask_text("ref %s ok" % raw), "ref [number] ok")
                self.assertIn("card number", mask.leak_kinds("ref %s ok" % raw))
        # Not card-like: groups of 1 or 2 digits (dates), or fewer than 13 digits.
        for s in ("2026-12-01 2026-12-07", "2026-12-01 - 2026-12-07", "555-0100 1234",
                  "years 2024 2025 2026"):
            with self.subTest(s=s):
                self.assertNotIn("card number", mask.leak_kinds(s))

    def test_a_long_number_with_a_plus_is_a_phone_number(self):
        # Up to 15 digits with a leading "+" is a phone number, not card-like: it keeps its last four,
        # or with a group of five or more digits becomes [number].
        for s, want in (("call +44 555 0100 0123 now", "call \u20260123 now"),
                        ("call +44 555 0100 01234 now", "call [number] now")):
            with self.subTest(s=s):
                self.assertEqual(mask.mask_text(s), want)
                self.assertEqual(mask.leak_kinds(s), ["phone number"])
                self.assertEqual(mask.check_snapshot({"a": mask.mask_text(s)}), [])

    # A phone number ends at the first group that makes it a whole number, with a "+" or without:
    # a count written after it is no part of it, so the count stays and no wrong digits show.
    COUNT_AFTER_A_NUMBER = {
        "+1 555 010 0123 12 texts": "[number] 12 texts",
        "call +1 555 0100 123 45 now": "call [number] 45 now",
        "+44 20 7946 0958 3 replies": "[number] 3 replies",
        "555-010-0123 7 texts": "[number] 7 texts",
        # A "+" number is whole even when written in pairs with a one-digit group: the search goes
        # on after it, never from inside it, so the counts after it stay counts.
        "+1 55 5 01 00 1 23 45 67 texts": "[number] 45 67 texts",
    }

    def test_a_count_after_a_phone_number_stays_outside_it(self):
        from notices import guard
        for s, want in self.COUNT_AFTER_A_NUMBER.items():
            with self.subTest(s=s):
                self.assertEqual(mask.mask_text(s), want)
                self.assertEqual(mask.leak_kinds(s), ["phone number"])
                self.assertIn("phone number", guard.leak_findings(s, {}))
                self.assertEqual(mask.check_snapshot({"a": want}), [])

    # Only the masker's own tokens are skipped as already masked: "…" and exactly four digits that
    # run on to nothing, and one letter of a masked address. Text that only looks like them counts.
    def test_the_masker_never_writes_a_tail_that_digits_follow(self):
        # "…0123" counts as masked only where no digit follows it, so a phone number that more digits
        # follow on the line is masked whole, in one pass of mask_phones as in mask_text.
        self.assertEqual(mask.mask_text("555-010-0123 10:00"), "[number] 10:00")
        self.assertEqual(mask.mask_phones("+1 55 50 10 00 55 50 10 00 55 50"), "[number] …5550")
        self.assertEqual(mask.mask_phones("+1 555 010 0123 12 texts"), "[number] 12 texts")

    def test_text_that_mimics_masked_output_is_still_detected(self):
        for s, kind in (("\u20261234 5678 9012", "phone number"), ("\u20261234-5678-9012-3456", "card number"),
                        ("\u20261234 5678 9012 3456", "card number"),
                        ("555 010 012 3***@acme.example", "phone number")):
            with self.subTest(s=s):
                self.assertIn(kind, mask.leak_kinds(s))
                self.assertTrue(mask.check_snapshot({"a": s}))
        for raw in ("+1 555-010-0123", "pat@acme.example", "call 555-010-0123, mail 5pat@acme.example"):
            with self.subTest(raw=raw):
                self.assertEqual(mask.check_snapshot({"a": mask.mask_text(raw)}), [])

    NOT_PHONES = (
        "9dfec736a1b2c3d4e5f60718293a4b5c6d7e8f90", "commit 1234567890abcdef", "abcdef1234567890",
        "203.0.113.45", "from 198.51.100.7 and 203.0.113.9", "2001:db8::1",
        "2026-12-04", "2026-12-04T10:00:00Z", "2026-12-04 10:00:00", "2026-12-04 10:00",
        "10:00 2026-12-04", "2026-12-03T16:05:29Z at 16:05 on 11-23", "2026-12-01 - 2026-12-07",
        "16.0.17932.21140", "Version 2411 (Build 18227.20162)", "build 10.0.26100.2605",
        "555.010.0123", "555-0123", "+1555010012345678",
    )

    def test_shas_ips_dates_times_and_builds_are_not_phones(self):
        from notices import guard
        for s in self.NOT_PHONES:
            with self.subTest(s=s):
                self.assertNotIn("phone number", mask.leak_kinds(s))
                self.assertNotIn("phone number", guard.leak_findings(s, {}))
                self.assertNotIn("…", mask.mask_text(s))
                self.assertFalse([p for p in mask.check_snapshot({"a": s}) if "phone" in p])

    def test_long_runs_stay_fast(self):
        import time
        for src in ("1 " * 200000 + "x", "1-" * 200000 + ".5", "(1) " * 100000,
                    "2026-12-03 " * 40000, "2026-12-03 12 " * 30000, " " * 200000 + "2026-12-03 12"):
            t0 = time.time()
            mask.mask_text(src)
            mask.check_snapshot({"a": src})
            self.assertLess(time.time() - t0, 5.0)


if __name__ == "__main__":
    unittest.main()
