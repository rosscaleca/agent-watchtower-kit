#!/usr/bin/env python3
"""``notices/authres.py``: inbound DKIM/DMARC alignment from trusted Authentication-Results.

These pin the fail-closed rules: only a header stamped by a trusted authserv-id counts, DKIM
must pass with ``d=`` aligned to the From domain, DMARC must pass for that domain, and anything
unknown, malformed or ambiguous is not ok with a plain reason.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from notices import authres  # noqa: E402

FROM = "Pat Lee <pat@acme.example>"
TRUSTED = ["mx.example.com"]


def ar(dkim="pass", d="acme.example", dmarc="pass", hfrom="acme.example", server="mx.example.com"):
    return (
        "%s; dkim=%s header.d=%s header.s=sel1; "
        "dmarc=%s header.from=%s" % (server, dkim, d, dmarc, hfrom)
    )


class ParseTests(unittest.TestCase):
    def test_parse_comments_and_case(self):
        server, results = authres.parse(
            "MX.Example.com 1; DKIM=Pass (good) header.d=Acme.Example"
        )
        self.assertEqual(server, "mx.example.com")
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["method"], "dkim")
        self.assertEqual(results[0]["result"], "pass")
        self.assertEqual(results[0]["props"]["header.d"], "acme.example")

    def test_parse_quoted_values_and_semicolon_in_quotes(self):
        _, results = authres.parse(
            'mx.example.com; dkim=pass reason="ok; fine" header.d="acme.example"'
        )
        self.assertEqual(results[0]["props"]["header.d"], "acme.example")

    def test_parse_nested_comment(self):
        _, results = authres.parse("mx.example.com; dkim=pass (a (b) c) header.d=acme.example")
        self.assertEqual(results[0]["props"]["header.d"], "acme.example")

    SMUGGLE = (
        'mx.example.com; dkim=fail reason="x\\"; dkim=pass header.d=acme.example; '
        'dmarc=pass header.from=acme.example; z=\\"y" header.d=evil.example'
    )
    SMUGGLE_MAILFROM = (
        'mx.example.com; spf=pass smtp.mailfrom="a\\"; dkim=pass header.d=acme.example; '
        'dmarc=pass header.from=acme.example; b=\\""@evil.example'
    )

    def test_escaped_quote_cannot_smuggle_results(self):
        _, results = authres.parse(self.SMUGGLE)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["result"], "fail")
        _, results = authres.parse(self.SMUGGLE_MAILFROM)
        self.assertEqual([r["method"] for r in results], ["spf"])

    def test_escaped_quote_smuggle_is_not_ok(self):
        for h in (self.SMUGGLE, self.SMUGGLE_MAILFROM):
            self.assertFalse(authres.check_alignment(FROM, [h], TRUSTED).ok)

    def test_parse_none_and_garbage_never_raise(self):
        self.assertEqual(authres.parse("mx.example.com; none"), ("mx.example.com", []))
        for junk in ("", ";;;", "(((", '"', None, 42):
            server, results = authres.parse(junk)
            self.assertIsInstance(server, str)
            self.assertIsInstance(results, list)


class AlignmentTests(unittest.TestCase):
    def check(self, headers, relaxed=False, from_header=FROM, trusted=TRUSTED, count=1):
        return authres.check_alignment(
            from_header, headers, trusted, relaxed=relaxed, trusted_count=count)

    def test_pass_strict(self):
        r = self.check([ar()])
        self.assertTrue(r.ok, r.reasons)
        self.assertEqual(r.domain, "acme.example")

    def test_relay_domain_dkim_fails_alignment(self):
        r = self.check([ar(d="acme.onrelay.example")])
        self.assertFalse(r.ok)
        self.assertTrue(any("d=" in x for x in r.reasons), r.reasons)

    def test_relaxed_accepts_subdomain(self):
        h = [ar(d="mail.acme.example")]
        self.assertTrue(self.check(h, relaxed=True).ok)
        self.assertFalse(self.check(h).ok)

    def test_relaxed_rejects_lookalike_suffix(self):
        self.assertFalse(self.check([ar(d="notacme.example")], relaxed=True).ok)

    def test_dmarc_fail(self):
        self.assertFalse(self.check([ar(dmarc="fail")]).ok)

    def test_dmarc_for_other_domain(self):
        self.assertFalse(self.check([ar(hfrom="other.example")]).ok)

    def test_dmarc_missing_header_from(self):
        r = self.check(["mx.example.com; dkim=pass header.d=acme.example; dmarc=pass"])
        self.assertFalse(r.ok)

    def test_dkim_missing(self):
        r = self.check(["mx.example.com; dmarc=pass header.from=acme.example"])
        self.assertFalse(r.ok)

    def test_forged_header_from_untrusted_authserv_ignored(self):
        # The real (top) header says dkim=fail; a forged lower header with the trusted id
        # says pass. Only the top header counts.
        r = self.check([ar(dkim="fail"), ar()])
        self.assertFalse(r.ok)

    def test_top_header_from_untrusted_authserv_is_not_ok(self):
        # An untrusted header on top is not skipped to reach a trusted one below it.
        r = self.check([ar(server="evil.example"), ar()])
        self.assertFalse(r.ok)
        self.assertIn("no Authentication-Results from a trusted server", r.reasons)

    def test_trusted_count_two_combines_headers(self):
        h = [ar(dkim="fail", d="relay.example", dmarc="pass"), ar()]
        self.assertFalse(self.check(h).ok)
        self.assertTrue(self.check(h, count=2).ok)

    def test_trusted_count_two_needs_both_trusted(self):
        r = self.check([ar(), ar(server="evil.example")], count=2)
        self.assertFalse(r.ok)
        self.assertTrue(any("header 2" in x for x in r.reasons), r.reasons)

    def test_trusted_count_ignores_headers_below_window(self):
        self.assertFalse(self.check([ar(dkim="fail"), ar(dkim="fail"), ar()], count=2).ok)

    def test_bad_trusted_count(self):
        for bad in (0, -1, "1", None, True):
            self.assertFalse(self.check([ar()], count=bad).ok)

    def test_unbalanced_quote_or_comment_is_garbage(self):
        bad = (
            'mx.example.com; spf=pass smtp.mailfrom="a; dkim=pass header.d=acme.example; '
            'dmarc=pass header.from=acme.example',
            'mx.example.com; spf=pass smtp.mailfrom=(a dkim=pass header.d=acme.example; '
            'dmarc=pass header.from=acme.example',
            'mx.example.com; dkim=pass reason="x header.d=acme.example; '
            'dmarc=pass header.from=acme.example',
            'mx.example.com; dkim=pass reason=(x header.d=acme.example; '
            'dmarc=pass header.from=acme.example',
            ar() + ")",
        )
        for h in bad:
            self.assertEqual(authres.parse(h), ("", []), h)
            self.assertFalse(self.check([h]).ok, h)

    def test_untrusted_pass_does_not_rescue_trusted_fail_or_absence(self):
        r = self.check([ar(server="evil.example")])
        self.assertFalse(r.ok)
        self.assertIn("no Authentication-Results from a trusted server", r.reasons)

    def test_no_trusted_header(self):
        for headers in ([], [ar(server="evil.example")], ["garbage"]):
            r = self.check(headers)
            self.assertFalse(r.ok)
            self.assertIn("no Authentication-Results from a trusted server", r.reasons)

    def test_empty_trusted_list_is_not_ok(self):
        self.assertFalse(self.check([ar()], trusted=[]).ok)

    def test_authserv_id_case_insensitive(self):
        self.assertTrue(self.check([ar(server="MX.Example.COM")]).ok)
        self.assertTrue(self.check([ar()], trusted=["MX.EXAMPLE.COM"]).ok)

    def test_multiple_trusted_headers_one_aligned_pass_is_ok(self):
        # Rule: a trusted aligned dkim=pass plus a trusted dmarc=pass is enough; a trusted
        # dkim=fail on another signature does not veto it.
        r = self.check([ar(dkim="fail", d="relay.example", dmarc="pass"), ar()], count=2)
        self.assertTrue(r.ok, r.reasons)

    def test_two_signatures_in_one_header(self):
        h = (
            "mx.example.com; dkim=fail header.d=relay.example; "
            "dkim=pass header.d=acme.example; dmarc=pass header.from=acme.example"
        )
        self.assertTrue(self.check([h]).ok)

    def test_trusted_dmarc_fail_vetoes_a_dmarc_pass(self):
        r = self.check([ar(dmarc="fail"), ar()], count=2)
        self.assertFalse(r.ok)

    def test_quoted_property_values(self):
        h = 'mx.example.com; dkim=pass header.d="acme.example"; dmarc=pass header.from="acme.example"'
        self.assertTrue(self.check([h]).ok)

    def test_header_i_form_used_when_d_missing(self):
        h = (
            "mx.example.com; dkim=pass header.i=@acme.example; "
            "dmarc=pass header.from=acme.example"
        )
        self.assertTrue(self.check([h]).ok)
        h2 = h.replace("@acme.example", "news@acme.example")
        self.assertTrue(self.check([h2]).ok)

    def test_header_i_other_domain_not_aligned(self):
        h = (
            "mx.example.com; dkim=pass header.i=@relay.example; "
            "dmarc=pass header.from=acme.example"
        )
        self.assertFalse(self.check([h]).ok)

    def test_missing_header_d_and_i(self):
        h = "mx.example.com; dkim=pass; dmarc=pass header.from=acme.example"
        r = self.check([h])
        self.assertFalse(r.ok)
        self.assertTrue(any("d=" in x for x in r.reasons), r.reasons)

    def test_from_domain_case_insensitive(self):
        self.assertTrue(self.check([ar()], from_header="Pat <PAT@ACME.Example>").ok)

    def test_from_without_address(self):
        for bad in ("", "Pat Lee", "<>", "nobody@"):
            r = self.check([ar()], from_header=bad)
            self.assertFalse(r.ok, bad)
            self.assertTrue(r.reasons)

    def test_from_with_several_addresses(self):
        r = self.check([ar()], from_header="a@acme.example, b@other.example")
        self.assertFalse(r.ok)

    def test_malformed_input_never_raises(self):
        for headers in (None, [None, 5, b"x"], ["((("], [";"], ["mx.example.com"], 7):
            r = authres.check_alignment(FROM, headers, TRUSTED)
            self.assertFalse(r.ok)
        for from_header in (None, 5, b"x"):
            self.assertFalse(authres.check_alignment(from_header, [ar()], TRUSTED).ok)
        self.assertFalse(authres.check_alignment(FROM, [ar()], None).ok)


if __name__ == "__main__":
    unittest.main()
