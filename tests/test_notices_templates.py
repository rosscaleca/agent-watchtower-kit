#!/usr/bin/env python3
"""The pm-project notice templates work, and every public example uses only reserved names.

* A seat built from ``templates/pm-project`` (the ``*.example.json`` files copied to their real
  names) lets the example alert and digest specs pass ``notices/notify.py``'s guard and render.
* Every email address in ``templates/``, ``docs/`` and the example files under ``notices/`` and
  ``hooks/`` is at a reserved domain, and every phone-like string is a 555-01xx number. This is a
  public repository: a real address or number in an example is a leak.
"""
import contextlib
import glob
import io
import json
import os
import re
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, ROOT)

from notices import guard, notify  # noqa: E402

TEMPLATE = os.path.join(ROOT, "templates", "pm-project")
CONTEXT = os.path.join(TEMPLATE, "context")
ALERT = os.path.join(CONTEXT, "alert.example.mail.json")
DIGEST = os.path.join(CONTEXT, "digest.example.mail.json")
WRAPPER = ["python3", "-I", "bin/mail_cli.py"]

# What counts as an email address and as phone-like, and what is reserved.
EMAIL = re.compile(r"[A-Za-z0-9._%+'*-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
PHONE_LIKE = (re.compile(r"\+\d[\d\s().-]{7,}\d"),
              re.compile(r"\(\d{3}\)\s?\d{3}-\d{4}"),
              re.compile(r"\b\d{3}-\d{3}-\d{4}\b"))
# Matched against ALL the digits of a phone-like string, never searched inside it, so a 555-01
# run inside a longer real-looking number (+999 7555 012345) is not mistaken for a reserved one.
# The invented forms: the kit's +1 555 01xx (optionally with three more digits, +1 555 0100 123),
# and a North American 555-0100..0199 number with an area code, (202) 555-0142. Country code 1 only.
RESERVED_PHONE = re.compile(r"1?55501\d{2}(?:\d{3})?|1?\d{3}55501\d{2}")


def phone_is_reserved(s):
    return RESERVED_PHONE.fullmatch(re.sub(r"\D", "", s)) is not None


def email_is_reserved(addr):
    a = addr.lower()
    domain = a.rpartition("@")[2]
    return (domain in ("example.com", "example.net") or domain.endswith(".example")
            or a == "noreply@anthropic.com" or domain == "users.noreply.github.com")


def scan_text(text):
    """``(problems, emails seen, phones seen)`` for one text; each problem names line and value."""
    problems, emails, phones = [], 0, 0
    for n, line in enumerate(text.splitlines(), 1):
        for m in EMAIL.finditer(line):
            emails += 1
            if not email_is_reserved(m.group()):
                problems.append("%d: email %s is not at a reserved domain" % (n, m.group()))
        for rx in PHONE_LIKE:
            for m in rx.finditer(line):
                phones += 1
                if not phone_is_reserved(m.group()):
                    problems.append("%d: phone-like %r is not a 555-01xx number" % (n, m.group()))
    return problems, emails, phones


def public_example_files():
    files = []
    for top in ("templates", "docs"):
        for dirpath, _, names in os.walk(os.path.join(ROOT, top)):
            files += [os.path.join(dirpath, n) for n in names]
    for top in ("notices", "hooks"):
        files += glob.glob(os.path.join(ROOT, top, "*.example*"))
    return sorted(files)


def build_seat(test):
    """A temp seat: the template's context directory, with each ``*.example.json`` copied to its
    real name. Returns ``(seat, the real names created)``."""
    seat = tempfile.mkdtemp()
    test.addCleanup(shutil.rmtree, seat, True)
    ctx = os.path.join(seat, "context")
    os.makedirs(ctx)
    for src in glob.glob(os.path.join(CONTEXT, "*")):
        if os.path.isfile(src):
            shutil.copy(src, ctx)
    made = []
    for src in sorted(glob.glob(os.path.join(CONTEXT, "*.example.json"))):
        name = os.path.basename(src)[:-len(".example.json")] + ".json"
        shutil.copy(src, os.path.join(ctx, name))
        made.append(name)
    return seat, made


def load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


class ExamplesRender(unittest.TestCase):
    def preview(self, seat, spec_path):
        out = os.path.join(seat, "preview.html")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = notify.main([spec_path, "--seat", seat, "--preview", out])
        return rc, buf.getvalue(), out

    def test_examples_render_and_pass_guard(self):
        seat, made = build_seat(self)
        self.assertEqual(made, ["notices.json", "recipients.json"])
        for spec_path in (ALERT, DIGEST):
            with self.subTest(spec=os.path.basename(spec_path)):
                rc, out, html_path = self.preview(seat, spec_path)
                self.assertEqual(rc, 0, out)
                self.assertTrue(out.startswith("preview: "), out)
                with open(html_path, encoding="utf-8") as f:
                    html = f.read()
                self.assertIn(load(spec_path)["title"], html)
        # A preview never sends and never logs.
        self.assertFalse(os.path.exists(os.path.join(seat, "reports")))

    def test_template_senders_allowlist_admits_a_client_ack(self):
        # C1: the template's "## Allowlisted (intake-eligible)" heading must feed the client audience.
        seat, _ = build_seat(self)
        spec_path = os.path.join(seat, "ack.json")
        with open(spec_path, "w", encoding="utf-8") as f:
            json.dump({"client_id": "acme-ack-msg-0001", "kind": "ack", "to": ["lee@acme.example"],
                       "subject": "[Acme project] Received: login page error",
                       "intro": "Thank you. Your report is logged and in the team's queue."}, f)
        # As shipped, the table holds only a placeholder: the refusal names the file and why.
        rc, out, _ = self.preview(seat, spec_path)
        self.assertEqual(rc, 2, out)
        self.assertIn("context/senders.md", out)
        self.assertIn("no addresses", out)
        senders = os.path.join(seat, "context", "senders.md")
        with open(senders, encoding="utf-8") as f:
            md = f.read()
        self.assertIn("| <!-- addr --> |", md)
        with open(senders, "w", encoding="utf-8") as f:
            f.write(md.replace("| <!-- addr --> |", "| lee@acme.example |", 1))
        rc, out, html_path = self.preview(seat, spec_path)
        self.assertEqual(rc, 0, out)
        self.assertTrue(out.startswith("preview: "), out)
        with open(html_path, encoding="utf-8") as f:
            self.assertIn("in the team&#x27;s queue", f.read())
        self.assertFalse(os.path.exists(os.path.join(seat, "reports")))

    def test_example_ids_and_kinds_follow_the_documented_form(self):
        alert, digest = load(ALERT), load(DIGEST)
        self.assertRegex(alert["client_id"], r"\Aacme-alert-\d{8}-\d{2}-\d+\Z")
        self.assertIn(alert["kind"], ("findings", "fail"))
        self.assertRegex(digest["client_id"], r"\Aacme-digest-\d{8}\Z")
        self.assertEqual(digest["kind"], "heartbeat")
        prefix = load(os.path.join(CONTEXT, "notices.example.json"))["prefixes"]["owner"]
        for spec in (alert, digest):
            self.assertNotIn("to", spec)          # no `to`: the owner addresses
            self.assertTrue(spec["subject"].startswith(prefix))

    def test_digest_example_renders_sections_in_the_documented_order(self):
        seat, _ = build_seat(self)
        rc, out, html_path = self.preview(seat, DIGEST)
        self.assertEqual(rc, 0, out)
        with open(html_path, encoding="utf-8") as f:
            html = f.read()
        spec = load(DIGEST)
        marks = [spec["status_line"], spec["findings_heading"]]
        marks += [s["heading"] for s in spec["sections"]]
        marks += ["UNTRUSTED", "Recommended actions"]
        where = [html.find(m) for m in marks]
        self.assertNotIn(-1, where, list(zip(marks, where)))
        self.assertEqual(where, sorted(where), list(zip(marks, where)))

    def test_config_examples_match_the_code_after_review(self):
        cfg = load(os.path.join(CONTEXT, "notices.example.json"))
        rec = load(os.path.join(CONTEXT, "recipients.example.json"))
        self.assertEqual(cfg["send_command"], WRAPPER + ["send_message"])
        self.assertEqual(cfg["output_shape"], "plain")
        self.assertNotIn("sms", cfg)              # SMS policy lives in the outbound guard's host config
        self.assertNotIn("sms_numbers", rec)
        self.assertTrue(rec.get("always_cc"))     # on in the templates
        for aud in ("owner", "correspondent", "client", "agent"):
            self.assertIsInstance(cfg["prefixes"].get(aud), str, aud)

    def test_settings_example_denies_the_raw_send_verbs_and_list_edits(self):
        deny = load(os.path.join(TEMPLATE, "settings.example.json"))["permissions"]["deny"]
        # A leading "*" catches path and interpreter variants ("python3 bin/…", "./bin/…").
        # Every verb the guard refuses (routing and forwarding changes included), and the send.
        verbs = sorted(guard.REFUSED_VERBS | {"send_message"})
        self.assertEqual(len(verbs), 6)
        for cli in ("mail_cli.py", "inbox_cli.py"):
            for verb in verbs:
                self.assertIn("Bash(*%s %s*)" % (cli, verb), deny)
        for name in ("recipients.json", "notices.json"):
            self.assertIn("Edit(/context/%s)" % name, deny)
        # Claude Code checks every file-writing tool (Write included) against Edit(path) rules and
        # never matches a Write(path) rule, so one here would only look like protection.
        self.assertEqual([r for r in deny if r.startswith("Write(")], [])

    def test_the_seat_sends_only_through_notify(self):
        with open(os.path.join(TEMPLATE, "CLAUDE.md"), encoding="utf-8") as f:
            claude = f.read()
        escalations = claude.split("## Escalations", 1)[1].split("\n## ", 1)[0]
        tools = claude.split("## Tools", 1)[1].split("\n## ", 1)[0]
        for part in (escalations, tools):
            self.assertIn("notices/notify.py", part)
        self.assertIn("sent+verified", escalations)
        self.assertNotIn("context/client.md", escalations)   # recipients come from recipients.json
        self.assertRegex(tools, r"(?is)never call.{0,80}send,\s+reply,\s+forward,\s+draft\s+or\s+routing\s+verbs")
        with open(os.path.join(TEMPLATE, "README.md"), encoding="utf-8") as f:
            prereq = f.read().split("## Prerequisites", 1)[1].split("\n## ", 1)[0]
        self.assertIn("bin/mail_cli.py", prereq)
        self.assertIn("notices/guard.py", prereq)
        self.assertIn("sent+verified", prereq)


class ReservedNames(unittest.TestCase):
    def test_checker_flags_real_looking_names(self):
        # Unreserved but never real: the .invalid TLD, and NANP area code 000, which is never assigned.
        bad = ("write to pat@acme.invalid\ncall +1 000 011 2671\nor (000) 011-2671\nor 000-011-2671\n")
        problems, emails, phones = scan_text(bad)
        self.assertEqual((emails, phones), (1, 3))
        self.assertEqual(len(problems), 4, problems)
        good = ("owner@example.com pat@acme.example x@example.net noreply@anthropic.com "
                "1+x@users.noreply.github.com\n+1 555 0100 123 and +15550100123 and (202) 555-0142\n")
        problems, emails, phones = scan_text(good)
        self.assertEqual(problems, [])
        self.assertEqual((emails, phones), (5, 3))

    def test_checker_needs_the_whole_number_to_be_reserved(self):
        # A 555-01 run inside a longer, real-looking number is not a reserved number; the old
        # search-based check passed the first five. Never real: +999 and +990 are unassigned
        # country codes, and the +1 ones have too many digits or the unassigned area code 555.
        for bad in ("+999 7555 012345", "+990 7555 0123456", "+1 202 555 0142 99", "+15550100123456",
                    "+999 202 555 0142", "(202) 555-0100 and +999 20 5550 1001"):
            with self.subTest(number=bad):
                problems, _, phones = scan_text(bad)
                self.assertGreater(phones, 0)
                self.assertTrue(problems, bad)
        for good in ("+1 555 0100 123", "+15550100123", "+1 (202) 555-0142", "555-010-0123",
                     "(555) 010-0123", "+1 555 0142"):
            with self.subTest(number=good):
                problems, _, phones = scan_text(good)
                self.assertGreater(phones, 0)
                self.assertEqual(problems, [], good)

    def test_examples_use_only_reserved_names(self):
        problems, seen = [], {"templates": 0, "docs": 0}
        phones = 0
        for path in public_example_files():
            with open(path, encoding="utf-8", errors="replace") as f:
                p, e, ph = scan_text(f.read())
            rel = os.path.relpath(path, ROOT)
            problems += ["%s:%s" % (rel, x) for x in p]
            top = rel.split(os.sep)[0]
            if top in seen:
                seen[top] += e
            phones += ph
        # Not vacuous: the templates and docs both carry example addresses, the docs example numbers.
        self.assertGreater(seen["templates"], 3, seen)
        self.assertGreater(seen["docs"], 3, seen)
        self.assertGreater(phones, 0)
        self.assertEqual(problems, [], "\n" + "\n".join(problems))


if __name__ == "__main__":
    unittest.main()
