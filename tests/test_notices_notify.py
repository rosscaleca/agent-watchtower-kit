#!/usr/bin/env python3
"""``notices/notify.py``: guard, render, send through the seat's command, verify, log."""
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))

from notices import notify  # noqa: E402

HEADER = ["logged_utc", "state", "kind", "audience", "client_id", "message_id", "to", "subject"]
FAKE = os.path.join(HERE, "fixtures", "notices", "fake_send.py")


class NotifyCase(unittest.TestCase):
    def setUp(self):
        self.seat = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.seat, True)
        os.makedirs(os.path.join(self.seat, "context"))
        self.calls = os.path.join(self.seat, "calls.jsonl")
        self.write_json("recipients.json", {
            "owner": ["owner@example.com"], "owner_other": ["owner2@example.net"],
            "correspondents": ["pat@acme.example"], "clients": ["security@acme.example"],
            "always_cc": "boss@example.com"})
        self.cfg = {
            "prefixes": {"owner": "[Acme] ", "client": "Acme: ", "correspondent": "Re: "},
            "brand": "Acme PM", "client_brand": "Acme Security", "signature": "Owner sig",
            "client_signature": "Client sig", "actions_note": "OWNER-ACTIONS-NOTE",
            "ack_text": "Thanks, received.", "leak_patterns": [], "leak_words": [],
            "send_command": [sys.executable, "-I", FAKE], "output_shape": "plain"}
        self.save_cfg()
        self._env = {k: os.environ.get(k) for k in ("FAKE_SEND_MODE", "FAKE_SEND_CALLS")}
        os.environ["FAKE_SEND_CALLS"] = self.calls
        os.environ.pop("FAKE_SEND_MODE", None)
        self.addCleanup(self._restore_env)

    def _restore_env(self):
        for k, v in self._env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def write_json(self, name, obj):
        with open(os.path.join(self.seat, "context", name), "w") as f:
            json.dump(obj, f)

    def save_cfg(self):
        self.write_json("notices.json", self.cfg)

    def spec(self, **kw):
        s = {"client_id": "id-1", "subject": "[Acme] Weekly", "kind": "findings",
             "intro": "All quiet.", "actions": ["Review the sign-in report"]}
        s.update(kw)
        return s

    def run_notify(self, spec, *extra):
        p = os.path.join(self.seat, "spec.json")
        with open(p, "w") as f:
            json.dump(spec, f)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = notify.main([p, "--seat", self.seat] + list(extra))
        return rc, buf.getvalue()

    def call_count(self):
        try:
            with open(self.calls) as f:
                return len([x for x in f if x.strip()])
        except OSError:
            return 0

    def last_call(self):
        with open(self.calls) as f:
            return json.loads(f.read().strip().splitlines()[-1])

    def log_rows(self):
        with open(os.path.join(self.seat, "reports", "mail.tsv")) as f:
            return [ln.rstrip("\n").split("\t") for ln in f]


class Flow(NotifyCase):
    def test_preview_writes_html_no_send(self):
        out = os.path.join(self.seat, "p.html")
        rc, o = self.run_notify(self.spec(), "--preview", out)
        self.assertEqual(rc, 0)
        self.assertTrue(o.startswith("preview: "))
        self.assertIn("bytes html", o)
        self.assertNotIn("All quiet", o)
        with open(out) as f:
            self.assertIn("All quiet", f.read())
        self.assertEqual(self.call_count(), 0)
        self.assertFalse(os.path.exists(os.path.join(self.seat, "reports", "mail.tsv")))

    def test_send_verified_and_logged(self):
        rc, o = self.run_notify(self.spec())
        self.assertEqual(rc, 0, o)
        self.assertIn("sent+verified: id=msg-0001", o)
        self.assertNotIn("All quiet", o)
        rows = self.log_rows()
        self.assertEqual(rows[0], HEADER)
        self.assertEqual(rows[1][1:], ["pending", "findings", "owner", "id-1", "", "owner@example.com", "[Acme] Weekly"])
        self.assertEqual(rows[2][1:], ["sent", "findings", "owner", "id-1", "msg-0001", "owner@example.com", "[Acme] Weekly"])
        args = self.last_call()["args"]
        self.assertEqual(args["to"], ["owner@example.com"])
        self.assertEqual(args["cc"], ["boss@example.com"])
        self.assertEqual(args["client_id"], "id-1")
        self.assertIn("All quiet", args["text"])
        self.assertIn("<table", args["html"])

    def test_header_written_once(self):
        self.run_notify(self.spec())
        self.run_notify(self.spec(client_id="id-2"))
        rows = self.log_rows()
        self.assertEqual(len(rows), 5)
        self.assertEqual(sum(1 for r in rows if r[0] == "logged_utc"), 1)

    def test_retry_same_client_id_does_not_resend(self):
        self.run_notify(self.spec())
        rc, o = self.run_notify(self.spec())
        self.assertEqual(rc, 0)
        self.assertEqual(o.strip(), "already sent: id=msg-0001")
        self.assertEqual(self.call_count(), 1)

    def test_idempotency_matches_column_not_substring(self):
        self.run_notify(self.spec(client_id="id-10"))
        rc, o = self.run_notify(self.spec(client_id="id-1"))
        self.assertIn("sent+verified", o)
        self.assertEqual(self.call_count(), 2)

    def test_default_to_is_owner_only(self):
        self.run_notify(self.spec())
        self.assertEqual(self.last_call()["args"]["to"], ["owner@example.com"])

    def test_owner_other_must_be_named(self):
        rc, o = self.run_notify(self.spec(to=["owner2@example.net"]))
        self.assertEqual(rc, 0, o)
        self.assertEqual(self.last_call()["args"]["to"], ["owner2@example.net"])

    def test_cwd_is_seat_and_relative_path_resolves(self):
        os.makedirs(os.path.join(self.seat, "bin"))
        shutil.copy(FAKE, os.path.join(self.seat, "bin", "fake_send.py"))
        self.cfg["send_command"] = [sys.executable, "-I", "bin/fake_send.py"]
        self.save_cfg()
        rc, o = self.run_notify(self.spec())
        self.assertEqual(rc, 0, o)
        self.assertEqual(os.path.realpath(self.last_call()["cwd"]), os.path.realpath(self.seat))

    def test_hygiene_tabs_newlines_in_log(self):
        # tabs/newlines in a logged field are flattened; here via the message id from the provider
        os.environ["FAKE_SEND_MODE"] = "odd-id"
        rc, o = self.run_notify(self.spec(client_id="id-2"))
        self.assertEqual(rc, 0, o)
        rows = self.log_rows()
        self.assertTrue(all(len(r) == 8 for r in rows), rows)
        self.assertEqual(rows[-1][5], "m x y")

    def test_send_input_stdin_default_keeps_payload_out_of_argv(self):
        self.run_notify(self.spec())
        self.assertEqual(self.last_call()["via"], "stdin")

    def test_send_input_argv_mode(self):
        self.cfg["send_input"] = "argv"
        self.save_cfg()
        rc, o = self.run_notify(self.spec())
        self.assertEqual(rc, 0, o)
        self.assertEqual(self.last_call()["via"], "argv")

    def test_send_input_other_value_refused(self):
        self.cfg["send_input"] = "pipe"
        self.save_cfg()
        rc, o = self.run_notify(self.spec())
        self.assertEqual(rc, 2)
        self.assertEqual(self.call_count(), 0)

    def test_lone_surrogate_subject_logged_safely(self):
        rc, o = self.run_notify(self.spec(subject="[Acme] Hi \ud800"))
        self.assertEqual(rc, 0, o)
        with open(os.path.join(self.seat, "reports", "mail.tsv"), "rb") as f:
            self.assertIn(b"\\ud800", f.read())


class LogSafety(NotifyCase):
    def logp(self):
        return os.path.join(self.seat, "reports", "mail.tsv")

    def test_log_is_directory_refused(self):
        os.makedirs(self.logp())
        rc, o = self.run_notify(self.spec())
        self.assertEqual(rc, 2, o)
        self.assertEqual(self.call_count(), 0)

    def test_log_path_dot_refused(self):
        self.cfg["log"] = "."
        self.save_cfg()
        rc, o = self.run_notify(self.spec())
        self.assertEqual(rc, 2, o)
        self.assertEqual(self.call_count(), 0)

    def test_pending_blocks_retry_after_failed_send(self):
        os.environ["FAKE_SEND_MODE"] = "status-failed"
        self.assertEqual(self.run_notify(self.spec())[0], 3)
        os.environ.pop("FAKE_SEND_MODE")
        rc, o = self.run_notify(self.spec())
        self.assertEqual(rc, 3)
        self.assertIn("pending since", o)
        self.assertIn("remove the pending row", o)
        self.assertEqual(self.call_count(), 1)

    def test_timeout_leaves_pending(self):
        os.environ["FAKE_SEND_MODE"] = "sleep"
        old = notify.SEND_TIMEOUT
        notify.SEND_TIMEOUT = 1
        self.addCleanup(setattr, notify, "SEND_TIMEOUT", old)
        self.assertEqual(self.run_notify(self.spec())[0], 3)
        self.assertEqual([r[1] for r in self.log_rows()[1:]], ["pending"])

    def test_sent_row_then_already_sent(self):
        self.run_notify(self.spec())
        rc, o = self.run_notify(self.spec())
        self.assertEqual((rc, o.strip()), (0, "already sent: id=msg-0001"))

    def test_final_log_write_failure_exit_3(self):
        real = notify._append_log
        state = {"n": 0}

        def flaky(path, row):
            state["n"] += 1
            if state["n"] == 2:
                raise ValueError("boom")
            return real(path, row)
        notify._append_log = flaky
        self.addCleanup(setattr, notify, "_append_log", real)
        rc, o = self.run_notify(self.spec())
        self.assertEqual(rc, 3)
        self.assertIn("sent+verified: id=msg-0001", o)
        self.assertIn("NOT logged (ValueError)", o)

    def test_pending_write_failure_refuses_without_sending(self):
        real = notify._append_log

        def bad(path, row):
            raise OSError("disk")
        notify._append_log = bad
        self.addCleanup(setattr, notify, "_append_log", real)
        rc, o = self.run_notify(self.spec())
        self.assertEqual(rc, 2)
        self.assertEqual(self.call_count(), 0)

    def test_old_format_log_refused(self):
        os.makedirs(os.path.dirname(self.logp()))
        with open(self.logp(), "w") as f:
            f.write("sent_utc\tkind\tclient_id\tmessage_id\tto\tsubject\n")
        rc, o = self.run_notify(self.spec())
        self.assertEqual(rc, 2)
        self.assertIn("different format", o)
        self.assertEqual(self.call_count(), 0)

    def test_empty_existing_log_gets_header(self):
        os.makedirs(os.path.dirname(self.logp()))
        open(self.logp(), "w").close()
        rc, o = self.run_notify(self.spec())
        self.assertEqual(rc, 0, o)
        self.assertEqual(self.log_rows()[0], HEADER)


class Refusals(NotifyCase):
    def test_refused_unknown_recipient_exit_2(self):
        rc, o = self.run_notify(self.spec(to=["stranger@example.net"]))
        self.assertEqual(rc, 2)
        self.assertTrue(o.startswith("refused: "))
        self.assertEqual(self.call_count(), 0)

    def test_wrong_prefix_refused(self):
        rc, o = self.run_notify(self.spec(subject="Weekly"))
        self.assertEqual(rc, 2)
        self.assertIn("refused:", o)
        self.assertEqual(self.call_count(), 0)

    def test_spec_validation(self):
        bad = [("client_id", ""), ("client_id", "a b"), ("client_id", "x" * 201), ("subject", 5),
               ("kind", "bogus"), ("to", "owner@example.com"), ("cc", [1]), ("intro", 3),
               ("meta", [["a"]]), ("findings", ["x"]), ("sections", "x"),
               ("untrusted", [{"source": "s", "lines": "x"}]), ("untrusted", [{"lines": []}]),
               ("actions", "x"), ("approved", 1)]
        for k, v in bad:
            with self.subTest(field=k, value=v):
                rc, o = self.run_notify(self.spec(**{k: v}))
                self.assertEqual(rc, 2, o)
                self.assertTrue(o.startswith("refused: spec "), o)
        self.assertEqual(self.call_count(), 0)

    def test_control_chars_in_subject_refused(self):
        for subj in ("[Acme] Hi\r\nBcc: x@evil.example", "[Acme] a\tb", "[Acme] a\x7fb", "[Acme] a\nb",
                     "[Acme] a\x85b", "[Acme] a\u2028b", "[Acme] a\u2029b"):
            with self.subTest(subj=subj):
                rc, o = self.run_notify(self.spec(subject=subj))
                self.assertEqual(rc, 2, o)
        self.assertEqual(self.call_count(), 0)

    def test_style_keys_and_unknown_keys_refused(self):
        for k in ("brand", "signature", "actions_note", "bcc", "html"):
            with self.subTest(key=k):
                rc, o = self.run_notify(self.spec(**{k: "x"}))
                self.assertEqual(rc, 2, o)
                self.assertIn("spec %s" % k, o)
        self.assertEqual(self.call_count(), 0)

    def test_prefix_fails_closed(self):
        for prefixes in (None, "x", {}, {"client": "Acme: "}, {"owner": 5}):
            with self.subTest(prefixes=prefixes):
                if prefixes is None:
                    self.cfg.pop("prefixes", None)
                else:
                    self.cfg["prefixes"] = prefixes
                self.save_cfg()
                rc, o = self.run_notify(self.spec())
                self.assertEqual(rc, 2, o)
                self.assertIn("prefix", o)
        self.assertEqual(self.call_count(), 0)

    def test_empty_prefix_is_explicit_opt_out(self):
        self.cfg["prefixes"] = {"owner": ""}
        self.save_cfg()
        rc, o = self.run_notify(self.spec(subject="Anything"))
        self.assertEqual(rc, 0, o)

    def test_non_object_spec_refused(self):
        rc, o = self.run_notify([1])
        self.assertEqual(rc, 2)

    def test_log_path_escape_refused(self):
        for bad in ("../outside.tsv", "/tmp/outside.tsv"):
            self.cfg["log"] = bad
            self.save_cfg()
            rc, o = self.run_notify(self.spec())
            self.assertEqual(rc, 2, o)
            self.assertIn("inside the seat", o)
        self.assertEqual(self.call_count(), 0)

    def test_missing_notices_json_refused(self):
        os.remove(os.path.join(self.seat, "context", "notices.json"))
        rc, o = self.run_notify(self.spec())
        self.assertEqual(rc, 2)

    def test_bad_recipients_refused(self):
        with open(os.path.join(self.seat, "context", "recipients.json"), "w") as f:
            f.write("{")
        rc, o = self.run_notify(self.spec())
        self.assertEqual(rc, 2)

    # A misspelt or wrong-typed key in notices.json is refused, never silently ignored
    def test_unknown_notices_key_refused_and_named(self):
        # A comment key is no exception: every send and every preview is refused until it goes.
        for key in ("leak_word", "Leak_Words", "always_cc", "sms", "signatrue", "_comment"):
            for extra in ((), ("--preview", os.path.join(self.seat, "p.html"))):
                with self.subTest(key=key, preview=bool(extra)):
                    cfg = dict(self.cfg)
                    cfg[key] = ["watchtower"]
                    self.write_json("notices.json", cfg)
                    rc, o = self.run_notify(self.spec(), *extra)
                    self.assertEqual(rc, 2, o)
                    self.assertIn("notices.json", o)
                    self.assertIn(repr(key), o)
        self.assertEqual(self.call_count(), 0)
        self.assertFalse(os.path.exists(os.path.join(self.seat, "p.html")))

    def test_wrong_typed_leak_settings_refused_for_every_audience(self):
        for key, value in (("leak_words", "watchtower"), ("leak_patterns", r"ACME-INT-\d+"),
                           ("leak_words", ["ok", 5]), ("leak_patterns", {"p": 1})):
            for spec in (self.spec(), self.spec(client_id="c-1", subject="Acme: Notice",
                                                to=["security@acme.example"])):
                with self.subTest(key=key, value=value, to=spec.get("to")):
                    self.cfg[key] = value
                    self.save_cfg()
                    rc, o = self.run_notify(spec)
                    self.assertEqual(rc, 2, o)
                    self.assertIn(key, o)
            self.cfg[key] = []
        self.assertEqual(self.call_count(), 0)

    def test_every_documented_notices_key_is_accepted(self):
        self.cfg.update({"client_actions_note": "", "send_input": "stdin", "log": "reports/mail.tsv"})
        self.save_cfg()
        rc, o = self.run_notify(self.spec())
        self.assertEqual(rc, 0, o)


class SpecShape(NotifyCase):
    # A malformed sub-field is a refusal (exit 2), never a traceback
    def test_malformed_sub_fields_refused(self):
        bad = [("sections", [{"heading": "H", "bullets": 5}]), ("sections", [{"heading": "H", "table": "x"}]),
               ("sections", [{"heading": "H", "table": {"rows": [5]}}]),
               ("sections", [{"heading": "H", "table": {"nowrap": [[0]]}}]),
               ("findings", [{"severity": "Low", "title": "t", "detail": 5}])]
        for k, v in bad:
            for extra in ((), ("--preview", os.path.join(self.seat, "p.html"))):
                with self.subTest(field=k, value=v, preview=bool(extra)):
                    rc, o = self.run_notify(self.spec(**{k: v}), *extra)
                    self.assertEqual(rc, 2, o)
                    self.assertTrue(o.startswith("refused: spec "), o)
        self.assertEqual(self.call_count(), 0)
        self.assertFalse(os.path.exists(os.path.join(self.seat, "reports", "mail.tsv")))

    def test_preview_with_a_lone_surrogate_writes(self):
        out = os.path.join(self.seat, "p.html")
        rc, o = self.run_notify(self.spec(intro="a \ud800 b"), "--preview", out)
        self.assertEqual(rc, 0, o)
        self.assertTrue(o.startswith("preview: "), o)
        with open(out, encoding="utf-8") as f:
            self.assertIn("\\ud800", f.read())

    # A preview never writes over the seat's config or its log
    def test_preview_refuses_the_seats_context_and_log(self):
        self.run_notify(self.spec(client_id="id-sent"))
        ctx = os.path.join(self.seat, "context")
        os.symlink(os.path.join(ctx, "notices.json"), os.path.join(self.seat, "link.html"))
        targets = [os.path.join(ctx, "recipients.json"), os.path.join(ctx, "notices.json"),
                   os.path.join(ctx, "new.html"), os.path.join(ctx, "sub", "..", "notices.json"),
                   os.path.join(self.seat, "link.html"), os.path.join(self.seat, "reports", "mail.tsv")]
        before = {}
        for t in targets:
            if os.path.exists(t):
                with open(t, "rb") as f:
                    before[t] = f.read()
        for t in targets:
            with self.subTest(target=t):
                rc, o = self.run_notify(self.spec(), "--preview", t)
                self.assertEqual(rc, 2, o)
                self.assertTrue(o.startswith("refused: --preview"), o)
        for t, data in before.items():
            with open(t, "rb") as f:
                self.assertEqual(f.read(), data, t)
        self.assertFalse(os.path.exists(os.path.join(ctx, "new.html")))
        rc, o = self.run_notify(self.spec(), "--preview", os.path.join(self.seat, "reports", "p.html"))
        self.assertEqual(rc, 0, o)

    # A preview goes only into the seat's existing reports/ or the system temp dir
    def test_preview_into_reports_or_the_temp_dir_writes(self):
        os.makedirs(os.path.join(self.seat, "reports"))
        other = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, other, True)
        for out in (os.path.join(self.seat, "reports", "p.html"), os.path.join(other, "p.html")):
            with self.subTest(out=out):
                rc, o = self.run_notify(self.spec(), "--preview", out)
                self.assertEqual(rc, 0, o)
                self.assertTrue(os.path.isfile(out))

    def test_preview_anywhere_else_is_refused(self):
        stray = os.path.join(os.path.dirname(os.path.realpath(tempfile.gettempdir())), "kit-preview-stray.html")
        self.addCleanup(lambda: os.path.exists(stray) and os.remove(stray))
        home = os.path.join(os.path.expanduser("~"), "kit-preview-no-such-dir", "x.html")
        for out in (os.path.join(tempfile.gettempdir(), "..", "kit-preview-stray.html"), home,
                    os.path.join(self.seat, "context", "x.html")):
            with self.subTest(out=out):
                rc, o = self.run_notify(self.spec(), "--preview", out)
                self.assertEqual(rc, 2, o)
                self.assertTrue(o.startswith("refused: --preview"), o)
                self.assertIn("reports/", o)
                self.assertIn("temp", o)
        self.assertFalse(os.path.exists(stray))
        self.assertFalse(os.path.exists(os.path.join(self.seat, "context", "x.html")))

    def test_a_temp_dir_in_the_home_directory_is_no_temp_dir(self):
        # gettempdir() follows $TMPDIR, which the caller sets (TMPDIR=~/.claude, say).
        from unittest import mock
        os.makedirs(os.path.join(self.seat, "reports"))
        tmp = os.path.realpath(tempfile.gettempdir())
        for home in (tmp, os.path.dirname(tmp)):
            with self.subTest(home=home), mock.patch.object(notify, "_home", return_value=home):
                other = tempfile.mkdtemp()
                self.addCleanup(shutil.rmtree, other, True)
                rc, o = self.run_notify(self.spec(), "--preview", os.path.join(other, "p.html"))
                self.assertEqual(rc, 2, o)
                self.assertTrue(o.startswith("refused: --preview"), o)
                self.assertFalse(os.path.exists(os.path.join(other, "p.html")))
                rc, o = self.run_notify(self.spec(), "--preview", os.path.join(self.seat, "reports", "p.html"))
                self.assertEqual(rc, 0, o)

    def case_variant(self, path):
        """``path`` with its letters' case swapped, when this disk finds it the same; else skip."""
        variant = path.swapcase()
        if variant == path or not os.path.exists(variant):
            self.skipTest("this disk is case-sensitive")
        return variant

    def test_preview_never_overwrites_the_log_by_another_name(self):
        self.run_notify(self.spec(client_id="id-sent"))
        log = os.path.join(self.seat, "reports", "mail.tsv")
        with open(log, "rb") as f:
            before = f.read()
        os.link(log, os.path.join(self.seat, "reports", "hard.tsv"))
        targets = [os.path.join(self.seat, "reports", "hard.tsv")]
        if sys.platform == "darwin" or os.path.exists(os.path.join(self.seat, "reports", "MAIL.tsv")):
            targets.append(os.path.join(self.seat, "reports", "MAIL.tsv"))
        for out in targets:
            with self.subTest(out=out):
                rc, o = self.run_notify(self.spec(), "--preview", out)
                self.assertEqual(rc, 2, o)
                self.assertTrue(o.startswith("refused: --preview"), o)
        with open(log, "rb") as f:
            self.assertEqual(f.read(), before)

    def test_preview_never_writes_through_a_hard_link(self):
        os.makedirs(os.path.join(self.seat, "reports"))
        recipients = os.path.join(self.seat, "context", "recipients.json")
        with open(recipients, "rb") as f:
            before = f.read()
        link = os.path.join(self.seat, "reports", "r.html")
        os.link(recipients, link)          # same file as context/recipients.json, inside reports/
        rc, o = self.run_notify(self.spec(), "--preview", link)
        self.assertEqual(rc, 2, o)
        self.assertTrue(o.startswith("refused: --preview"), o)
        self.assertIn("hard link", o)
        with open(recipients, "rb") as f:
            self.assertEqual(f.read(), before)
        # Any file with a second name is refused, wherever the other name is.
        other = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, other, True)
        with open(os.path.join(other, "a.html"), "w") as f:
            f.write("x")
        os.link(os.path.join(other, "a.html"), os.path.join(self.seat, "reports", "b.html"))
        rc, o = self.run_notify(self.spec(), "--preview", os.path.join(self.seat, "reports", "b.html"))
        self.assertEqual(rc, 2, o)
        with open(os.path.join(other, "a.html")) as f:
            self.assertEqual(f.read(), "x")

    # An empty --preview (an unset shell variable) asked for a preview: it is refused, never sent
    def test_an_empty_preview_path_is_refused_and_nothing_is_sent(self):
        for value in ("", "   "):
            with self.subTest(value=value):
                rc, o = self.run_notify(self.spec(), "--preview", value)
                self.assertEqual(rc, 2, o)
                self.assertTrue(o.startswith("refused: --preview: the path is empty"), o)
                self.assertEqual(self.call_count(), 0)
                self.assertFalse(os.path.exists(os.path.join(self.seat, "reports", "mail.tsv")))
        # The same through the command line, as a shell would pass "$UNSET".
        p = os.path.join(self.seat, "spec.json")
        proc = subprocess.run([sys.executable, "-I", os.path.join(HERE, "..", "notices", "notify.py"), p,
                               "--seat", self.seat, "--preview", ""], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        self.assertIn("the path is empty", proc.stdout)
        self.assertEqual(self.call_count(), 0)

    def test_a_preview_to_a_directory_says_so(self):
        reports = os.path.join(self.seat, "reports")
        os.makedirs(os.path.join(reports, "sub"))
        for target in (reports, os.path.join(reports, "sub")):
            with self.subTest(target=target):
                rc, o = self.run_notify(self.spec(), "--preview", target)
                self.assertEqual(rc, 2, o)
                self.assertTrue(o.startswith("refused: --preview: the path is a directory"), o)
                self.assertNotIn("hard link", o)
        self.assertEqual(self.call_count(), 0)
        # A named pipe would block the write until a reader comes: refused as no regular file.
        fifo = os.path.join(reports, "p.html")
        os.mkfifo(fifo)
        rc, o = self.run_notify(self.spec(), "--preview", fifo)
        self.assertEqual(rc, 2, o)
        self.assertTrue(o.startswith("refused: --preview: the path is not a regular file"), o)

    def test_preview_never_writes_into_context_by_another_spelling(self):
        ctx = os.path.join(self.seat, "CONTEXT")
        if not os.path.isdir(ctx):
            self.skipTest("this disk is case-sensitive")
        rc, o = self.run_notify(self.spec(), "--preview", os.path.join(ctx, "x.html"))
        self.assertEqual(rc, 2, o)
        self.assertTrue(o.startswith("refused: --preview"), o)
        self.assertFalse(os.path.exists(os.path.join(self.seat, "context", "x.html")))

    def test_a_temp_dir_spelt_as_the_home_directory_is_no_temp_dir(self):
        from unittest import mock
        tmp = os.path.realpath(tempfile.gettempdir())
        other = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, other, True)
        # The home directory, spelt in another case: the same directory on this disk.
        with mock.patch.object(notify, "_home", return_value=self.case_variant(tmp)):
            rc, o = self.run_notify(self.spec(), "--preview", os.path.join(other, "p.html"))
        self.assertEqual(rc, 2, o)
        self.assertFalse(os.path.exists(os.path.join(other, "p.html")))

    def test_a_temp_dir_that_holds_the_home_directory_is_no_temp_dir(self):
        # TMPDIR=/Users, say, would put all of ~/.claude inside the "temp" directory.
        from unittest import mock
        other = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, other, True)
        home = os.path.join(other, "home")
        os.makedirs(home)
        with mock.patch.object(notify, "_home", return_value=home), \
                mock.patch.object(notify.tempfile, "gettempdir", return_value=other):
            rc, o = self.run_notify(self.spec(), "--preview", os.path.join(other, "p.html"))
        self.assertEqual(rc, 2, o)
        self.assertIn("a preview may go only in", o)
        self.assertFalse(os.path.exists(os.path.join(other, "p.html")))

    def test_no_password_entry_refuses_the_preview(self):
        from unittest import mock
        with mock.patch.object(notify.pwd, "getpwuid", side_effect=KeyError("no such uid")):
            rc, o = self.run_notify(self.spec(), "--preview", os.path.join(self.seat, "p.html"))
        self.assertEqual(rc, 2, o)
        self.assertTrue(o.startswith("refused: --preview"), o)
        self.assertIn("password database", o)

    def test_preview_into_reports_before_it_exists_is_refused(self):
        rc, o = self.run_notify(self.spec(), "--preview", os.path.join(self.seat, "reports", "p.html"))
        self.assertEqual(rc, 2, o)
        self.assertTrue(o.startswith("refused: --preview"), o)
        self.assertFalse(os.path.exists(os.path.join(self.seat, "reports")))

    def test_preview_through_a_symlink_is_refused(self):
        reports = os.path.join(self.seat, "reports")
        os.makedirs(reports)
        other = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, other, True)
        outside = os.path.join(other, "target.html")          # in the temp dir, but not where it says
        home = os.path.join(os.path.expanduser("~"), "kit-preview-no-such-dir", "y.html")
        for name, target in (("to-temp.html", outside), ("to-home.html", home)):
            link = os.path.join(reports, name)
            os.symlink(target, link)
            with self.subTest(target=target):
                rc, o = self.run_notify(self.spec(), "--preview", link)
                self.assertEqual(rc, 2, o)
                self.assertTrue(o.startswith("refused: --preview"), o)
                self.assertIn("symlink", o)
        self.assertFalse(os.path.exists(outside))
        # A directory symlink inside reports/ that leads out is refused too (realpath of the parent).
        os.symlink(os.path.join(self.seat, "context"), os.path.join(reports, "ctx"))
        rc, o = self.run_notify(self.spec(), "--preview", os.path.join(reports, "ctx", "z.html"))
        self.assertEqual(rc, 2, o)
        self.assertFalse(os.path.exists(os.path.join(self.seat, "context", "z.html")))


class Failures(NotifyCase):
    # A send command that cannot start sent nothing, so its pending row is closed
    def test_send_command_that_cannot_start_closes_its_pending_row(self):
        self.cfg["send_command"] = [os.path.join(self.seat, "bin", "no-such-cli")]
        self.save_cfg()
        rc, o = self.run_notify(self.spec())
        self.assertEqual(rc, 2, o)
        self.assertIn("could not start", o)
        self.assertIn("nothing was sent", o)
        self.assertEqual([r[1] for r in self.log_rows()[1:]], ["pending", "unsent"])
        self.cfg["send_command"] = [sys.executable, "-I", FAKE]
        self.save_cfg()
        rc, o = self.run_notify(self.spec())
        self.assertEqual(rc, 0, o)
        self.assertIn("sent+verified", o)
        self.assertEqual(self.call_count(), 1)
        self.assertEqual([r[1] for r in self.log_rows()[1:]], ["pending", "unsent", "pending", "sent"])

    def test_one_unsent_row_closes_one_pending_row(self):
        os.makedirs(os.path.join(self.seat, "reports"))
        with open(os.path.join(self.seat, "reports", "mail.tsv"), "w") as f:
            f.write("\t".join(HEADER) + "\n")
            for state in ("pending", "pending", "unsent"):
                f.write("\t".join(["2026-12-03T10:00:00Z", state, "findings", "owner", "id-1", "", "x",
                                   "s"]) + "\n")
        rc, o = self.run_notify(self.spec(client_id="id-1"))
        self.assertEqual(rc, 3, o)
        self.assertIn("pending since", o)
        self.assertEqual(self.call_count(), 0)

    def test_an_argument_too_long_for_argv_says_to_use_stdin(self):
        import errno
        from unittest import mock
        self.cfg["send_input"] = "argv"
        self.save_cfg()
        with mock.patch.object(notify.subprocess, "Popen",
                               side_effect=OSError(errno.E2BIG, "Argument list too long")):
            rc, o = self.run_notify(self.spec())
        self.assertEqual(rc, 2, o)
        self.assertIn("nothing was sent", o)
        self.assertIn('send_input to "stdin"', o)
        self.assertEqual([r[1] for r in self.log_rows()[1:]], ["pending", "unsent"])

    def test_unsent_row_clears_only_its_own_pending(self):
        os.makedirs(os.path.join(self.seat, "reports"))
        with open(os.path.join(self.seat, "reports", "mail.tsv"), "w") as f:
            f.write("\t".join(HEADER) + "\n")
            for state, cid in (("pending", "id-1"), ("unsent", "id-1"), ("pending", "id-1"),
                               ("pending", "id-2"), ("unsent", "id-3")):
                f.write("\t".join(["2026-12-03T10:00:00Z", state, "findings", "owner", cid, "", "x", "s"]) + "\n")
        rc, o = self.run_notify(self.spec(client_id="id-1"))
        self.assertEqual(rc, 3, o)
        self.assertIn("pending since", o)
        rc, o = self.run_notify(self.spec(client_id="id-2"))
        self.assertEqual(rc, 3, o)
        self.assertEqual(self.call_count(), 0)

    def test_status_not_sent_exit_3_names_id(self):
        os.environ["FAKE_SEND_MODE"] = "status-failed"
        rc, o = self.run_notify(self.spec())
        self.assertEqual(rc, 3)
        self.assertIn("send NOT verified", o)
        self.assertIn("message id=msg-0001", o)
        self.assertIn("read its status before any resend", o)
        self.assertEqual([r[1] for r in self.log_rows()[1:]], ["pending"])

    def test_cc_mismatch_exit_3(self):
        os.environ["FAKE_SEND_MODE"] = "cc-mismatch"
        rc, o = self.run_notify(self.spec())
        self.assertEqual(rc, 3)
        self.assertIn("cc_addresses", o)

    def test_nonzero_exit_3_parses_id(self):
        os.environ["FAKE_SEND_MODE"] = "nonzero-exit"
        rc, o = self.run_notify(self.spec())
        self.assertEqual(rc, 3)
        self.assertIn("message id=msg-0009", o)

    def test_timeout_returns_even_when_a_grandchild_holds_the_pipe(self):
        # A wrapper that hands the send to a helper process: the helper keeps the stdout pipe open
        # after the wrapper is killed, and notify.py must not wait for it.
        os.environ["FAKE_SEND_MODE"] = "grandchild"
        old = notify.SEND_TIMEOUT
        notify.SEND_TIMEOUT = 1
        self.addCleanup(setattr, notify, "SEND_TIMEOUT", old)
        pidfile = self.calls + ".grandchild"

        def kill_helper():
            try:
                with open(pidfile) as f:
                    os.kill(int(f.read()), 9)
            except (OSError, ValueError):
                pass
        self.addCleanup(kill_helper)
        start = time.monotonic()
        rc, o = self.run_notify(self.spec())
        took = time.monotonic() - start
        self.assertEqual(rc, 3, o)
        self.assertIn("timed out", o)
        self.assertLess(took, 3.0)
        self.assertTrue(os.path.exists(pidfile))
        self.assertEqual([r[1] for r in self.log_rows()[1:]], ["pending"])

    def test_timeout_exit_3(self):
        os.environ["FAKE_SEND_MODE"] = "sleep"
        old = notify.SEND_TIMEOUT
        notify.SEND_TIMEOUT = 1
        self.addCleanup(setattr, notify, "SEND_TIMEOUT", old)
        rc, o = self.run_notify(self.spec())
        self.assertEqual(rc, 3)
        self.assertIn("timed out", o)

    # Minor 4: provider-reported addresses are normalized like the guard's before the compare
    def test_display_name_report_verifies(self):
        os.environ["FAKE_SEND_MODE"] = "display-name"
        rc, o = self.run_notify(self.spec())
        self.assertEqual(rc, 0, o)
        self.assertIn("sent+verified: id=msg-0001", o)

    def test_unparseable_or_extra_reported_address_not_verified(self):
        for i, mode in enumerate(("two-in-one", "non-string-to")):
            with self.subTest(mode=mode):
                os.environ["FAKE_SEND_MODE"] = mode
                rc, o = self.run_notify(self.spec(client_id="id-n%d" % i))
                self.assertEqual(rc, 3, o)
                self.assertIn("to_addresses do not match", o)

    # A reply that is not valid UTF-8 is "send NOT verified" (exit 3), never a traceback
    def test_non_utf8_reply_not_verified(self):
        for i, mode in enumerate(("non-utf8", "non-utf8-inside")):
            with self.subTest(mode=mode):
                os.environ["FAKE_SEND_MODE"] = mode
                rc, o = self.run_notify(self.spec(client_id="id-u%d" % i))
                self.assertEqual(rc, 3, o)
                self.assertTrue(o.startswith("send NOT verified: "), o)
                self.assertIn("UTF-8", o)
                self.assertIn("pending log row stays", o)
                rows = [r for r in self.log_rows()[1:] if r[4] == "id-u%d" % i]
                self.assertEqual([r[1] for r in rows], ["pending"])
        self.assertEqual(self.call_count(), 2)
        os.environ.pop("FAKE_SEND_MODE")
        rc, o = self.run_notify(self.spec(client_id="id-u0"))
        self.assertEqual(rc, 3)
        self.assertIn("pending since", o)
        self.assertEqual(self.call_count(), 2)

    def test_non_utf8_reply_through_the_cli(self):
        p = os.path.join(self.seat, "spec.json")
        with open(p, "w") as f:
            json.dump(self.spec(), f)
        env = dict(os.environ, FAKE_SEND_MODE="non-utf8")
        proc = subprocess.run([sys.executable, "-I", os.path.join(HERE, "..", "notices", "notify.py"), p,
                               "--seat", self.seat], capture_output=True, text=True, env=env)
        self.assertEqual(proc.returncode, 3, proc.stdout + proc.stderr)
        self.assertIn("send NOT verified", proc.stdout)
        self.assertNotIn("Traceback", proc.stderr)

    def test_mcp_shape_unwrapped(self):
        self.cfg["output_shape"] = "mcp"
        self.save_cfg()
        os.environ["FAKE_SEND_MODE"] = "mcp-wrapped"
        rc, o = self.run_notify(self.spec())
        self.assertEqual(rc, 0, o)
        self.assertIn("sent+verified: id=msg-0001", o)

    def test_mcp_is_error_not_verified(self):
        self.cfg["output_shape"] = "mcp"
        self.save_cfg()
        os.environ["FAKE_SEND_MODE"] = "mcp-error"
        rc, o = self.run_notify(self.spec())
        self.assertEqual(rc, 3)

    def test_parse_send_output(self):
        self.assertEqual(notify.parse_send_output('{"id": "a"}', "plain"), {"id": "a"})
        inner = notify.parse_send_output(
            json.dumps({"content": [{"text": '{"id": "b"}'}], "isError": False}), "mcp")
        self.assertEqual(inner["id"], "b")
        with self.assertRaises(ValueError):
            notify.parse_send_output("nope", "plain")


class Audiences(NotifyCase):
    def test_correspondent_ack_body_is_fixed_text(self):
        spec = {"client_id": "ack-1", "subject": "Re: Received", "to": ["pat@acme.example"], "kind": "ack"}
        rc, o = self.run_notify(spec)
        self.assertEqual(rc, 0, o)
        args = self.last_call()["args"]
        self.assertIn("Thanks, received.", args["text"])
        self.assertNotIn("OWNER-ACTIONS-NOTE", args["text"])
        self.assertEqual(args["cc"], ["boss@example.com"])

    # Minor 6: the subject is fixed too (prefix + "Received"), so it cannot echo the request
    def test_correspondent_ack_subject_is_fixed(self):
        for subj in ("Re: Hello", "Re: Re: wire the deposit to account 4417 today",
                     "Re: received", "Re: Received ", "Re: Received: your request"):
            with self.subTest(subject=subj):
                spec = {"client_id": "ack-s", "subject": subj, "to": ["pat@acme.example"], "kind": "ack"}
                rc, o = self.run_notify(spec)
                self.assertEqual(rc, 2, o)
                self.assertIn("'Re: Received'", o)
        self.assertEqual(self.call_count(), 0)
        rc, o = self.run_notify({"client_id": "ack-s", "subject": "Re: Received", "to": ["pat@acme.example"],
                                 "kind": "ack"})
        self.assertEqual(rc, 0, o)
        self.assertEqual(self.last_call()["args"]["subject"], "Re: Received")

    def test_ack_with_findings_refused(self):
        spec = {"client_id": "ack-2", "subject": "Re: Received", "to": ["pat@acme.example"], "kind": "ack",
                "findings": [{"severity": "Low", "title": "x"}]}
        rc, o = self.run_notify(spec)
        self.assertEqual(rc, 2)
        self.assertIn("findings", o)
        self.assertEqual(self.call_count(), 0)

    def test_ack_without_ack_text_refused(self):
        del self.cfg["ack_text"]
        self.save_cfg()
        spec = {"client_id": "ack-3", "subject": "Re: Received", "to": ["pat@acme.example"], "kind": "ack"}
        rc, o = self.run_notify(spec)
        self.assertEqual(rc, 2)

    def test_client_styling(self):
        rc, o = self.run_notify(self.spec(client_id="c-1", subject="Acme: Notice", to=["security@acme.example"]))
        self.assertEqual(rc, 0, o)
        a = self.last_call()["args"]
        self.assertIn("Acme Security", a["html"])
        self.assertIn("Client sig", a["text"])
        self.assertNotIn("Acme PM", a["html"])
        self.assertNotIn("Owner sig", a["text"])
        self.assertNotIn("OWNER-ACTIONS-NOTE", a["html"] + a["text"])

    def test_client_actions_note_when_set(self):
        self.cfg["client_actions_note"] = "CLIENT-NOTE"
        self.save_cfg()
        self.run_notify(self.spec(client_id="c-2", subject="Acme: Notice", to=["security@acme.example"]))
        a = self.last_call()["args"]
        self.assertIn("CLIENT-NOTE", a["text"])

    def client_spec(self, **kw):
        return self.spec(client_id="c-9", subject="Acme: Notice", to=["security@acme.example"], **kw)

    def test_leak_in_table_column_refused(self):
        sec = [{"heading": "H", "table": {"columns": ["10.0.0.5", "/Users/someone/x"], "rows": [["a", "b"]]}}]
        rc, o = self.run_notify(self.client_spec(sections=sec))
        self.assertEqual(rc, 2, o)
        self.assertEqual(self.call_count(), 0)

    def test_a_numbered_title_that_starts_with_a_date_and_a_count_is_sent(self):
        # The renderer numbers actions and findings ("1. 2026-12-03 412 sign-ins"): the "1." is
        # not a number right before the date, so the client copy is sent.
        title = "2026-12-03 412 sign-ins"
        for n, kw in enumerate(({"actions": [title]},
                                {"findings": [{"severity": "low", "title": title, "detail": "From the sign-in log."}]})):
            with self.subTest(kw=sorted(kw)):
                before = self.call_count()
                rc, o = self.run_notify(self.spec(client_id="c-date-%d" % n, subject="Acme: Notice",
                                                  to=["security@acme.example"], **kw))
                self.assertEqual(rc, 0, o)
                self.assertEqual(self.call_count(), before + 1)
                self.assertIn("1. " + title if "actions" in kw else "1. [low] " + title,
                              self.last_call()["args"]["text"])
        # A number right before the date still joins it, and the copy is refused.
        before = self.call_count()
        rc, o = self.run_notify(self.client_spec(actions=["555 2026-12-03 sign-ins"]))
        self.assertEqual(rc, 2, o)
        self.assertEqual(self.call_count(), before)

    def test_leak_in_href_refused(self):
        sec = [{"heading": "H", "table": {"columns": ["a"], "rows": [[{"text": "go", "href": "https://10.0.0.5/admin"}]]}}]
        rc, o = self.run_notify(self.client_spec(sections=sec))
        self.assertEqual(rc, 2, o)
        self.assertEqual(self.call_count(), 0)

    def test_leak_word_in_column_heading_refused(self):
        self.cfg["leak_words"] = ["Zephyr"]
        self.save_cfg()
        sec = [{"heading": "H", "table": {"columns": ["Zephyr", "Status"], "rows": [["a", "b"]]}}]
        rc, o = self.run_notify(self.client_spec(sections=sec))
        self.assertEqual(rc, 2, o)
        self.assertEqual(self.call_count(), 0)

    def test_leak_word_in_client_brand_refused(self):
        self.cfg["leak_words"] = ["Zephyr"]
        self.cfg["client_brand"] = "Acme Zephyr"
        self.save_cfg()
        rc, o = self.run_notify(self.client_spec())
        self.assertEqual(rc, 2, o)
        self.assertEqual(self.call_count(), 0)

    def test_leak_through_charref_looking_column_refused(self):
        sec = [{"heading": "H", "table": {"columns": ["&#10.0.0.5"], "rows": [["a"]]}}]
        rc, o = self.run_notify(self.client_spec(sections=sec))
        self.assertEqual(rc, 2, o)
        self.assertEqual(self.call_count(), 0)

    def test_leak_in_client_brand_refused(self):
        self.cfg["client_brand"] = "Acme 10.0.0.5"
        self.save_cfg()
        rc, o = self.run_notify(self.client_spec())
        self.assertEqual(rc, 2, o)

    def test_ack_carries_no_brand_or_signature(self):
        spec = {"client_id": "ack-9", "subject": "Re: Received", "to": ["pat@acme.example"], "kind": "ack"}
        self.run_notify(spec)
        a = self.last_call()["args"]
        for bad in ("Owner sig", "Client sig", "Acme PM", "Acme Security"):
            self.assertNotIn(bad, a["text"])
            self.assertNotIn(bad, a["html"])
        self.assertIn("Thanks, received.", a["html"])

    def test_client_leak_refused(self):
        rc, o = self.run_notify(self.spec(client_id="c-3", subject="Acme: Notice",
                                          to=["security@acme.example"], intro="host 10.0.0.5 saw it"))
        self.assertEqual(rc, 2)
        self.assertEqual(self.call_count(), 0)


if __name__ == "__main__":
    unittest.main()
