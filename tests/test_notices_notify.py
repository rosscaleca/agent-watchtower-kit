#!/usr/bin/env python3
"""``notices/notify.py``: guard, render, send through the seat's command, verify, log."""
import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))

from notices import notify  # noqa: E402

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
        self.assertEqual(rows[0], ["sent_utc", "kind", "audience", "client_id", "message_id", "to", "subject"])
        self.assertEqual(rows[1][1:], ["findings", "owner", "id-1", "msg-0001", "owner@example.com", "[Acme] Weekly"])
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
        self.assertEqual(len(rows), 3)
        self.assertEqual(sum(1 for r in rows if r[0] == "sent_utc"), 1)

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
        rc, o = self.run_notify(self.spec(subject="[Acme] a\tb\nc"))
        self.assertEqual(rc, 0, o)
        rows = self.log_rows()
        self.assertEqual(len(rows), 2)
        self.assertEqual(len(rows[1]), 7)
        self.assertEqual(rows[1][6], "[Acme] a b c")


class Refusals(NotifyCase):
    def test_refused_unknown_recipient_exit_2(self):
        rc, o = self.run_notify(self.spec(to=["stranger@example.org"]))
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

    def test_non_object_spec_refused(self):
        rc, o = self.run_notify([1])
        self.assertEqual(rc, 2)

    def test_log_path_escape_refused(self):
        for bad in ("../outside.tsv", "/tmp/outside.tsv"):
            self.cfg["log"] = bad
            self.save_cfg()
            rc, o = self.run_notify(self.spec())
            self.assertEqual(rc, 2, o)
            self.assertIn("outside the seat", o)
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


class Failures(NotifyCase):
    def test_status_not_sent_exit_3_names_id(self):
        os.environ["FAKE_SEND_MODE"] = "status-failed"
        rc, o = self.run_notify(self.spec())
        self.assertEqual(rc, 3)
        self.assertIn("send NOT verified", o)
        self.assertIn("message id=msg-0001", o)
        self.assertIn("read its status before any resend", o)
        self.assertFalse(os.path.exists(os.path.join(self.seat, "reports", "mail.tsv")))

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

    def test_timeout_exit_3(self):
        os.environ["FAKE_SEND_MODE"] = "sleep"
        old = notify.SEND_TIMEOUT
        notify.SEND_TIMEOUT = 1
        self.addCleanup(setattr, notify, "SEND_TIMEOUT", old)
        rc, o = self.run_notify(self.spec())
        self.assertEqual(rc, 3)
        self.assertIn("timed out", o)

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
        spec = {"client_id": "ack-1", "subject": "Re: Hello", "to": ["pat@acme.example"], "kind": "ack"}
        rc, o = self.run_notify(spec)
        self.assertEqual(rc, 0, o)
        args = self.last_call()["args"]
        self.assertIn("Thanks, received.", args["text"])
        self.assertNotIn("OWNER-ACTIONS-NOTE", args["text"])
        self.assertEqual(args["cc"], ["boss@example.com"])

    def test_ack_with_findings_refused(self):
        spec = {"client_id": "ack-2", "subject": "Re: Hello", "to": ["pat@acme.example"], "kind": "ack",
                "findings": [{"severity": "Low", "title": "x"}]}
        rc, o = self.run_notify(spec)
        self.assertEqual(rc, 2)
        self.assertIn("findings", o)
        self.assertEqual(self.call_count(), 0)

    def test_ack_without_ack_text_refused(self):
        del self.cfg["ack_text"]
        self.save_cfg()
        spec = {"client_id": "ack-3", "subject": "Re: Hello", "to": ["pat@acme.example"], "kind": "ack"}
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

    def test_client_leak_refused(self):
        rc, o = self.run_notify(self.spec(client_id="c-3", subject="Acme: Notice",
                                          to=["security@acme.example"], intro="host 10.0.0.5 saw it"))
        self.assertEqual(rc, 2)
        self.assertEqual(self.call_count(), 0)


if __name__ == "__main__":
    unittest.main()
