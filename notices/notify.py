#!/usr/bin/env python3
"""notify: guard, render, send through the seat's command, verify and log one notice.

    python3 -I notices/notify.py <spec.json> --seat <seat dir> [--preview <out.html>]

A preview goes only in the seat's existing ``reports/`` or the system temp directory (on macOS
``$TMPDIR``, ``/var/folders/…/T``, not ``/tmp``).
Exit 0 sent, previewed or already sent; 2 refused, nothing sent; 3 send failed or not verified, or
verified but not logged. Output is only the status lines; the body is never printed. Stdlib only.
"""
import argparse
import errno
import unicodedata
from html.parser import HTMLParser
import json
import os
import pwd
import re
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import guard  # noqa: E402
import render  # noqa: E402

SEND_TIMEOUT = 120
LOG_HEADER = ["logged_utc", "state", "kind", "audience", "client_id", "message_id", "to", "subject"]
_SPEC_KEYS = frozenset({"client_id", "subject", "kind", "to", "cc", "approved", "title", "status_line", "intro",
                        "meta", "findings", "findings_heading", "sections", "untrusted", "actions", "footer"})
_CLIENT_ID = re.compile(r"\A[A-Za-z0-9._:-]{1,200}\Z")
_ACK_KEYS = {"client_id", "subject", "to", "kind"}
# Every key of context/notices.json this script reads; any other key is refused (docs/notices.md).
SETTINGS_KEYS = frozenset({"prefixes", "brand", "signature", "actions_note", "client_brand",
                           "client_signature", "client_actions_note", "ack_text", "leak_patterns",
                           "leak_words", "send_command", "output_shape", "send_input", "log"})
ACK_SUBJECT = "Received"   # a correspondent ack's subject is the correspondent prefix, then this


class Refused(Exception):
    pass


def _refuse(msg):
    raise Refused(msg)


def _is_str_list(v):
    return isinstance(v, list) and all(isinstance(x, str) for x in v)


def validate_spec(spec):
    if not isinstance(spec, dict):
        _refuse("spec must be a JSON object")
    for k in sorted(set(spec) - _SPEC_KEYS):
        _refuse("spec %s is not an allowed field (brand, signature and actions_note are seat config)" % k)
    for k in ("client_id", "subject", "kind"):
        if not isinstance(spec.get(k), str) or not spec[k].strip():
            _refuse("spec %s must be a non-empty string" % k)
    if any(ord(c) == 127 or unicodedata.category(c) in ("Cc", "Zl", "Zp") for c in spec["subject"]):
        _refuse("spec subject must not contain control characters")
    if not _CLIENT_ID.match(spec["client_id"]):
        _refuse("spec client_id must be 1-200 characters of [A-Za-z0-9._:-]")
    if spec["kind"] not in guard.KINDS:
        _refuse("spec kind %r is not one of %s" % (spec["kind"], ", ".join(guard.KINDS)))
    for k in ("to", "cc"):
        if k in spec and not _is_str_list(spec[k]):
            _refuse("spec %s must be a list of strings" % k)
    if "intro" in spec and not (isinstance(spec["intro"], str) or _is_str_list(spec["intro"])):
        _refuse("spec intro must be a string or a list of strings")
    if "meta" in spec and not (isinstance(spec["meta"], list)
                               and all(isinstance(m, list) and len(m) == 2 for m in spec["meta"])):
        _refuse("spec meta must be a list of 2-item lists")
    for k in ("findings", "sections"):
        if k in spec and not (isinstance(spec[k], list) and all(isinstance(x, dict) for x in spec[k])):
            _refuse("spec %s must be a list of objects" % k)
    if "untrusted" in spec:
        u = spec["untrusted"]
        if not (isinstance(u, list) and all(isinstance(b, dict) and isinstance(b.get("source"), str)
                                            and _is_str_list(b.get("lines")) for b in u)):
            _refuse("spec untrusted must be a list of objects with a string source and a list of string lines")
    if "actions" in spec and not _is_str_list(spec["actions"]):
        _refuse("spec actions must be a list of strings")
    if "approved" in spec and not isinstance(spec["approved"], str):
        _refuse("spec approved must be a string")


def _inside(seat, path):
    base = os.path.realpath(seat)
    target = os.path.realpath(path)
    return target == base or target.startswith(base + os.sep)


def _under(path, base):
    return path.startswith(base.rstrip(os.sep) + os.sep)


def _home():
    """The user's home from the password database: unlike ``$HOME``, the caller cannot set it.
    Raises KeyError when the user has no entry there."""
    return os.path.realpath(pwd.getpwuid(os.getuid()).pw_dir)


def _within(path, base):
    """Whether ``path`` is ``base`` or lies inside it, judged by file identity (device and inode) of
    each existing ancestor, so neither another spelling on a case-insensitive disk nor a symlink
    can hide it. A ``base`` that does not exist holds nothing."""
    try:
        b = os.stat(base)
    except OSError:
        return False
    for p in {os.path.abspath(path), os.path.realpath(path)}:
        while True:
            try:
                st = os.stat(p)
                if (st.st_dev, st.st_ino) == (b.st_dev, b.st_ino):
                    return True
            except OSError:
                pass
            up = os.path.dirname(p)
            if up == p:
                break
            p = up
    return False


def _same_as_any(path, directory):
    """Whether ``path`` is the same file as any file directly inside ``directory``."""
    try:
        entries = list(os.scandir(directory))
    except OSError:
        return False
    for e in entries:
        try:
            if e.is_file() and os.path.samefile(path, e.path):
                return True
        except OSError:
            continue
    return False


def _same_file(a, b):
    """Whether ``a`` and ``b`` name one file: by identity when both exist, else by realpath,
    case-folded on macOS, whose disks are usually case-insensitive."""
    if os.path.exists(a) and os.path.exists(b):
        return os.path.samefile(a, b)
    ra, rb = os.path.realpath(a), os.path.realpath(b)
    if sys.platform == "darwin":
        ra, rb = ra.casefold(), rb.casefold()
    return ra == rb


def preview_problem(seat, preview, log_path):
    """Why ``--preview`` may not write to ``preview``, or None. It may write only inside the
    seat's existing ``reports/`` or the system temp directory, judged on the realpath of both the
    file and its directory; never through a symlink or a hard link, never inside ``context/``,
    never on the log.
    A preview anywhere else could overwrite a file the guards rely on (``~/.claude/settings.json``,
    the outbound guard's host config) with HTML."""
    where = ("the seat's reports/ directory (it must exist) or the system temp directory (%s)"
             % tempfile.gettempdir())
    if os.path.islink(preview):
        return "the path is a symlink; write the preview to %s" % where
    if os.path.isdir(preview):
        return "the path is a directory; name a file in %s" % where
    if os.path.exists(preview) and not os.path.isfile(preview):
        return "the path is not a regular file; write the preview to %s" % where
    if os.path.exists(preview):
        # A file with a second name (a hard link) may be one the guards rely on, under another
        # name: never write through one, and never over any file in context/.
        if os.stat(preview).st_nlink > 1 or _same_as_any(preview, os.path.join(seat, "context")):
            return "the path is a hard link to another file; write the preview to %s" % where
    try:
        home = _home()
    except KeyError:
        return "the home directory cannot be read from the password database, so no place is safe"
    allowed = []
    tmp = os.path.realpath(tempfile.gettempdir())
    # gettempdir() follows $TMPDIR, which the caller sets: a "temp" dir inside the home directory
    # (~/.claude, say), or one that holds it (/, /Users), is no temp dir.
    if not _within(tmp, home) and not _within(home, tmp):
        allowed.append(tmp)
    reports = os.path.join(seat, "reports")
    if os.path.isdir(reports) and not os.path.islink(reports):
        allowed.append(os.path.realpath(reports))
    target = os.path.realpath(preview)
    parent = os.path.realpath(os.path.dirname(os.path.abspath(preview)))
    if not os.path.isdir(parent):
        return "its directory does not exist; write the preview to %s" % where
    if not any(_under(target, d) and (parent == d or _under(parent, d)) for d in allowed):
        return "a preview may go only in %s" % where
    if _within(target, os.path.join(seat, "context")) or _same_file(preview, log_path):
        return "never inside the seat's context/ or on its log; use %s" % where
    return None


def load_settings(seat):
    """``context/notices.json``. Every key must be one this script reads (``SETTINGS_KEYS``): a
    misspelt ``leak_word`` would otherwise be ignored and switch the seat's leak words off. A
    wrong-typed ``leak_words`` or ``leak_patterns`` is refused here too, for every audience."""
    path = os.path.join(seat, "context", "notices.json")
    try:
        with open(path, encoding="utf-8") as f:
            cfg = json.load(f)
    except (OSError, ValueError) as e:
        _refuse("notices.json is missing or unreadable (%s)" % type(e).__name__)
    if not isinstance(cfg, dict):
        _refuse("notices.json must be a JSON object")
    for k in sorted(set(cfg) - SETTINGS_KEYS):
        _refuse("notices.json key %s is not one notify.py reads (misspelt?); the keys are %s"
                % (repr(k)[:60], ", ".join(sorted(SETTINGS_KEYS))))
    problem = guard.leak_settings_problem(cfg)
    if problem:
        _refuse("notices.json: %s" % problem)
    return cfg


def parse_send_output(stdout, shape):
    """The provider reply as a dict. ``mcp`` unwraps ``{"content":[{"text": ...}], "isError": bool}``
    and sets ``isError`` on the result. Raises ValueError when it cannot be parsed."""
    try:
        obj = json.loads(stdout.strip())
    except ValueError:
        lines = [ln for ln in stdout.splitlines() if ln.strip()]
        try:
            obj = json.loads(lines[-1])
        except (ValueError, IndexError):
            raise ValueError("send output is not JSON")
    if shape == "mcp":
        if not isinstance(obj, dict):
            raise ValueError("mcp reply is not an object")
        try:
            inner = json.loads("".join(str(c.get("text", "")) for c in obj["content"]))
        except (KeyError, TypeError, ValueError, AttributeError):
            inner = {}
        if not isinstance(inner, dict):
            inner = {}
        inner["isError"] = bool(obj.get("isError"))
        return inner
    if not isinstance(obj, dict):
        raise ValueError("send output is not an object")
    return obj


def _msg_id(stdout):
    m = re.search(r'"id"\s*:\s*"([^"]{1,200})"', stdout or "")
    return m.group(1) if m else None


def _clean(v):
    return re.sub(r"[\t\r\n]", " ", str(v))


def _scan_log(log_path, client_id):
    """(sent message id or None, pending timestamp or None) for ``client_id``, by column. Refuses a
    log that is not readable or has a different header. A missing or empty log has no rows."""
    try:
        with open(log_path, encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
    except FileNotFoundError:
        return None, None
    except OSError as e:
        _refuse("log is not readable (%s)" % type(e).__name__)
    if not lines:
        return None, None
    if lines[0].split("\t") != LOG_HEADER:
        _refuse("log has a different format; migrate it or set `log`")
    sent, pending = None, []
    for line in lines[1:]:
        cols = line.split("\t")
        if len(cols) < 6 or cols[4] != client_id:
            continue
        if cols[1] == "sent":
            sent = cols[5]
        elif cols[1] == "pending":
            pending.append(cols[0])
        elif cols[1] == "unsent" and pending:
            # The send command never started, so that attempt sent nothing. An unsent row is
            # written right after its own pending row and closes that one, never any other.
            pending.pop()
    return sent, (pending[0] if pending else None)


def _append_log(log_path, row):
    os.makedirs(os.path.dirname(log_path), exist_ok=True)
    with open(log_path, "a", encoding="utf-8", errors="backslashreplace") as f:
        if f.tell() == 0:
            f.write("\t".join(LOG_HEADER) + "\n")
        f.write("\t".join(_clean(c) for c in row) + "\n")


class _Visible(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.text, self.hrefs = [], []

    def handle_data(self, data):
        self.text.append(data)

    def handle_endtag(self, tag):
        self.text.append("\n")

    def handle_starttag(self, tag, attrs):
        self.text.append("\n")
        for k, v in attrs:
            if k in ("href", "src", "action") and v:
                self.hrefs.append(v)


def leak_text(subject, text_body, html_body):
    """Everything a recipient could see or follow: subject, text part, the visible text of the final
    HTML (entities unescaped) and every link target."""
    p = _Visible()
    p.feed(html_body)
    p.close()
    return "\n".join([subject, text_body, "\n".join(p.text)] + p.hrefs)


_UNREADABLE = "\x00unreadable"   # never equal to a normalized address, so it always mismatches


def _reported(v):
    """The provider's reported addresses, normalized like the guard's (``Name <ADDR>`` -> ``addr``)
    and sorted. Anything not one readable address (a non-string, a list in one string) becomes a
    marker that never matches, so an odd report is "not verified", never silently dropped."""
    if not v:                     # absent or empty: no addresses reported
        return []
    if not isinstance(v, list):
        return [_UNREADABLE]
    return sorted((guard.normalize_address(a) if isinstance(a, str) else None) or _UNREADABLE for a in v)


def run(spec_path, seat, preview):
    try:
        with open(spec_path, encoding="utf-8") as f:
            spec = json.load(f)
    except (OSError, ValueError) as e:
        _refuse("spec is missing or not JSON (%s)" % type(e).__name__)
    validate_spec(spec)                                              # 1
    settings = load_settings(seat)
    try:
        recipients = guard.load_recipients(seat)
    except ValueError as e:
        _refuse(str(e))
    log_rel = settings.get("log") or "reports/mail.tsv"
    if not isinstance(log_rel, str):
        _refuse("notices.json log must be a path")
    log_path = os.path.join(seat, log_rel)
    if not _inside(seat, log_path) or os.path.realpath(log_path) == os.path.realpath(seat) \
            or os.path.isdir(log_path):
        _refuse("notices.json log must be a file inside the seat directory")

    to = spec["to"] if "to" in spec else list(recipients["owner"])   # 2
    cc = spec.get("cc") or []
    kind = spec["kind"]
    audience = guard.audience_of(recipients, to[0]) if to else None

    style_cfg = settings
    if audience == "correspondent" and kind == "ack":
        style = {}
    elif audience == "client":
        style = {"brand": style_cfg.get("client_brand", ""), "signature": style_cfg.get("client_signature", ""),
                 "actions_note": style_cfg.get("client_actions_note", "")}
    else:
        style = {"brand": style_cfg.get("brand", ""), "signature": style_cfg.get("signature", ""),
                 "actions_note": style_cfg.get("actions_note", "")}

    render_spec = spec
    if audience == "correspondent" and kind == "ack":                # 5
        extra = sorted(set(spec) - _ACK_KEYS)
        if extra:
            _refuse("an ack to a correspondent may carry only client_id, subject, to and kind (found: %s)"
                    % ", ".join(extra))
        ack = settings.get("ack_text")
        if not isinstance(ack, str) or not ack.strip():
            _refuse("notices.json has no ack_text")
        render_spec = {"subject": spec["subject"], "kind": "ack", "intro": ack}

    try:
        text_body = render.render_text(render_spec, style)
        html_body = render.render_html(render_spec, style)
    except (TypeError, AttributeError, ValueError, KeyError) as e:
        _refuse("spec could not be rendered (%s): a field inside findings or sections has the wrong "
                "shape (docs/notices.md, the spec)" % type(e).__name__)
    check = guard.check_send(recipients, settings, to, cc, kind,      # 3
                             leak_text(spec["subject"], text_body, html_body), spec.get("approved"))
    if not check.ok:
        _refuse("; ".join(check.reasons))
    prefixes = settings.get("prefixes") or {}
    prefix = prefixes.get(check.audience) if isinstance(prefixes, dict) else None
    if not isinstance(prefix, str):                                  # 4
        _refuse("notices.json prefixes has no string prefix for the %s audience (use \"\" to opt out)"
                % check.audience)
    if not spec["subject"].startswith(prefix):
        _refuse("subject must start with %r for the %s audience" % (prefix, check.audience))
    if check.audience == "correspondent" and kind == "ack" and spec["subject"] != prefix + ACK_SUBJECT:
        # Fixed like the body, so the subject cannot echo the request back.
        _refuse("an ack to a correspondent must have the subject %r exactly" % (prefix + ACK_SUBJECT))

    if preview is not None:                                          # 7
        # An empty --preview (an unset shell variable, say) still asked for a preview, never a send.
        problem = ("the path is empty; nothing was sent" if not preview.strip()
                   else preview_problem(seat, preview, log_path))
        if problem:
            _refuse("--preview: %s" % problem)
        with open(preview, "w", encoding="utf-8", errors="backslashreplace") as f:
            f.write(html_body)
        print("preview: %s (%d bytes html, %d bytes text)"
              % (preview, len(html_body.encode("utf-8", "backslashreplace")),
                 len(text_body.encode("utf-8", "backslashreplace"))))
        return 0

    sent_id, pending = _scan_log(log_path, spec["client_id"])        # 8
    if sent_id is not None:
        print("already sent: id=%s" % sent_id)
        return 0
    if pending is not None:
        return _not_verified("an earlier attempt may have sent (pending since %s)" % pending, None,
                             "read its status before any resend \u2014 to retry, remove the pending row")

    argv = settings.get("send_command")
    if not (isinstance(argv, list) and argv and all(isinstance(a, str) for a in argv)):
        _refuse("notices.json send_command must be a non-empty list of strings")
    shape = settings.get("output_shape", "plain")
    if shape not in ("plain", "mcp"):
        _refuse("notices.json output_shape must be 'plain' or 'mcp'")
    input_mode = settings.get("send_input", "stdin")
    if input_mode not in ("stdin", "argv"):
        _refuse("notices.json send_input must be 'stdin' or 'argv'")
    args = {"to": check.to, "subject": spec["subject"], "text": text_body, "html": html_body,
            "client_id": spec["client_id"]}
    if check.cc:
        args["cc"] = check.cc
    tail = "read its status before any resend; its pending log row stays"
    try:
        _append_log(log_path, [_now(), "pending", kind, check.audience, spec["client_id"], "",
                               ",".join(check.to), spec["subject"]])
    except Exception as e:
        _refuse("could not write the pending log row (%s); nothing was sent" % type(e).__name__)
    payload = json.dumps(args)
    cmd = argv if input_mode == "stdin" else argv + [payload]
    try:                                                             # 9
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, cwd=seat)
    except (OSError, ValueError) as e:
        # Popen raises before the command runs, so nothing was sent: close the pending row.
        why = "the send command could not start (%s), so nothing was sent" % type(e).__name__
        fix = "fix send_command"
        if isinstance(e, OSError) and e.errno == errno.E2BIG:
            fix = 'the payload is too large for one argument: set send_input to "stdin" in notices.json'
        try:
            _append_log(log_path, [_now(), "unsent", kind, check.audience, spec["client_id"], "",
                                   ",".join(check.to), spec["subject"]])
        except Exception as e2:
            _refuse("%s, but its pending log row could not be closed (%s): remove it; %s, then run "
                    "again" % (why, type(e2).__name__, fix))
        _refuse("%s; its pending log row is closed as unsent. %s, then run again"
                % (why, fix[0].upper() + fix[1:]))
    with proc:
        # Bytes, not text: the reply is decoded below, so a byte that is not UTF-8 is "not
        # verified" (exit 3) rather than an exception after the mail may have gone.
        try:
            raw, _ = proc.communicate(payload.encode("utf-8") if input_mode == "stdin" else b"",
                                      timeout=SEND_TIMEOUT)
        except subprocess.TimeoutExpired as e:
            # Kill and reap the command, but never read to EOF: a helper it started may still
            # hold the pipe open, and reading would wait for that helper, past SEND_TIMEOUT.
            proc.kill()
            proc.wait()
            return _not_verified("the send command timed out",
                                 _msg_id((e.stdout or b"").decode("utf-8", "replace")), tail)
        except OSError as e:
            proc.kill()
            return _not_verified("the send command could not run (%s)" % type(e).__name__, None, tail)
    raw = raw or b""
    if proc.returncode != 0:
        return _not_verified("the send command exited %d" % proc.returncode,
                             _msg_id(raw.decode("utf-8", "replace")), tail)
    try:
        stdout = raw.decode("utf-8")
    except UnicodeDecodeError:
        return _not_verified("the send command's reply is not valid UTF-8",
                             _msg_id(raw.decode("utf-8", "replace")), tail)
    try:                                                             # 10
        reply = parse_send_output(stdout, shape)
    except ValueError as e:
        return _not_verified(str(e), _msg_id(stdout), tail)
    mid = reply.get("id") if isinstance(reply.get("id"), str) else None
    if reply.get("isError"):
        return _not_verified("the provider reported an error", mid, tail)
    if reply.get("status") != "sent":
        return _not_verified("status is %r, not 'sent'" % (reply.get("status"),), mid, tail)
    if _reported(reply.get("to_addresses")) != sorted(check.to):
        return _not_verified("to_addresses do not match the recipients", mid, tail)
    if _reported(reply.get("cc_addresses")) != sorted(check.cc):
        return _not_verified("cc_addresses do not match the recipients", mid, tail)
    try:                                                             # 11
        _append_log(log_path, [_now(), "sent", kind, check.audience, spec["client_id"], mid or "",
                               ",".join(check.to), spec["subject"]])
    except Exception as e:
        print("sent+verified: id=%s \u2014 NOT logged (%s); record it before any resend"
              % (mid or "", type(e).__name__))
        return 3
    print("sent+verified: id=%s to=%s cc=%s" % (mid or "", ",".join(check.to), ",".join(check.cc)))
    return 0


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _not_verified(why, mid, tail):
    print("send NOT verified: %s%s — %s" % (why, " message id=%s" % mid if mid else "", tail))
    return 3


def main(argv):
    ap = argparse.ArgumentParser(prog="notify.py")
    ap.add_argument("spec")
    ap.add_argument("--seat", required=True)
    ap.add_argument("--preview")
    try:
        ns = ap.parse_args(argv)
    except SystemExit as e:
        return 2 if e.code else 0
    try:
        return run(ns.spec, ns.seat, ns.preview)
    except Refused as e:
        print("refused: %s" % e)
        return 2
    except OSError as e:
        print("refused: %s" % type(e).__name__)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
