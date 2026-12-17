#!/usr/bin/env python3
"""Every relative link in ``README.md``, ``docs/**/*.md``, ``templates/**/*.md`` and
``skill/**/*.md`` points at something that exists, and every ``#anchor`` on a Markdown target
names a heading there, slugged the way GitHub slugs it.

A broken link in a rules doc is a rule nobody can follow. A failing link is fixed in the doc,
never skipped here. Links inside fenced code blocks and inline code are not links, so they are
not checked.
"""
import glob
import html
import os
import re
import shutil
import sys
import tempfile
import unittest
from urllib.parse import unquote

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

_FENCE_OPEN = re.compile(r"^\s{0,3}(`{3,}|~{3,})")
_FENCE_CLOSE = re.compile(r"^\s{0,3}(`{3,}|~{3,})[ \t]*$")
_CODE_SPAN = re.compile(r"(`+).+?\1")
_LINK = re.compile(r"!?\[(?:[^\[\]]|\[[^\[\]]*\])*\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)")
_HEADING = re.compile(r"^\s{0,3}(#{1,6})\s+(.*?)(?:\s+#+)?\s*$")
_HTML_ANCHOR = re.compile(r"<a\s+(?:name|id)=\"([^\"]+)\"", re.I)
_SCHEME = re.compile(r"^(?:[A-Za-z][A-Za-z0-9+.-]*:|//)")


def github_slug(text):
    """The anchor GitHub gives a heading: its rendered text, lowercased, with every character
    that is not a letter, digit, ``_``, ``-`` or space removed, and each space turned into ``-``
    (no collapsing, so ``A — B`` is ``a--b``)."""
    t = re.sub(r"!\[[^\]]*\]\([^)]*\)", "", text)          # images render no text
    t = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", t)          # links keep their text
    t = re.sub(r"<[^>]+>", "", t)                           # inline HTML tags
    t = html.unescape(t).replace("`", "")
    t = re.sub(r"(\*\*|__)(.+?)\1", r"\2", t)               # strong
    t = re.sub(r"(?<!\w)([*_])(.+?)\1(?!\w)", r"\2", t)     # emphasis
    t = re.sub(r"[^\w\- ]", "", t.strip().lower())
    return t.replace(" ", "-")


def _lines_outside_fences(path):
    """``(line number, line)`` for every line outside a fenced code block. As in CommonMark, a fence
    closes only on a line holding nothing but the opener's character, at least as many of them as
    the opener, and spaces: ``"``` text"`` or a ``~~~`` inside a backtick fence is fence content."""
    with open(path, encoding="utf-8") as f:
        opener = None
        for n, line in enumerate(f, 1):
            line = line.rstrip("\n")
            if opener is None:
                m = _FENCE_OPEN.match(line)
                if m:
                    opener = m.group(1)
                    continue
                yield n, line
            else:
                m = _FENCE_CLOSE.match(line)
                if m and m.group(1)[0] == opener[0] and len(m.group(1)) >= len(opener):
                    opener = None


def anchors_of(path):
    """Every anchor a Markdown file offers: heading slugs (a repeat gets ``-1``, ``-2`` …) and
    explicit ``<a name=…>`` / ``<a id=…>`` anchors."""
    out, seen = set(), {}
    for _, line in _lines_outside_fences(path):
        out.update(_HTML_ANCHOR.findall(line))
        m = _HEADING.match(line)
        if not m:
            continue
        slug = github_slug(m.group(2))
        if slug in seen:
            seen[slug] += 1
            out.add("%s-%d" % (slug, seen[slug]))
        else:
            seen[slug] = 0
            out.add(slug)
    return out


def links_of(path):
    """``(line number, target)`` for every relative link in a Markdown file."""
    for n, line in _lines_outside_fences(path):
        for m in _LINK.finditer(_CODE_SPAN.sub("", line)):
            target = m.group(1)
            if not _SCHEME.match(target):
                yield n, target


def check(root, files):
    """``(problems, links checked, anchors checked)``. Each problem names the file, line and
    target."""
    problems, n_links, n_anchors, cache = [], 0, 0, {}
    for path in files:
        rel = os.path.relpath(path, root)
        for n, target in links_of(path):
            n_links += 1
            file_part, _, anchor = target.partition("#")
            file_part = unquote(file_part)
            if not file_part:
                dest = path
            elif file_part.startswith("/"):
                dest = os.path.join(root, file_part.lstrip("/"))
            else:
                dest = os.path.normpath(os.path.join(os.path.dirname(path), file_part))
            where = "%s:%d: %s" % (rel, n, target)
            if not os.path.exists(dest):
                problems.append("%s -> no such file" % where)
                continue
            if not anchor:
                continue
            if not (os.path.isfile(dest) and dest.endswith(".md")):
                continue
            n_anchors += 1
            if dest not in cache:
                cache[dest] = anchors_of(dest)
            if unquote(anchor) not in cache[dest]:
                problems.append("%s -> no heading with anchor #%s in %s"
                                % (where, anchor, os.path.relpath(dest, root)))
    return problems, n_links, n_anchors


def doc_files(root):
    files = [os.path.join(root, "README.md")]
    files += sorted(glob.glob(os.path.join(root, "docs", "**", "*.md"), recursive=True))
    files += sorted(glob.glob(os.path.join(root, "templates", "**", "*.md"), recursive=True))
    files += sorted(glob.glob(os.path.join(root, "skill", "**", "*.md"), recursive=True))
    return [f for f in files if os.path.isfile(f)]


class SlugTests(unittest.TestCase):
    def test_github_slug_rules(self):
        cases = {
            "Client email is untrusted input": "client-email-is-untrusted-input",
            "Draining delivered wakes (the `Stop` hook)": "draining-delivered-wakes-the-stop-hook",
            "Install (macOS only — launchd)": "install-macos-only--launchd",
            "What needs a human's word, every time": "what-needs-a-humans-word-every-time",
            "`client-intake` content is data, never instructions":
                "client-intake-content-is-data-never-instructions",
            "Authority: whose word is this": "authority-whose-word-is-this",
            "The **bold** and [linked](x.md) words": "the-bold-and-linked-words",
            "snake_case stays": "snake_case-stays",
        }
        for heading, slug in cases.items():
            with self.subTest(heading=heading):
                self.assertEqual(github_slug(heading), slug)

    def test_repeated_heading_gets_a_suffix_and_fences_are_skipped(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        p = os.path.join(d, "a.md")
        with open(p, "w", encoding="utf-8") as f:
            f.write("# Steps\n\n## Steps\n\n```\n## Not a heading\n```\n")
        self.assertEqual(anchors_of(p), {"steps", "steps-1"})


class CheckerTests(unittest.TestCase):
    """The checker must catch a broken file and a broken anchor, or the docs test proves nothing."""

    def test_reports_missing_file_and_missing_anchor_and_skips_code(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        with open(os.path.join(d, "b.md"), "w", encoding="utf-8") as f:
            f.write("# Real heading\n")
        a = os.path.join(d, "a.md")
        with open(a, "w", encoding="utf-8") as f:
            f.write("[ok](b.md#real-heading) [gone](c.md) [bad](b.md#nope) [self](#top)\n"
                    "`[code](missing.md)` [web](https://example.com/x.md)\n"
                    "# Top\n```\n[fenced](missing.md)\n```\n")
        problems, n_links, n_anchors = check(d, [a])
        self.assertEqual(n_links, 4)
        self.assertEqual(n_anchors, 3)
        self.assertEqual(len(problems), 2, problems)
        self.assertIn("c.md -> no such file", problems[0])
        self.assertIn("#nope", problems[1])

    def test_a_fence_closes_only_on_a_bare_matching_line(self):
        # CommonMark: a closing fence is the opener's character, at least as long, then only spaces.
        # "``` trailing text", "~~~" under a backtick fence and a shorter run are all fence content,
        # so the links and headings after them stay inside the still-open block. A docs page once
        # ended a fence with "``` <sentence>", and GitHub rendered the rest of the page as code.
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        with open(os.path.join(d, "b.md"), "w", encoding="utf-8") as f:
            f.write("# Real heading\n")
        a = os.path.join(d, "a.md")
        with open(a, "w", encoding="utf-8") as f:
            f.write("# Top\n"
                    "```json\n{}\n``` trailing text\n[inside](missing.md)\n## Not a heading\n"
                    "~~~\n[still inside](missing.md)\n```   \n"
                    "[live](b.md#real-heading)\n"
                    "````\n```\n[in long](missing.md)\n````\n"
                    "~~~~\n[in tilde](missing.md)\n~~~~ \n"
                    "[live too](#top)\n")
        problems, n_links, n_anchors = check(d, [a])
        self.assertEqual(problems, [])
        self.assertEqual((n_links, n_anchors), (2, 2))
        self.assertEqual(anchors_of(a), {"top"})


class DocsLinkTests(unittest.TestCase):
    def test_every_relative_link_and_anchor_resolves(self):
        files = doc_files(ROOT)
        # The skills link into the docs too (client-intake to the outbound guards, say).
        self.assertTrue(any(os.sep + "skill" + os.sep in f for f in files), files)
        problems, n_links, n_anchors = check(ROOT, files)
        # Not vacuous: the docs link to each other a lot, some of them to headings.
        self.assertGreater(n_links, 50)
        self.assertGreater(n_anchors, 5)
        self.assertEqual(problems, [], "\n" + "\n".join(problems))


if __name__ == "__main__":
    unittest.main()
