# SPDX-License-Identifier: MIT
# Copyright (c) 2026 David Malcolm
# SPDX-FileContributor: Claude Code (Anthropic), AI assistant
"""A minimal markdown-subset renderer, for inlining report files.

The project has a no-dependencies rule (see DATA-MODEL.md), and the
stdlib has no markdown renderer, so this implements just the subset
the drill-down reports actually use:

* ATX headings: ``#`` to ``####`` mapped to ``<h4>``..``<h6>`` --
  small headings, because the fragment lives inside a footnote
  block;
* fenced code blocks: `` ``` `` .. `` ``` ``;
* bullet lists (``-``/``*``) and numbered lists (``1.``);
* inline ``**bold**``, ``*italic*``, `` ``code`` ``;
* ``[text](url)`` links and bare ``https://`` autolinks;
* CriticMarkup polarity spans, ``{==text==}{>>good<<}`` /
  ``{==text==}{>>bad<<}``, rendered in the page's good/bad
  colours (the text reads fine without them);
* blank-line-separated paragraphs.

Everything is HTML-escaped *first* and the transforms then run on
the escaped text, so a report can never inject markup.  Constructs
outside the subset (tables, nested lists, blockquotes) render as
plain paragraphs, which is the honest degradation for a subset
renderer.
"""

from __future__ import annotations

import html
import re
from typing import List

_HEADING = re.compile(r"(#{1,4})\s+(.*)")
_BULLET = re.compile(r"[-*]\s+(.*)")
_NUMBERED = re.compile(r"\d+\.\s+(.*)")

_CODE_SPAN = re.compile(r"`([^`]+)`")
_BOLD = re.compile(r"\*\*([^*]+)\*\*")
_ITALIC = re.compile(r"\*([^*]+)\*")
_LINK = re.compile(r"\[([^\]]+)\]\(([^)\s]+)\)")
_BARE_URL = re.compile(r"(?<![\"'>=])(https?://[^\s<]+)")
_PR = re.compile(r"\bPR ([\w+-]+)/(\d+)\b")
#: CriticMarkup highlight-plus-comment, the convention for
#: annotating a span without claiming edit semantics:
#: "{==Six TPs gained==}{>>good<<}".  Only the two verdict
#: comments are recognized, mapping onto the design system's
#: .good/.bad status classes.  The regex runs on ESCAPED text
#: (see render), hence the entities.
_POLARITY = re.compile(
    r"\{==(.*?)==\}\{&gt;&gt;(good|bad)&lt;&lt;\}")

#: Analyzer warning references, linked to GCC's online docs.  The
#: lookbehind stops a longer option name (or a word) from being
#: matched mid-way through.
_ANALYZER_WARN = re.compile(r"(?<![\w-])-Wanalyzer-([a-z0-9-]+)")
_WARN_URL = ("https://gcc.gnu.org/onlinedocs/gcc/"
             "Static-Analyzer-Options.html#index-Wanalyzer-")


def inline(s: str) -> str:
    """The inline rules alone, for one-line note texts.

    Input must already be HTML-escaped; the rules are the only
    things that may introduce markup.
    """
    return _inline(s)


def _inline(s: str) -> str:
    # Code spans are extracted first and their content left
    # untouched: `**literal**` is code, not bold code.
    parts = _CODE_SPAN.split(s)
    out = []
    for i, part in enumerate(parts):
        if i % 2:
            # A code span that IS a warning name keeps its code
            # styling inside the link, the way gcc.gnu.org's own
            # pages cite warnings.
            if re.fullmatch(r"-Wanalyzer-[a-z0-9-]+", part):
                out.append(f'<a href="{_WARN_URL}{part[11:]!s}">'
                           f"<code>{part}</code></a>")
            else:
                out.append(f"<code>{part}</code>")
            continue
        part = _BOLD.sub(r"<strong>\1</strong>", part)
        part = _ITALIC.sub(r"<em>\1</em>", part)
        part = _LINK.sub(r'<a href="\2">\1</a>', part)
        # The lookbehind avoids re-linking the href of an <a> that
        # the [text](url) rule just emitted.
        part = _BARE_URL.sub(r'<a href="\1">\1</a>', part)
        part = _PR.sub(
            r'<a href="https://gcc.gnu.org/bugzilla/show_bug.cgi?id=\2">'
            r"PR \1/\2</a>", part)
        # The verdict comment becomes the status class; the span text
        # itself still reads without the colour (a phrase like "Six
        # TPs gained" carries its own polarity), so colour is never
        # the only channel.
        part = _POLARITY.sub(r'<span class="\2">\1</span>', part)
        part = _ANALYZER_WARN.sub(
            r'<a href="' + _WARN_URL + r'\1">\g<0></a>', part)
        out.append(part)
    return "".join(out)


def render(text: str) -> str:
    """Render the markdown subset to an HTML fragment."""
    # Escape first: the transforms below are the only things that
    # may introduce markup, so a report cannot inject any.
    lines = html.escape(text).splitlines()
    out: List[str] = []
    para: List[str] = []

    def flush_para():
        if para:
            out.append("<p>" + _inline(" ".join(para)) + "</p>")
            del para[:]

    i = 0
    while i < len(lines):
        line = lines[i]
        if line.startswith("```"):
            flush_para()
            block: List[str] = []
            i += 1
            while i < len(lines) and not lines[i].startswith("```"):
                block.append(lines[i])
                i += 1
            out.append("<pre class=\"repro\">"
                       + "\n".join(block) + "</pre>")
        elif _HEADING.match(line):
            flush_para()
            m = _HEADING.match(line)
            level = min(len(m.group(1)) + 3, 6)
            out.append(f"<h{level}>{_inline(m.group(2))}</h{level}>")
        elif _BULLET.match(line):
            flush_para()
            items = []
            while i < len(lines) and _BULLET.match(lines[i]):
                items.append(_inline(_BULLET.match(lines[i]).group(1)))
                i += 1
            out.append("<ul>"
                       + "".join(f"<li>{it}</li>" for it in items)
                       + "</ul>")
            continue
        elif _NUMBERED.match(line):
            flush_para()
            items = []
            while i < len(lines) and _NUMBERED.match(lines[i]):
                items.append(_inline(_NUMBERED.match(lines[i]).group(1)))
                i += 1
            out.append("<ol>"
                       + "".join(f"<li>{it}</li>" for it in items)
                       + "</ol>")
            continue
        elif not line.strip():
            flush_para()
        else:
            para.append(line.strip())
        i += 1
    flush_para()
    return "".join(out)
