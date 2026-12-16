# SPDX-License-Identifier: MIT
# Copyright (c) 2026 David Malcolm
# SPDX-FileContributor: Claude Opus 5 (Anthropic), AI assistant
"""HTML rendering.

Self-contained single-file output: styles are inlined and there are no
scripts, fonts or images, so a report can be mailed, attached to a bug,
or opened straight off disk years later and still render.

The colour language matches the terminal output deliberately -- green
for an improvement, red for a regression or a crash -- so the same
result reads the same way whichever format you looked at.
"""

from __future__ import annotations

import html
import math
import re
from datetime import datetime
from typing import Iterable, List, Optional, Sequence

from gab import bugmap, cwe as cwedb
from gab import markdown
from gab import trend
from gab.scoring import category_key

#: Indentation for a metric subrow.  A literal U+00A0 rather than
#: the &nbsp; entity: gab's HTML is well-formed XML, and &nbsp; is
#: not one of XML's predefined entities.
NBSP = "\u00a0"

STYLE = """
:root { color-scheme: light dark; }
body { font: 14px/1.5 system-ui, sans-serif; margin: 2rem auto; max-width: 70rem;
       padding: 0 1rem; }
h1 { font-size: 1.4rem; margin-bottom: 0.2rem; }
h2 { font-size: 1.1rem; margin-top: 2rem; border-bottom: 1px solid #8884;
     padding-bottom: 0.2rem; }
table { border-collapse: collapse; margin: 0.6rem 0; }
th, td { padding: 0.2rem 0.7rem 0.2rem 0; text-align: left;
         border-bottom: 1px solid #8882; }
th { font-weight: 600; }
td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; }
code, .mono { font-family: ui-monospace, monospace; font-size: 0.92em; }
.good { color: #0a7a28; }
.bad { color: #c02020; }
.alarm { color: #fff; background: #c02020; padding: 0.1rem 0.4rem;
         border-radius: 3px; font-weight: 600; }
.muted { color: #8889; }
a.good, a.good:visited { color: #0a7a28; }
a.bad, a.bad:visited { color: #c02020; }
a.muted, a.muted:visited { color: #8889; }
a.alarm, a.alarm:visited { color: #fff; }
.caveat { background: #fff6d5; border-left: 3px solid #e0b000;
          padding: 0.5rem 0.8rem; margin: 0.6rem 0; }
.repro { font-family: ui-monospace, monospace; font-size: 0.82em;
         color: #8889; word-break: break-all; }
.meta td:first-child { color: #8889; padding-right: 1.2rem; }
/* Out-of-scope and unchanged must not use the same visual channel:
   in a diff nearly every row is unchanged, so opacity is spoken for.
   Scope gets a tint and a rule; opacity means "nothing moved here". */
tr.oos { background: #8882; }
tr.oos > td:first-child { border-left: 3px solid #8887;
                          padding-left: 0.45rem; }
tr.quiet td { opacity: 0.55; }

/* A section's good/bad class tints its heading, not its contents:
   putting the colour on the details element made every row inside a
   regressed suite red, which buried the data it was meant to flag.
   (Keep angle brackets out of this stylesheet: it is served inside a
   style element, and an XML parser reads a bare open-angle as the
   start of a tag.  A test enforces this.) */
details.sect.bad, details.sect.good, details.sect.muted { color: inherit; }
details.sect.bad > summary { color: #c02020; }
details.sect.good > summary { color: #0a7a28; }
.cell.unchanged { background: none; color: inherit; min-width: 0; }
.cwe { border-bottom: 1px dotted #8887; cursor: help; }
.oos-tag { font-size: 0.72em; text-transform: uppercase;
           letter-spacing: 0.04em; color: #8889; border: 1px solid #8886;
           border-radius: 3px; padding: 0 0.35em; margin-left: 0.4em;
           white-space: nowrap; }
.cell { display: inline-block; min-width: 3.1em; padding: 0.1rem 0.3rem;
        border-radius: 3px; color: #111; text-align: center;
        font-variant-numeric: tabular-nums; }

/* Disclosure sections. */
details.sect { margin: 1.2rem 0; }
details.sect > summary { font-size: 1.1rem; font-weight: 600;
    cursor: pointer; padding: 0.25rem 0; border-bottom: 1px solid #8884;
    list-style-position: outside; }
details.sect > summary:hover { background: #8881; }
details.sect > .inner { padding-left: 0.2rem; }
details.suite > summary { font-size: 1.25rem; margin-top: 1rem;
    border-bottom: 2px solid #8886; }
summary .count { font-weight: 400; color: #8889; }
a.anchor { text-decoration: none; color: #8886; margin-left: 0.5rem;
    font-weight: 400; opacity: 0; }
summary:hover a.anchor, h2:hover a.anchor { opacity: 1; }
ul.notes { list-style: none; padding-left: 1.6em; margin: 0.4em 0; }
ul.notes > li { margin: 0.45em 0; text-indent: -1.6em; }
:target > summary { background: #e0b00033; }
nav.toc { margin: 0.8rem 0 1.5rem; padding: 0.6rem 0.9rem;
    border: 1px solid #8884; border-radius: 4px; }
nav.toc ul { margin: 0.3rem 0; padding-left: 1.2rem; }
nav.toc a { text-decoration: none; }
nav.toc a:hover { text-decoration: underline; }
.controls { margin: 0.5rem 0; }
.controls a { font-size: 0.85em; color: #8889; margin-right: 0.8rem; }

/* Charts.  Inline SVG with no script: a native title element gives a
   hover tooltip, which is all the interactivity a mailable, offline
   single file can honestly offer.  Marks are blue and status-red, both
   unused by the good/bad language above, so a chart never looks like a
   verdict.  Colours validated with scripts/validate_palette.py. */
svg.chart { display: block; max-width: 100%; height: auto;
            margin: 0.8rem 0; }
svg.chart .bar { fill: #2b6cb0; }
svg.chart .bar.timeout { fill: #c02020; }
svg.chart .line { fill: none; stroke: #2b6cb0; stroke-width: 2;
                  stroke-linejoin: round; }
svg.chart .dot { fill: #2b6cb0; }
svg.chart .axis { stroke: #8888; stroke-width: 1; fill: none; }
svg.chart .grid { stroke: #8883; stroke-width: 1; }
svg.chart .mark { stroke: #e0b000; stroke-width: 2;
                  stroke-dasharray: 4 3; }
svg.chart text { fill: #767676; font: 11px system-ui, sans-serif; }
svg.chart text.key { fill: #111; }

@media (prefers-color-scheme: dark) {
  svg.chart .bar { fill: #63a4e0; }
  svg.chart .bar.timeout { fill: #f25555; }
  svg.chart .line { stroke: #63a4e0; }
  svg.chart .dot { fill: #63a4e0; }
  svg.chart text { fill: #9a9a9a; }
  svg.chart text.key { fill: #e8e8e8; }
  .good, a.good, a.good:visited { color: #4ad06a; }
  .bad, a.bad, a.bad:visited { color: #ff6b6b; }
  details.sect.bad > summary { color: #ff6b6b; }
  details.sect.good > summary { color: #4ad06a; }
  .caveat { background: #3a3000; border-left-color: #e0b000; }
}
@media print { details.sect { display: block; } details.sect > .inner
    { display: block !important; } }
"""


def slug(*parts) -> str:
    """A stable, URL-safe id built from the given parts.

    Ids are namespaced by suite in a grouped report so that two suites'
    "regressed" sections do not collide.
    """
    text = "-".join(str(p) for p in parts if p)
    out = re.sub(r"[^a-zA-Z0-9]+", "-", text).strip("-").lower()
    return out or "section"


def section(title: str, inner: str, anchor: str, *, open_: bool = True,
            count: Optional[int] = None, cls: str = "",
            kind: str = "sect") -> str:
    """A collapsible, linkable section.

    Uses <details>/<summary> so expand/collapse needs no JavaScript, and
    carries the id on the <details> element so that the URL fragment
    addresses the whole section rather than just its heading.
    """
    if not inner:
        return ""
    label = esc(title)
    if count is not None:
        label += f" <span class=\"count\">({count})</span>"
    classes = f"{kind} {cls}".strip()
    open_text = ' open="open"' if open_ else ''
    return (
        f"<details class=\"{classes}\" id=\"{esc(anchor)}\""
        f"{open_text}>"
        f"<summary>{label}"
        f"<a class=\"anchor\" href=\"#{esc(anchor)}\" "
        f"title=\"link to this section\">#</a></summary>"
        f"<div class=\"inner\">{inner}</div></details>"
    )


def toc(entries: Sequence[tuple]) -> str:
    """Table of contents from (anchor, label) pairs."""
    entries = [e for e in entries if e]
    if not entries:
        return ""
    items = "".join(
        f"<li><a href=\"#{esc(a)}\">{esc(label)}</a></li>"
        for a, label in entries
    )
    return f"<nav class=\"toc\"><strong>Contents</strong><ul>{items}</ul></nav>"


def esc(x) -> str:
    return html.escape("" if x is None else str(x))


def document(title: str, body: str) -> str:
    """Wrap a body in a complete, self-contained page.

    The generator and timestamp go in both a <meta> tag and a visible
    footer: a report attached to a bug outlives the tool that made it,
    and the first question about an old one is always which version
    produced it.

    Deliberately *not* included: the hostname.  These reports are meant
    to be attachable to a public bug report, and the run directory
    already records the host for anyone who needs it locally.
    """
    from gab import __version__

    stamp = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")
    generator = f"gab {__version__}"
    footer = (f"<hr /><p class=\"muted\">Generated by "
              f"<strong>{esc(generator)}</strong> on {esc(stamp)}.</p>")
    return (
        "<!DOCTYPE html>\n"
        "<html xmlns=\"http://www.w3.org/1999/xhtml\" lang=\"en\">\n<head>\n"
        "<meta charset=\"utf-8\" />\n"
        "<meta name=\"viewport\" content=\"width=device-width, "
        "initial-scale=1\" />\n"
        f"<meta name=\"generator\" content=\"{esc(generator)}\" />\n"
        f"<meta name=\"date\" content=\"{esc(stamp)}\" />\n"
        f"<title>{esc(title)}</title>\n<style>{STYLE}</style>\n"
        f"</head>\n<body>\n<h1>{esc(title)}</h1>\n{body}\n{footer}\n"
        "</body>\n</html>\n"
    )


def meta_table(rows: Sequence[tuple]) -> str:
    cells = "".join(
        f"<tr><td>{esc(k)}</td><td class=\"mono\">{esc(v)}</td></tr>"
        for k, v in rows if v is not None
    )
    return f"<table class=\"meta\">{cells}</table>"


def table(headers: Sequence[str], rows: Iterable[Sequence],
          numeric: Sequence[int] = ()) -> str:
    def cls(i):
        return " class=\"num\"" if i in numeric else ""
    head = "".join(f"<th{cls(i)}>{esc(h)}</th>" for i, h in enumerate(headers))
    body = []
    for row in rows:
        tds = "".join(f"<td{cls(i)}>{c}</td>" for i, c in enumerate(row))
        body.append(f"<tr>{tds}</tr>")
    if not body:
        return ""
    return (f"<table><thead><tr>{head}</tr></thead>"
            f"<tbody>{''.join(body)}</tbody></table>")


def caveats(messages: Sequence[str], heading: str = "Caveats") -> str:
    if not messages:
        return ""
    items = "".join(f"<li>{esc(m)}</li>" for m in messages)
    return (f"<div class=\"caveat\"><strong>{esc(heading)}</strong>"
            f"<ul>{items}</ul></div>")


def pct(x) -> str:
    return "n/a" if x is None else f"{x * 100:.1f}%"


def signed(x, is_rate: bool) -> str:
    if x is None:
        return ""
    if is_rate:
        return f"{x * 100:+.1f}pp"
    return f"{x:+d}" if isinstance(x, int) else f"{x:+.3f}"


def tint(text: str, direction: str) -> str:
    """Wrap text in the class matching a 'better'/'worse'/'same' verdict."""
    if direction == "better":
        return f"<span class=\"good\">{text}</span>"
    if direction == "worse":
        return f"<span class=\"bad\">{text}</span>"
    return text


# -- whole-report renderers ---------------------------------------------

def dur(s: float) -> str:
    """A duration short enough for an axis tick.

    Three significant figures throughout: %g's default of six turns a
    99th percentile into "26.8999s", which invites reading precision
    into a number whose run-to-run spread is several percent.
    """
    if s is None:
        return ""
    if s < 1:
        return f"{s * 1000:.3g}ms"
    if s < 60:
        return f"{s:.3g}s"
    if s < 3600:
        return f"{s / 60:.3g}m"
    return f"{s / 3600:.3g}h"


def secs(t: float) -> str:
    """A timeout, always in seconds.

    `--timeout` takes seconds, so an axis of candidate timeouts reading
    "1.5m" makes the reader convert before they can use the number.
    """
    return f"{t:g}s"


def nice_step(top: float, n: int = 4) -> float:
    """A round gridline interval giving about `n` lines up to `top`."""
    if top <= 0:
        return 1.0
    raw = top / n
    mag = 10.0 ** math.floor(math.log10(raw))
    for m in (1, 2, 2.5, 5):
        if raw <= m * mag:
            return m * mag
    return 10 * mag


def _svg(inner: str, w: int, h: int, label: str) -> str:
    """An inline SVG figure.

    Carries its own namespace because the page is served as XHTML, and
    a role/aria-label so the chart announces itself to a screen reader
    -- the table beside it is the accessible fallback for the values.
    """
    return (f"<svg class=\"chart\" xmlns=\"http://www.w3.org/2000/svg\" "
            f"viewBox=\"0 0 {w} {h}\" width=\"{w}\" height=\"{h}\" "
            f"role=\"img\" aria-label=\"{esc(label)}\">{inner}</svg>")


def timing_histogram(summary: dict, w: int = 720, h: int = 240) -> str:
    """Wall time by log2 bucket, counts on a log axis.

    The count axis is logarithmic and says so.  The distribution spans
    four orders of magnitude -- on sv-comp, ~11000 tests in the 0.25s
    bucket against ~150 in the 32s one -- and on a linear axis the slow
    cluster, which is the only part anyone reads this chart to find,
    is a sub-pixel sliver.
    """
    bins = summary.get("bins") or []
    n_to = summary.get("n_timeout") or 0
    if not bins:
        return ""
    pad_l, pad_r, pad_t, pad_b = 52, 12, 24, 42
    pw, ph = w - pad_l - pad_r, h - pad_t - pad_b
    gap = 14 if n_to else 0      # keep the timeout bar visually apart
    cols = len(bins) + (1 if n_to else 0)
    cw = (pw - gap) / cols

    def fy(c):          # log10(count) + 1, so a count of 1 still shows
        return math.log10(c) + 1.0

    top = max(fy(max(b["count"] for b in bins)), fy(n_to) if n_to else 0)
    parts = []

    for p in range(1, int(math.floor(top)) + 1):   # 1, 10, 100, ...
        y = pad_t + ph - (p / top) * ph
        parts.append(f"<line class=\"grid\" x1=\"{pad_l}\" y1=\"{y:.1f}\" "
                     f"x2=\"{pad_l + pw}\" y2=\"{y:.1f}\" />")
        parts.append(f"<text x=\"{pad_l - 6}\" y=\"{y + 4:.1f}\" "
                     f"text-anchor=\"end\">{10 ** (p - 1)}</text>")

    for i, b in enumerate(bins + ([{"lo": None, "hi": None,
                                    "count": n_to}] if n_to else [])):
        is_to = b["lo"] is None
        bh = (fy(b["count"]) / top) * ph
        x = pad_l + i * cw + (gap if is_to else 0)
        y = pad_t + ph - bh
        cls = "bar timeout" if is_to else "bar"
        if is_to:
            tip = f"timed out: {b['count']} tests"
        else:
            tip = (f"{dur(b['lo'])} to {dur(b['hi'])}: "
                   f"{b['count']} tests")
        parts.append(
            f"<rect class=\"{cls}\" x=\"{x + 1:.1f}\" y=\"{y:.1f}\" "
            f"width=\"{max(1.0, cw - 2):.1f}\" height=\"{bh:.1f}\">"
            f"<title>{esc(tip)}</title></rect>")
        # Label every other bucket boundary; all of them collide.
        # Boundaries are powers of two, so print them exactly rather
        # than through dur(), which would render 128s as "2.13m".
        if not is_to and i % 2 == 0:
            lo_v = b["lo"]
            tick = (f"{lo_v * 1000:g}ms" if lo_v < 1 else f"{lo_v:g}s")
            parts.append(
                f"<text x=\"{x + cw / 2:.1f}\" y=\"{pad_t + ph + 14}\" "
                f"text-anchor=\"middle\">{esc(tick)}</text>")
        if is_to:
            parts.append(
                f"<text class=\"key\" x=\"{x + cw / 2:.1f}\" "
                f"y=\"{pad_t + ph + 14}\" text-anchor=\"middle\">"
                f"timed out</text>")

    parts.append(f"<line class=\"axis\" x1=\"{pad_l}\" y1=\"{pad_t + ph}\" "
                 f"x2=\"{pad_l + pw}\" y2=\"{pad_t + ph}\" />")
    parts.append(f"<text x=\"{pad_l}\" y=\"{h - 8}\">wall time "
                 f"(log2 buckets)</text>")
    parts.append(f"<text x=\"0\" y=\"11\">tests (log scale)</text>")
    return _svg("".join(parts), w, h,
                "Histogram of per-test wall time, log2 buckets, "
                "logarithmic count axis")


def timeout_cost_chart(summary: dict, w: int = 720, h: int = 230) -> str:
    """Tests lost against candidate timeout: the decision chart.

    Reads directly as "set the timeout here, lose this many".  A knee
    means a cluster of tests sits just above that point, which is the
    thing you want to not cut through.
    """
    curve = summary.get("curve") or []
    if len(curve) < 2:
        return ""
    pad_l, pad_r, pad_t, pad_b = 52, 64, 24, 42
    pw, ph = w - pad_l - pad_r, h - pad_t - pad_b
    xs = [c["timeout"] for c in curve]
    lo, hi = math.log10(min(xs)), math.log10(max(xs))
    peak = max(c["total_lost"] for c in curve) or 1
    step = nice_step(peak)
    top = math.ceil(peak / step) * step

    def px(t):
        return pad_l + (0 if hi == lo else
                        (math.log10(t) - lo) / (hi - lo)) * pw

    def py(n):
        return pad_t + ph - (n / top) * ph

    parts = []
    v = 0.0
    while v <= top + 1e-9:
        y = py(v)
        parts.append(f"<line class=\"grid\" x1=\"{pad_l}\" y1=\"{y:.1f}\" "
                     f"x2=\"{pad_l + pw}\" y2=\"{y:.1f}\" />")
        parts.append(f"<text x=\"{pad_l - 6}\" y=\"{y + 4:.1f}\" "
                     f"text-anchor=\"end\">{v:g}</text>")
        v += step

    cur = summary.get("timeout")
    if cur and min(xs) <= cur <= max(xs):
        x = px(cur)
        parts.append(f"<line class=\"mark\" x1=\"{x:.1f}\" y1=\"{pad_t}\" "
                     f"x2=\"{x:.1f}\" y2=\"{pad_t + ph}\" />")
        parts.append(f"<text class=\"key\" x=\"{x - 5:.1f}\" "
                     f"y=\"{pad_t + 10}\" text-anchor=\"end\">"
                     f"current ({esc(secs(cur))})</text>")

    d = " ".join(("M" if i == 0 else "L")
                 + f"{px(c['timeout']):.1f},{py(c['total_lost']):.1f}"
                 for i, c in enumerate(curve))
    parts.append(f"<path class=\"line\" d=\"{d}\" />")

    for c in curve:
        x, y = px(c["timeout"]), py(c["total_lost"])
        tip = (f"timeout {secs(c['timeout'])}: {c['total_lost']} tests lost"
               f" ({c['newly_lost']} newly), "
               f"{dur(c['cpu_saved'])} cpu saved")
        parts.append(
            f"<circle class=\"dot\" cx=\"{x:.1f}\" cy=\"{y:.1f}\" r=\"4\">"
            f"<title>{esc(tip)}</title></circle>")
        parts.append(f"<text x=\"{x:.1f}\" y=\"{pad_t + ph + 14}\" "
                     f"text-anchor=\"middle\">{esc(secs(c['timeout']))}"
                     f"</text>")

    last = curve[-1]
    parts.append(f"<text class=\"key\" x=\"{px(last['timeout']) + 8:.1f}\" "
                 f"y=\"{py(last['total_lost']) + 4:.1f}\">"
                 f"{last['total_lost']} lost</text>")
    parts.append(f"<line class=\"axis\" x1=\"{pad_l}\" y1=\"{pad_t + ph}\" "
                 f"x2=\"{pad_l + pw}\" y2=\"{pad_t + ph}\" />")
    parts.append(f"<text x=\"{pad_l}\" y=\"{h - 8}\">timeout setting "
                 f"(log scale)</text>")
    parts.append(f"<text x=\"0\" y=\"11\">tests lost</text>")
    return _svg("".join(parts), w, h,
                "Tests lost against candidate timeout setting")


def render_timing(summary: dict) -> str:
    """The timing section: two charts and the numbers behind them."""
    if not summary:
        return ""
    pcts = summary.get("percentiles") or {}
    rows = [[k, dur(v)] for k, v in pcts.items() if v is not None]
    rows.append(["max", dur(summary.get("max"))])
    head = (f"<p>{summary['n_completed']} test(s) ran to completion, "
            f"{summary['n_timeout']} timed out"
            + (f", timeout {esc(secs(summary['timeout']))}"
               if summary.get("timeout") else "") + ".  "
            "Every test that ran is counted, including those that ended "
            "in a compile error or an ICE: the analyzer can burn its "
            "full budget before the failure, so those cost wall time "
            "and are subject to the timeout like any other.</p>")
    cost = ""
    if summary.get("curve"):
        cost = ("<h3>Cost of a shorter timeout</h3>"
                + timeout_cost_chart(summary)
                + table(["timeout", "newly lost", "total lost",
                         "cpu saved"],
                        [[secs(c["timeout"]), c["newly_lost"],
                          c["total_lost"], dur(c["cpu_saved"])]
                         for c in summary["curve"]], numeric=[1, 2, 3]))
    return (head + timing_histogram(summary)
            + table(["percentile", "wall"], rows)
            + cost
            + "<p class=\"muted\">Wall time, because that is what the "
              "timeout is enforced on.  Run-to-run spread on wall is "
              "6.3% median / 26% p95, so read the shape, not the exact "
              "position of a bar.</p>")


def render_score(report, manifest: dict, run_dir: str, castle=None,
                 timing=None, disputes=None) -> str:
    tc = manifest.get("toolchain") or {}
    suite = manifest.get("suite") or {}
    body, entries = _score_body(report, manifest, run_dir, prefix="",
                                castle=castle, timing=timing,
                                disputes=disputes)
    title = f"gab score -- {suite.get('name')} / {tc.get('name')}"
    return document(title, toc(entries) + body)


def _score_body(report, manifest: dict, run_dir: str, prefix: str,
                castle=None, timing=None, disputes=None):
    """Body fragment plus (anchor, label) pairs for a table of contents."""
    tc = manifest.get("toolchain") or {}
    suite = manifest.get("suite") or {}
    c = report.overall
    m = report.macro
    parts, entries = [], []

    def add(title, inner, key, **kw):
        anchor = slug(prefix, key)
        html_ = section(title, inner, anchor, **kw)
        if html_:
            parts.append(html_)
            entries.append((anchor, title))

    parts.append(meta_table([
        ("run", run_dir),
        ("toolchain", f"{tc.get('name')} -- {tc.get('version')}"),
        ("build", f"{tc.get('build_type')} (-fchecking={tc.get('fchecking')})"),
        ("target", tc.get("target")),
        ("suite", f"{suite.get('name')} v{suite.get('version')}"
                  + ("  [subset]" if suite.get("subset") else "")),
        ("suite content", (suite.get("content_hash") or "")[:16]),
        ("matcher", report.matcher),
        ("scope", f"{report.scope['n_tests_scored']} of "
                  f"{report.scope['n_tests_available']} tests"),
    ]))

    score_txt = "n/a" if m["score"] is None else f"{m['score']:+.3f}"
    add("Overall", table(
        ["TP", "FP", "FN", "TN", "precision", "recall", "FPR", "accuracy",
         "F1"],
        [[c.TP, c.FP, c.FN, c.TN, pct(c.precision), pct(c.recall),
          pct(c.fpr), pct(c.accuracy), pct(c.f1)]],
        numeric=range(9))
        + f"<p>Category-averaged over {m['n_categories']} categories: "
          f"TPR {pct(m['tpr'])}, FPR {pct(m['fpr'])}, "
          f"score <strong>{esc(score_txt)}</strong></p>", "overall")

    if report.excluded:
        by_status = {}
        for v in report.excluded:
            by_status.setdefault(v.status, []).append(v.name)
        add("Excluded from scoring",
            "<p><span class=\"alarm\">the compiler did not deliver a "
            "verdict for these</span></p>"
            + table(["status", "count", "tests"],
                    [[esc(st), len(n),
                      f"<span class=\"mono\">{esc(', '.join(n[:20]))}</span>"]
                     for st, n in sorted(by_status.items())], numeric=[1]),
            "excluded", cls="bad")

    if disputes and disputes.get("n_active"):
        add("Disputed ground truth", _disputes_html(disputes),
            "disputed")

    if castle:
        add("CASTLE score grid",
            render_castle_grid(castle["rows"], castle.get("cwe_names"),
                               castle.get("out_of_scope")),
            "castle-grid")

    add("By category", table(
        ["category", "TP", "FP", "FN", "TN", "recall", "precision"],
        [[cwe_span(name, cwe_from_category(name)), cc.TP, cc.FP, cc.FN,
          cc.TN, pct(cc.recall), pct(cc.precision)]
         for name, cc in sorted(report.by_category.items(),
                                key=lambda kv: category_key(kv[0]))],
        numeric=[1, 2, 3, 4, 5, 6]), "by-category")

    if timing:
        add("Timing", render_timing(timing), "timing", open_=False)

    return "\n".join(parts), entries


def _disputes_html(disputes: dict) -> str:
    """The disputes section of a score page.

    A caveat banner first -- the numbers above are the suite's own,
    and disputes are recorded disagreement, not exclusions.  Then one
    collapsible group per *distinct* rationale: a template family's
    near-identical entries share their rationale, so it is written
    once (as the group's summary) with the affected tests listed
    inside, rather than repeated on every row.
    """
    entries = disputes.get("entries") or []
    verdicts = {}
    for e in entries:
        v = e.get("verdict") or "?"
        verdicts[v] = verdicts.get(v, 0) + 1
    counted = ", ".join(f"{n} as {v}" for v, n in sorted(verdicts.items()))
    out = [caveats([
        f"{len(entries)} disputed expectation(s) -- all still counted "
        f"in the scores above ({counted}); nothing is excluded. "
        "These are disagreements about ground truth, recorded on "
        "the side.",
    ], heading="Disputed ground truth")]

    groups = {}
    order = []
    for e in entries:
        key = (e.get("rationale") or "", e.get("kind") or "")
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(e)
    for rationale, kind in order:
        members = groups[(rationale, kind)]
        rows = "".join(
            "<tr>"
            f"<td><span class=\"mono\">{esc(e.get('test') or '')}"
            "</span></td>"
            f"<td>{esc(e.get('variant') or '')}</td>"
            f"<td>{esc(e.get('verdict') or '')}</td>"
            "</tr>"
            for e in members)
        out.append(
            "<details class=\"dispute-group\" open>"
            f"<summary>{len(members)} test(s) "
            f"[{esc(kind)}]: {esc(rationale)}</summary>"
            "<table><thead><tr><th>test</th><th>variant</th>"
            "<th>current</th></tr></thead>"
            f"<tbody>{rows}</tbody></table></details>")

    stale = disputes.get("stale") or []
    if stale:
        names = ", ".join(sorted(
            {s.get("test") or "?" for s in stale}))
        out.append(caveats([
            f"content moved under {len(stale)} dispute(s): {names}",
        ]))
    return "".join(out)


def _url_label(url: str) -> str:
    """A label for a note's upstream link.
    The link is usually one specific page, so name it.
    """
    import re as _re
    m = _re.search(r"gcc\.gnu\.org/gcc-(\d+)/changes\.html", url)
    if m:
        return f"GCC {m.group(1)} changes"
    m = _re.search(r"bugzilla/show_bug\.cgi\?id=(\d+)", url)
    if m:
        return f"PR {m.group(1)}"
    return "source"


def _col_short(col: dict) -> str:
    """A readable name for a column: 'GCC 11.5.0' rather than
    'gcc11', with the snapshot date for trunk builds so the two
    17.0.0 columns stay distinct."""
    import re as _re
    m = _re.search(r"\(GCC\) (\d+\.\d+\.\d+)(?: (\d{8}))?",
                   col.get("description") or "")
    if m:
        out = "GCC " + m.group(1)
        if m.group(2):
            out += " " + m.group(2)
        return out
    return col.get("label") or "?"


def render_trend(data: dict, notes: Optional[dict] = None,
                 apply_disputes: bool = False) -> str:
    """The `gab trend` page: one column per run, movement between
    adjacent runs, per suite and per category.

    Values wear the text ink; the *change from the previous column*
    is a separate coloured mark (the design system's .good/.bad
    status classes) that always carries its sign, so colour is never
    the only channel and the page reads correctly in greyscale.

    With APPLY_DISPUTES, the tables show the scores with disputed
    expectations applied, and each dispute carries a footnote at
    the first column where applying it changed a number.
    """
    cols = data["columns"]
    labels = [esc(c["label"]) for c in cols]
    parts, entries = [], []

    parts.append(meta_table(
        [("points", len(cols))] +
        [(c["label"], c["description"] or c["dir"]) for c in cols]))
    parts.append(
        "<p class=\"muted\">Green marks a change for the better "
        "against the previous column, red for the worse; every delta "
        "carries its sign, so the page reads in greyscale.  "
        "Percentages are scored under the matcher recorded in each "
        "run; counts move only when the compiler did.</p>")
    if apply_disputes:
        # Said once, prominently, at the top -- a number that is not
        # the suite's own must be impossible to miss, not something
        # the reader discovers at the third footnote.
        parts.append(caveats([
            "scores shown with disputed expectations applied "
            "(--apply-disputes): each is re-scored into the "
            "\"the analyzer was right\" cell, and a footnote marks "
            "the first column where that changed a number",
            "the suite's own numbers are what the same command "
            "without --apply-disputes shows",
        ], heading="Disputes applied"))

    matched = (notes or {}).get("matched", {})
    for w in (notes or {}).get("warnings", []):
        parts.append(caveats([esc(w)],
                              heading="Notes that matched nothing"))

    for name, s in data["suites"].items():
        inner = []
        d = s.get("disputes") or {}
        if s["hash_mismatch"]:
            inner.append(caveats([
                "suite content differs between these runs "
                "(hashes " + ", ".join((h or "?")[:8]
                                       for h in s["hashes"])
                + "); the movement below mixes suite and compiler "
                "change", ], heading="Incomparable content"))
        for m in ("missing",):
            for entry in s.get(m) or []:
                inner.append(caveats([f"missing suite: {esc(entry)}"]))

        # Notes live with their table: suite-level notes under the
        # Overall table, category notes inside their collapsed block
        # (so the summary's [n] markers are an honest preview of what
        # expanding reveals).  Numbers follow display order, so each
        # block's notes are contiguous.
        movers = {cat: c for cat, c in s["categories"].items()
                  if trend.moved(c, apply_disputes)}
        display_cats = [None] + sorted(movers,
                                       key=lambda cat: (-movers[cat]["sites"],
                                                        cat))
        if len(s["categories"]) == 1:
            # The single category IS the suite: its notes fold into
            # the Overall block, which is the only one rendered.
            only_cat = next(iter(s["categories"]))
            display_cats = [None]
            notes_by_cat = {None: []}
            for (sname, cat, i), es in matched.items():
                if sname == name:
                    notes_by_cat[None].extend(
                        (i, e) for e in es
                        if cat in (None, only_cat))
        else:
            notes_by_cat = {}
            for (sname, cat, i), es in matched.items():
                if sname == name:
                    notes_by_cat.setdefault(cat, []).extend(
                        (i, e) for e in es)

        # Applied disputes become footnotes of their own, so the
        # numbers can say "0" while the page still says where each
        # zero came from.  One footnote per group (same rationale),
        # attached at the first column where applying it changed a
        # number -- a long-lived adjustment reads as one annotation,
        # not a row of them.
        if apply_disputes:
            for g in (s.get("applied") or {}).get("groups") or []:
                if not g["columns"]:
                    continue
                gcat = (None if len(s["categories"]) == 1
                        else g["category"])
                tests = g["tests"]
                if len(tests) == 1:
                    subject = tests[0]
                else:
                    shown = ", ".join(tests[:2])
                    if len(tests) > 2:
                        shown += ", …"
                    subject = f"{len(tests)} tests ({shown})"
                notes_by_cat.setdefault(gcat, []).append((
                    g["columns"][0],
                    {"dispute": True,
                     "cols": trend.col_runs(labels, g["columns"]),
                     "note": f"{subject} re-scored {g['from']} → "
                             f"{g['to']} — {g['rationale']}",
                     "url": g["url"]}))
        n_seq = 0
        for cat in display_cats:
            for i, e in sorted(notes_by_cat.get(cat, []),
                               key=lambda t: t[0]):
                n_seq += 1
                e["n"] = n_seq
        # Notes on categories that never moved still render (under
        # their name, after the blocks), so they need numbers too.
        for cat in sorted((c for c in notes_by_cat
                           if c not in display_cats),
                          key=lambda c: (c is not None, c or "")):
            for i, e in sorted(notes_by_cat[cat], key=lambda t: t[0]):
                n_seq += 1
                e["n"] = n_seq

        by_label = {c["label"]: c for c in data["columns"]}

        def note_item(e, with_pair=True):
            sname = slug(f"trend-{name}")
            if e.get("dispute"):
                # An applied-dispute footnote: the columns are where
                # it was applied, not a from → to transition.
                lead = (f"<strong>[{e['n']}] {e['cols']}"
                        "</strong> — ")
            elif with_pair:
                pair = (f"{_col_short(by_label[e['from']])} → "
                        f"{_col_short(by_label[e['to']])}")
                lead = f"<strong>[{e['n']}] {pair}</strong> — "
            else:
                lead = f"<strong>[{e['n']}]</strong> — "
            body = markdown.inline(esc(e["note"]))
            if e.get("url"):
                body += (f" <a href=\"{esc(e['url'])}\">"
                         f"[{_url_label(e['url'])}]</a>")
            rp = e.get("report")
            if e.get("report_text") is not None and rp in report_anchors:
                body += (f" <a href=\"#{report_anchors[rp]}\">"
                         "[full report]</a>")
            if e.get("report_missing"):
                body += (" <span class=\"muted\">(report file "
                         "missing)</span>")
            return f"<li id=\"{sname}-note-{e['n']}\">{lead}{body}</li>"

        def notes_list(cat, with_pair=True):
            items = [note_item(e, with_pair)
                     for i, e in sorted(notes_by_cat.get(cat, []),
                                        key=lambda t: t[0])]
            if not items:
                return ""
            return '<ul class="notes">' + "".join(items) + "</ul>"

        # Distinct reports are inlined once and anchored; entries
        # link to them rather than each embedding a copy.
        report_anchors = {}
        report_html = []
        all_notes = [e for es in notes_by_cat.values() for i, e in es]
        for e in all_notes:
            rp = e.get("report")
            if (not rp or rp in report_anchors
                    or e.get("report_text") is None):
                continue
            anchor = f"{slug(f'trend-{name}')}-report-{len(report_anchors) + 1}"
            report_anchors[rp] = anchor
            from pathlib import PurePosixPath
            base = esc(PurePosixPath(rp).name)
            report_html.append(
                f"<details class=\"sect\" id=\"{anchor}\">"
                f"<summary>full report: {base}</summary>"
                "<div class=\"inner\">"
                + markdown.render(e["report_text"])
                + "</div></details>")

        header = ["category"] + labels
        rows = []

        def marker_html(nums):
            """Superscript note markers, consecutive runs collapsed
            to a range linking at the first: the notes list renders
            each run adjacently, so one link lands the reader on the
            whole bulleted group.  A cell's numbers are always one
            run (numbering is display order); a summary's may be
            several."""
            sname = slug(f"trend-{name}")
            runs = []
            for n in sorted(nums):
                if runs and n == runs[-1][1] + 1:
                    runs[-1][1] = n
                else:
                    runs.append([n, n])
            out = []
            for a, b in runs:
                label = f"[{a}]" if a == b else f"[{a}–{b}]"
                out.append(f"<sup><a href=\"#{sname}-note-{a}\">"
                           f"{label}</a></sup>")
            return "".join(out)

        def cell_markers(cat, i):
            """Note markers for this (category, to-column), placed on
            the change itself, so an expanded block points straight
            at the explanation."""
            nums = [e["n"] for i2, c2, e in
                    ((i2, c2, e)
                     for cat_l, lst in notes_by_cat.items()
                     for i2, e in lst
                     for c2 in [cat_l])
                    if c2 == cat and i2 == i and not e.get("dispute")]
            if not nums:
                return ""
            return "<br />" + marker_html(nums)

        def dispute_markers(cat, i):
            """Footnote markers for a dispute applied at this column.

            Only the first column of each dispute's range carries
            the marker, so a long-lived adjustment reads as one
            annotation, not a row of them; the footnote itself names
            the full range.
            """
            nums = [e["n"] for c2, lst in notes_by_cat.items()
                    for i2, e in lst
                    if e.get("dispute") and (c2 == cat or cat is None)
                    and i2 == i]
            if not nums:
                return ""
            return "<br />" + marker_html(nums)

        def metric_rows(rows, label, metric, series, cat=None,
                        raw_series=None):
            cells = [label]
            for i, v in enumerate(series):
                val = "—" if v is None else (
                    f"{100*v:.1f}%" if metric in ("recall", "precision",
                                                  "accuracy") else str(v))
                delta = ""
                if i > 0 and v is not None and series[i-1] is not None:
                    d = v - series[i-1]
                    if d:
                        good = (d > 0) == trend.METRIC_GOOD_WHEN_UP[metric]
                        cls = "good" if good else "bad"
                        if metric in ("recall", "precision", "accuracy"):
                            txt = f"{100*d:+.1f}pp"
                        else:
                            txt = f"{d:+d}"
                        delta = (f"<br /><span class=\"{cls}\">"
                                 f"{esc(txt)}</span>")
                # The TP cell carries the (category, column) note
                # markers, right after the delta it explains.
                if metric == "TP":
                    delta += cell_markers(cat, i)
                # A count cell that an applied dispute moved carries
                # the dispute's footnote, so a re-scored number never
                # looks like the suite's own.
                if (apply_disputes and raw_series is not None
                        and metric in ("TP", "FN", "FP")
                        and raw_series[i] != v):
                    delta += dispute_markers(cat, i)
                cells.append(val + delta)
            rows.append(cells)

        rows = [header]
        rows.append([f"<strong>Overall</strong>"] + [""] * len(labels))
        ov = s["overall_applied"] if apply_disputes else s["overall"]
        for m in trend.METRICS:
            metric_rows(rows, m, m, ov[m], cat=None,
                        raw_series=s["overall"][m])
        inner.append(table(header, rows[1:]))
        inner.append(notes_list(None))
        if d.get("n_active"):
            items = []
            for e in d.get("entries") or []:
                what = (f"{esc(e.get('test') or '?')} "
                        f"({esc(e.get('kind') or '?')})")
                body = esc(e.get("rationale") or "")
                if e.get("url"):
                    body += (f" <a href=\"{esc(e['url'])}\">"
                             f"[{_url_label(e['url'])}]</a>")
                items.append(f"<li><strong>{what}</strong> — {body}</li>")
            tail = ("re-scored above where applied" if apply_disputes
                    else "still counted above")
            inner.append(
                f'<details class="sect">'
                f"<summary>Disputed ground truth "
                f"({d['n_active']} expectation(s), {tail})</summary>"
                f'<div class="inner">'
                f'<ul class="notes">{"".join(items)}</ul>'
                "</div></details>")

        # The bug map, rendered as the third annotation layer: known
        # causes with their per-column state, plus the expect-validation
        # lines wherever a mapped failure vanishes -- the payoff of the
        # expect field.  Annotate-only; nothing here changes a number.
        bm = s.get("bugmap") or {}
        if bm.get("available"):
            last = len(labels) - 1
            cov = bm["coverage"]
            n_attr = sum(cov[o][last][1] for o in ("FN", "FP"))
            n_total = sum(cov[o][last][0] for o in ("FN", "FP"))
            sname = slug(f"trend-{name}")
            items = []
            for key, meta in bm["entries"].items():
                lead = (f'<strong>[{esc(str(key))}]</strong> '
                        f"{esc(meta['summary'])}")
                if meta["id"] is not None:
                    lead += (f' <a href="https://gcc.gnu.org/bugzilla/'
                             f'show_bug.cgi?id={meta["id"]}">'
                             f"[PR {meta['id']}]</a>")
                else:
                    lead += (f' <span class="muted">[{meta["disposition"]
                                          or meta["kind"]}]</span>')
                sub = []
                for bl in bm["blocks"]:
                    if bl["entry"] != key:
                        continue
                    active_cols = [i for i, st in
                                   enumerate(bl["states"])
                                   if st == "active"]
                    where = (f"active in {trend.col_runs(labels, active_cols)}"
                             if active_cols else "no longer failing")
                    names = ", ".join(bl["match_names"][:3])
                    if len(bl["match_names"]) > 3:
                        names += ", …"
                    sub.append(
                        f"<li>{esc(bl['outcome'])} in {esc(names)}: "
                        f"{where}; {bl['covered'][last]} covered in "
                        f"{labels[last]} — expect: "
                        f"{esc(bl['expect'])}</li>")
                items.append(
                    f'<li id="{sname}-cause-{esc(str(key))}">{lead}'
                    f'<ul>{"".join(sub)}</ul></li>')
            transitions = []
            for i in range(1, len(labels)):
                for bl in bm["blocks"]:
                    if (bl["states"][i - 1] == "active"
                            and bl["states"][i] == "stale"):
                        transitions.append(
                            f"<li><strong>[{esc(str(bl['entry']))}]"
                            f"</strong> mapped failures vanished at "
                            f"{labels[i - 1]} → {labels[i]} — expect: "
                            f"{esc(bl['expect'])}</li>")
            n = len(bm["entries"])
            summary = (f"Known causes ({n} "
                       f"entr{'y' if n == 1 else 'ies'}; {n_attr} of "
                       f"{n_total} scored failures attributed in "
                       f"{labels[last]})")
            inner.append(
                f'<details class="sect"><summary>{summary}</summary>'
                f'<div class="inner">'
                f'<ul class="notes">{"".join(items)}</ul>'
                + (f'<p><strong>Expect-validation</strong></p>'
                   f'<ul class="notes">{"".join(transitions)}</ul>'
                   if transitions else "")
                + "</div></details>")

        static = len(s["categories"]) - len(movers)
        if len(s["categories"]) == 1:
            # A single category is the suite: the Overall block above
            # already says everything the category block would.
            only = esc(next(iter(s["categories"])))
            inner.append(f"<p class=\"muted\">one category, '{only}'; "
                         "the Overall block above is the whole "
                         "suite</p>")
        else:
            for cat in display_cats[1:]:
                c = movers[cat]
                crows = []
                cat_rows = (c["rows_applied"] if apply_disputes
                            else c["rows"])
                for m in trend.METRICS:
                    metric_rows(crows, NBSP + m, m, cat_rows[m],
                                cat=cat, raw_series=c["rows"][m])
                cat_notes = notes_list(cat)
                marker_sup = ("" if not notes_by_cat.get(cat) else
                              " " + marker_html(
                                  [e["n"] for i, e in
                                   notes_by_cat[cat]]))
                # Known-cause markers: a category carrying an active
                # bugmap entry links to its Known-causes entry, the
                # same way notes markers preview their block.
                bm_keys = []
                for bl in (s.get("bugmap") or {}).get("blocks") or []:
                    if (bl["match_kind"] == "categories"
                            and cat in bl["match_names"]
                            and "active" in bl["states"]
                            and bl["entry"] not in bm_keys):
                        bm_keys.append(bl["entry"])
                if bm_keys:
                    sname = slug(f"trend-{name}")
                    marker_sup += "".join(
                        f'<sup><a href="#{sname}-cause-{esc(str(k))}">'
                        f"[{esc(str(k))}]</a></sup>" for k in bm_keys)
                inner.append(
                    "<details class=\"sect\">"
                    f"<summary>{esc(cat)} "
                    f"({c['sites']} flaw sites)"
                    f"{marker_sup}</summary>"
                    f"<div class=\"inner\">{table(header, crows)}"
                    f"{cat_notes}</div></details>")
            if static:
                inner.append(f"<p class=\"muted\">({static} categories "
                             "never moved; omitted)</p>")
            # Notes on non-rendered categories must not silently
            # vanish: a static category with notes keeps them, under
            # its name, after the blocks.
            for cat, lst in sorted(notes_by_cat.items(),
                                   key=lambda kv: (kv[0] is not None,
                                                   kv[0] or "")):
                if cat is None or cat in movers:
                    continue
                items = notes_list(cat)
                if items:
                    inner.append(f"<p><strong>{esc(cat)}</strong> "
                                 "(never moved; notes below)</p>")
                    inner.append(items)

        if report_html:
            inner.append("<h3>Reports</h3>")
            inner.append("".join(report_html))

        anchor = slug(f"trend-{name}")
        parts.append(section(name, "".join(inner), anchor))
        entries.append((anchor, name))

    return document("gab trend", toc(entries) + "\n".join(parts))


def render_score_group(reports, group_manifest: dict, root: str) -> str:
    """Score report for a multi-suite run: a summary then one section
    per suite, each independently linkable and collapsible."""
    tc = group_manifest.get("toolchain") or {}
    parts, entries = [], []

    parts.append(meta_table([
        ("run", root),
        ("toolchain", f"{tc.get('name')} -- {tc.get('version')}"),
        ("build", tc.get("build_type")),
        ("matcher", reports[0][3].matcher if reports else None),
        ("suites", ", ".join(name for name, *_ in reports)),
    ]))

    rows, totals = [], {"TP": 0, "FP": 0, "FN": 0, "TN": 0}
    for name, _child, manifest, rep, *_ in reports:
        c, m = rep.overall, rep.macro
        for k in totals:
            totals[k] += getattr(c, k)
        su = manifest.get("suite") or {}
        rows.append([
            f"<a href=\"#{esc(slug(name))}\">{esc(name)}</a>",
            esc(su.get("version")), rep.scope["n_tests_scored"],
            c.TP, c.FP, c.FN, c.TN, pct(c.recall), pct(c.precision),
            "n/a" if m["score"] is None else f"{m['score']:+.3f}"])

    summary_anchor = slug("summary")
    parts.append(section(
        "Per suite",
        table(["suite", "version", "tests", "TP", "FP", "FN", "TN",
               "recall", "precision", "macro"], rows,
              numeric=[2, 3, 4, 5, 6, 7, 8, 9])
        + f"<p class=\"muted\">Combined: TP {totals['TP']}, "
          f"FP {totals['FP']}, FN {totals['FN']}, TN {totals['TN']} -- a "
          f"flat sum, so the largest suite dominates it; prefer the "
          f"per-suite rows.</p>",
        summary_anchor))
    entries.append((summary_anchor, "Per suite"))

    for entry in reports:
        name, child, manifest, rep = entry[:4]
        castle = entry[4] if len(entry) > 4 else None
        inner, _ = _score_body(rep, manifest, str(child), prefix=name,
                               castle=castle)
        anchor = slug(name)
        parts.append(section(name, inner, anchor, kind="sect suite"))
        entries.append((anchor, name))

    return document(f"gab score -- {tc.get('name')} (all suites)",
                    toc(entries) + "\n".join(parts))


def _delta_rows(report):
    for d in report.score_deltas():
        is_rate = d["is_rate"]
        before = pct(d["before"]) if is_rate else d["before"]
        after = pct(d["after"]) if is_rate else d["after"]
        yield [esc(d["metric"]), before, after,
               tint(esc(signed(d["delta"], is_rate)), d["direction"])]


def diff_title(mb: dict, ma: dict) -> str:
    tb = (mb.get("toolchain") or {}).get("name")
    ta = (ma.get("toolchain") or {}).get("name")
    return f"gab diff -- {tb} vs {ta}"


def render_diff(report, mb: dict, ma: dict, perf_caveats, result_caveats,
                show_all: bool = False) -> str:
    body, entries = _diff_body(report, mb, ma, perf_caveats,
                               result_caveats, show_all, prefix="")
    return document(diff_title(mb, ma), toc(entries) + body)


def render_diff_group(items, group_before: dict, group_after: dict) -> str:
    """One document for a multi-suite diff.

    Each suite becomes a top-level section named after the benchmark,
    with its own anchor, so a reviewer can link straight to
    `#castle-c250` or to `#castle-c250-regressed`.
    """
    parts, entries = [], []
    tb = (group_before.get("toolchain") or {})
    ta = (group_after.get("toolchain") or {})

    parts.append(meta_table([
        ("before", f"{tb.get('name')} -- {tb.get('version')} "
                   f"[{tb.get('build_type')}]"),
        ("after", f"{ta.get('name')} -- {ta.get('version')} "
                  f"[{ta.get('build_type')}]"),
        ("suites", ", ".join(name for name, *_ in items)),
    ]))

    def count_cell(n: int, suite: str, anchor_key: str, cls: str) -> str:
        """A count, tinted by what it means, linking to its section.

        Zero is left unlinked and unhighlighted: there is no section to
        jump to, and colouring a zero would draw the eye to nothing.
        """
        if not n:
            return "<span class=\"muted\">0</span>"
        return (f"<a class=\"{cls}\" href=\"#{esc(slug(suite, anchor_key))}\">"
                f"{n}</a>")

    rows = []
    for name, report, *_ in items:
        verdict = ("<span class=\"good\">no regressions</span>"
                   if report.clean else
                   f"<span class=\"bad\">{len(report.regressed)} regressed, "
                   f"{len(report.new_crashes)} new crash(es)</span>")
        rows.append([
            f"<a href=\"#{esc(slug(name))}\">{esc(name)}</a>",
            count_cell(len(report.improved), name, "improved", "good"),
            count_cell(len(report.regressed), name, "regressed", "bad"),
            count_cell(len(report.new_crashes), name, "new-crashes",
                       "alarm"),
            count_cell(len(report.churn_only), name, "churn", "muted"),
            verdict])
    anchor = slug("summary")
    parts.append(section("Summary", table(
        ["suite", "improved", "regressed", "new crashes", "churn",
         "verdict"], rows, numeric=[1, 2, 3, 4]), anchor))
    entries.append((anchor, "Summary"))

    for name, report, mb, ma, perf, results in items:
        inner, _ = _diff_body(report, mb, ma, perf, results,
                              show_all=False, prefix=name,
                              include_meta=False)
        a = slug(name)
        label = name
        if not report.clean:
            label += f"  ({len(report.regressed)} regressed)"
        parts.append(section(label, inner, a, kind="sect suite",
                             cls="" if report.clean else "bad"))
        entries.append((a, name))

    return document(f"gab diff -- {tb.get('name')} vs {ta.get('name')} "
                    f"(all suites)", toc(entries) + "\n".join(parts))


def _diff_body(report, mb: dict, ma: dict, perf_caveats, result_caveats,
               show_all: bool = False, prefix: str = "",
               include_meta: bool = True):
    tb, ta = mb.get("toolchain") or {}, ma.get("toolchain") or {}
    parts, entries = [], []

    def add(title, inner, key, **kw):
        a = slug(prefix, key)
        html_ = section(title, inner, a, **kw)
        if html_:
            parts.append(html_)
            entries.append((a, title))

    def descr(t):
        g = t.get("git") or {}
        return (f"{t.get('name')} -- {t.get('version')} "
                f"[{t.get('build_type')}]"
                + (f" {g.get('gcc_descr')}" if g.get("gcc_descr") else ""))

    su = report.suite_summary()
    suite_version = (f"v{su['version_before']}" if su["same_version"]
                     else f"v{su['version_before']} -> v{su['version_after']}")
    content = ((su["content_hash_before"] or "?")[:16] if su["same_content"]
               else f"{(su['content_hash_before'] or '?')[:16]} -> "
                    f"{(su['content_hash_after'] or '?')[:16]} "
                    f"(DIFFERENT TESTS)")
    meta_rows = [
        ("suite", f"{su['name']} {suite_version}"
                  + (f" -- {su['n_tests_compared']} tests compared"
                     if su["n_tests_compared"] is not None else "")
                  + ("  [subset]" if su["subset"] else "")),
        ("suite content", content),
        ("matcher", report.matcher),
    ]
    if include_meta:
        meta_rows[2:2] = [("before", descr(tb)), ("after", descr(ta))]
    parts.append(meta_table(meta_rows))

    if report.incompatibilities:
        parts.append(caveats(report.incompatibilities,
                             "Comparing anyway, despite"))
    parts.append(caveats(result_caveats, "Caveats on these results"))

    if report.new_crashes:
        add("New compiler failures", table(
            ["test", "change", "reproduce with"],
            [[esc(d.name),
              f"<span class=\"bad\">{esc(d.before.status)} &#8594; "
              f"{esc(d.after.status)}</span>",
              f"<span class=\"repro\">{esc(' '.join(d.repro))}</span>"]
             for d in report.new_crashes]),
            "new-crashes", count=len(report.new_crashes), cls="bad")

    scoring_inner = table(["metric", "before", "after", "change"],
                          list(_delta_rows(report)), numeric=[1, 2, 3])
    cd = report.castle_delta()
    if cd:
        scoring_inner += (
            f"<p>CASTLE Score: {cd['before']} &#8594; {cd['after']} "
            f"({tint(signed(cd['delta'], False), cd['direction'])})"
            f" <span class=\"muted\">detection rule: "
            f"{esc(cd['detect'])}</span></p>")
    md = report.macro_delta()
    if md:
        direction = ("better" if md["delta"] > 0
                     else "worse" if md["delta"] < 0 else "same")
        scoring_inner += (f"<p>Category-averaged score: "
                          f"{md['before']:+.3f} &#8594; {md['after']:+.3f} "
                          f"({tint(signed(md['delta'], False), direction)})"
                          f"</p>")
    cat_rows = []
    for d in report.category_score_deltas():
        tp, fp = d["tp_delta"], d["fp_delta"]
        cat_rows.append([
            esc(d["category"]),
            f"{d['before']['TP']} &#8594; {d['after']['TP']}",
            tint(signed(tp, False),
                 "better" if tp > 0 else "worse" if tp < 0 else "same"),
            f"{d['before']['FP']} &#8594; {d['after']['FP']}",
            tint(signed(fp, False),
                 "worse" if fp > 0 else "better" if fp < 0 else "same"),
        ])
    if cat_rows:
        scoring_inner += ("<h3>Categories that moved</h3>"
                          + table(["category", "TP", "", "FP", ""],
                                  cat_rows, numeric=[1, 2, 3, 4]))
    add("Scoring", scoring_inner, "scoring")

    if report.castle_rows_before or report.castle_rows_after:
        meta = report.castle_meta or {}
        add("CASTLE score grid",
            render_castle_diff_grid(report.castle_rows_before,
                                    report.castle_rows_after,
                                    meta.get("cwe_names"),
                                    meta.get("out_of_scope")),
            "castle-grid")

    def test_table(items):
        rows = []
        for d in (items if show_all else items[:50]):
            # Colour says whether the change was good or bad; the +/-
            # still says whether the finding appeared or vanished.
            # Tinting by +/- would paint a brand-new false positive
            # green, which is precisely backwards.
            tone = ("bad" if d.regressed else
                    "good" if d.improved else "muted")
            # The cause column attributes the after-verdict when it
            # is a failure -- "this regression is bug X" -- the same
            # map the failures command tags with.  A failing
            # after-verdict with nothing attributed shows the muted
            # em-dash (the visible gap); a passing after-verdict
            # shows nothing, since there is nothing to attribute.
            if d.causes:
                pieces = []
                for k in d.causes:
                    url = bugmap.cause_url(k)
                    label = esc(bugmap.cause_label(k))
                    if url:
                        pieces.append(f'<a href="{esc(url)}">'
                                      f"[{label}]</a>")
                    else:
                        pieces.append(f'<span class="muted">'
                                      f"[{label}]</span>")
                cause = " ".join(pieces)
            elif d.after.outcome in ("FN", "FP"):
                cause = "<span class=\"muted\">—</span>"
            else:
                cause = ""
            findings = "".join(
                f"<div class=\"{tone}\">- {esc(f.get('rule'))} "
                f"@{esc(f.get('line'))}</div>" for f in d.gone_findings
            ) + "".join(
                f"<div class=\"{tone}\">+ {esc(f.get('rule'))} "
                f"@{esc(f.get('line'))}</div>" for f in d.new_findings
            )
            rows.append([esc(d.name),
                         f"{esc(d.before.outcome)} &#8594; "
                         f"{esc(d.after.outcome)}",
                         esc(d.category or ""), cause, findings])
        out = table(["test", "change", "category", "cause",
                     "diagnostics"], rows)
        if not show_all and len(items) > 50:
            out += (f"<p class=\"muted\">... and {len(items) - 50} more; "
                    f"re-run with --all</p>")
        return out

    add("Regressed", test_table(report.regressed), "regressed",
        count=len(report.regressed), cls="bad")
    add("Improved", test_table(report.improved), "improved",
        count=len(report.improved), cls="good")
    add("Fixed crashes", test_table(report.fixed_crashes), "fixed-crashes",
        count=len(report.fixed_crashes), cls="good")
    add("Other status changes", test_table(report.other_status_changes),
        "status-changes", count=len(report.other_status_changes))
    add("Same outcome, different diagnostics",
        test_table(report.churn_only), "churn",
        count=len(report.churn_only), open_=False)

    tb_, ta_ = report.totals_before, report.totals_after
    ratio = (ta_["cpu_time"] / tb_["cpu_time"]) if tb_["cpu_time"] else 0
    res_inner = table(
        ["", "CPU time", "peak RSS"],
        [["before", f"{tb_['cpu_time']:.1f}s",
          f"{tb_['max_maxrss_kb'] / 1024:.0f} MiB"],
         ["after", f"{ta_['cpu_time']:.1f}s",
          f"{ta_['max_maxrss_kb'] / 1024:.0f} MiB"],
         ["change", f"{ratio:.2f}x",
          f"{report.rss_baseline_ratio:.2f}x median"]],
        numeric=[1, 2])
    # The caveat belongs here, beside the numbers it undermines.
    res_inner += caveats(perf_caveats,
                         "Caveats on these performance numbers")
    if report.resources:
        res_inner += ("<h3>Tests that moved out of line with that "
                      "baseline</h3>" + table(
                          ["test", "before", "after", "ratio",
                           "vs baseline"],
                          [[esc(r.name), f"{r.rss_before / 1024:.0f} MiB",
                            f"{r.rss_after / 1024:.0f} MiB",
                            f"{r.rss_ratio:.2f}x",
                            f"{r.rss_ratio / report.rss_baseline_ratio:.2f}x"]
                           for r in report.resources[:25]],
                          numeric=[1, 2, 3, 4]))
    else:
        res_inner += ("<p class=\"muted\">No test moved peak RSS out of "
                      "line with that baseline.</p>")
    add("Resources", res_inner, "resources")

    parts.append("<p class=\"good\"><strong>No regressions</strong></p>"
                 if report.clean else
                 f"<p><span class=\"alarm\">{len(report.regressed)} "
                 f"regression(s), {len(report.new_crashes)} new crash(es)"
                 f"</span></p>")
    return "\n".join(parts), entries


def render_failures(groups, report, manifest: dict, run_dir: str) -> str:
    """Where the analyzer could do better, grouped by category."""
    tc = manifest.get("toolchain") or {}
    suite = manifest.get("suite") or {}
    parts, entries = [], []

    parts.append(meta_table([
        ("run", run_dir),
        ("toolchain", f"{tc.get('name')} -- {tc.get('version')}"),
        ("suite", f"{suite.get('name')} v{suite.get('version')}"),
        ("matcher", report.matcher),
        ("totals", f"{report.overall.FP} false positives, "
                   f"{report.overall.FN} false negatives"),
    ]))

    if not groups:
        parts.append("<p class=\"good\"><strong>No false results.</strong>"
                     "</p>")
        return document("gab failures", "\n".join(parts))

    overview = [[f"<a href=\"#{esc(slug(cat))}\" "
                 f"title=\"{esc(cwe_title(cwe_from_category(cat)) or '')}\">"
                 f"{esc(cat)}</a>",
                 sum(1 for e in v if e["outcome"] == "FP"),
                 sum(1 for e in v if e["outcome"] == "FN")]
                for cat, v in groups.items()]
    a = slug("overview")
    parts.append(section("By category",
                         table(["category", "FP", "FN"], overview,
                               numeric=[1, 2]), a))
    entries.append((a, "By category"))

    for category, items in groups.items():
        rows = []
        for e in items:
            cls = "bad" if e["outcome"] == "FP" else "muted"
            truth = (cwe_span(f"CWE-{e['cwe']}", e["cwe"])
                     if e["cwe"] else "")
            if e["outcome"] == "FN" and e["lines"]:
                truth += (" at line(s) "
                          + ", ".join(str(n) for n in e["lines"]))
            if e.get("disputed"):
                truth += (f" <span class=\"alarm\">"
                          f"[disputed: {esc(e['disputed'])}]</span>")
            # Attribution gets its own column: the map is a
            # first-class axis, and a visible em-dash where nothing
            # is attributed keeps the gap from looking like
            # completeness.  Filed causes read as [PR nnnnnn] and
            # link straight to Bugzilla; draft names stay muted
            # text, since there is nothing to link to yet.
            if e.get("causes"):
                pieces = []
                for k in e["causes"]:
                    url = bugmap.cause_url(k)
                    label = esc(bugmap.cause_label(k))
                    if url:
                        pieces.append(f'<a href="{esc(url)}">'
                                      f"[{label}]</a>")
                    else:
                        pieces.append(f'<span class="muted">'
                                      f"[{label}]</span>")
                cause = " ".join(pieces)
            else:
                cause = "<span class=\"muted\">—</span>"
            reported = "".join(
                f"<div>{esc(f['rule'])} @{esc(f['line'])} "
                f"<span class=\"muted\">{esc(f['message'][:90])}</span></div>"
                for f in e["findings"]
            ) or "<span class=\"muted\">nothing reported</span>"
            rows.append([
                f"<span class=\"{cls}\">{esc(e['outcome'])}</span>",
                esc(e["name"]), truth, cause, reported])
        anchor = slug(category)
        n_fp = sum(1 for e in items if e["outcome"] == "FP")
        n_fn = sum(1 for e in items if e["outcome"] == "FN")
        parts.append(section(
            f"{category} ({n_fp} FP, {n_fn} FN)",
            table(["", "test", "ground truth", "cause", "analyzer said"],
                  rows),
            anchor))
        entries.append((anchor, category))

    return document(f"gab failures -- {suite.get('name')} / "
                    f"{tc.get('name')}", toc(entries) + "\n".join(parts))


def heat(ratio: float) -> str:
    """Background colour for a score cell, good (green) to bad (red).

    Zero is grey rather than red: scoring nothing on a test means the
    analyzer stayed silent, which is a miss but not a harm.  Red is
    reserved for negative cells, where it reported something that was
    not the flaw and actively lost points.

    Lightness carries the magnitude and the hue carries the sign, so
    the grid still reads correctly in greyscale and when printed.  The
    backgrounds are always light, so cell text is pinned dark and the
    table survives dark mode.
    """
    if ratio > 0:
        return f"hsl(125 55% {92 - 32 * min(ratio, 1.0):.0f}%)"
    if ratio < 0:
        return f"hsl(5 70% {92 + 25 * max(ratio, -1.0):.0f}%)"
    return "hsl(0 0% 90%)"


def cwe_title(cwe, overrides=None) -> Optional[str]:
    """Hover text for a CWE: the suite's name if it supplies one,
    otherwise MITRE's.  Suites win because a suite may deliberately
    use its own wording for the weakness it is testing."""
    if cwe is None:
        return None
    return (overrides or {}).get(cwe) or cwedb.name(cwe)


def cwe_span(text, cwe, overrides=None) -> str:
    """A CWE reference carrying its name as hover help."""
    title = cwe_title(cwe, overrides)
    if not title:
        return esc(text)
    return f"<span class=\"cwe\" title=\"{esc(title)}\">{esc(text)}</span>"


def cwe_from_category(category) -> Optional[int]:
    """CASTLE names its categories 'CWE-nnn'; others do not."""
    m = re.fullmatch(r"CWE-(\d+)", str(category or ""))
    return int(m.group(1)) if m else None


def _cwe_label(cwe, bonus, cwe_names, out_of_scope) -> str:
    label = f"CWE-{cwe}" if cwe is not None else "(none)"
    title = cwe_title(cwe, cwe_names)
    cell = (f"<span title=\"{esc(title)}\">{esc(label)}</span>"
            if title else esc(label))
    if bonus:
        cell += f" <span class=\"muted\">+{bonus}</span>"
    if out_of_scope:
        cell += (" <span class=\"oos-tag\" title=\"-fanalyzer does not"
                 " attempt this weakness; a miss here is not an analyzer"
                 " shortcoming\">out of scope</span>")
    return cell


def render_castle_grid(rows, cwe_names=None, out_of_scope=()) -> str:
    """The CASTLE score as a CWE x test grid.

    One row per CWE, one cell per test, each showing points out of the
    best achievable for that test.  The per-test maximum is not
    uniform: a vulnerable test is worth 5 plus the CWE's Top-25 bonus,
    a clean one is worth 2, so a row's total depends on which CWE it
    is.  Showing score/max per cell keeps that visible instead of
    hiding it in a single number.

    Rows for weaknesses -fanalyzer does not attempt are greyed and
    tagged.  They still count towards the headline CASTLE Score --
    that is the published metric and we do not get to narrow it -- but
    a reader should be able to see at a glance which rows represent
    real shortcomings and which are simply out of remit.
    """
    cwe_names = cwe_names or {}
    oos = {_oos_key(c) for c in (out_of_scope or ())}
    if not rows:
        return ""
    width = max(len(r.cells) for r in rows)

    head = ["CWE", "score"] + [str(i + 1) for i in range(width)]
    body, in_pts, in_max = [], 0, 0
    for r in rows:
        is_oos = r.cwe in oos
        if not is_oos:
            in_pts += r.points
            in_max += r.max_points
        cells = [_cwe_label(r.cwe, r.bonus, cwe_names, is_oos),
                 f"<strong>{r.points}</strong>/{r.max_points}"]
        for c in r.cells:
            kind = "vulnerable" if c.vulnerable else "clean"
            style = f"background:{heat(c.ratio)}"
            if is_oos:
                style += ";opacity:0.45"
            cells.append(
                f"<span class=\"cell\" style=\"{style}\""
                f" title=\"{esc(c.name)} ({kind}, {esc(c.case)})\">"
                f"{c.points}/{c.max_points}</span>")
        body.append((cells, is_oos))

    num_cls = ' class="num"'
    oos_cls = ' class="oos"'
    rendered = []
    for cells, is_oos in body:
        tds = "".join(
            f"<td{num_cls if i else ''}>{c}</td>"
            for i, c in enumerate(cells))
        rendered.append(f"<tr{oos_cls if is_oos else ''}>"
                        f"{tds}</tr>")
    header = "".join(
        f"<th{num_cls if i else ''}>{esc(h)}</th>"
        for i, h in enumerate(head))
    grid_html = (f"<table><thead><tr>{header}</tr></thead>"
                 f"<tbody>{''.join(rendered)}</tbody></table>")

    total = sum(r.points for r in rows)
    best = sum(r.max_points for r in rows)
    note = (f"<p>Total <strong>{total}</strong> of a possible {best}.")
    if oos and in_max != best:
        note += (f" Excluding the {len(oos)} out-of-scope rows:"
                 f" <strong>{in_pts}</strong> of {in_max}.")
    note += ("</p>")
    return (
        grid_html + note
        + "<p class=\"muted\">Columns are the suite's tests in order;"
          " in CASTLE-C250 tests 1-6 are vulnerable and 7-10 are clean."
          " A CWE's +n is its Top-25 bonus, which raises the maximum for"
          " its vulnerable tests."
          " Green: points scored. Grey: nothing reported, a miss that"
          " cost nothing. Red: points lost to findings that were not the"
          " flaw under test."
          " Greyed rows are weaknesses -fanalyzer does not attempt.</p>"
    )


def _oos_key(category):
    """Out-of-scope categories are named 'CWE-nnn'; rows key on the int."""
    try:
        return int(str(category).removeprefix("CWE-"))
    except (TypeError, ValueError):
        return category


def render_castle_diff_grid(rows_before, rows_after, cwe_names=None,
                            out_of_scope=()) -> str:
    """The CASTLE grid as a before/after comparison.

    Cells that did not move are shown once, greyed: on a typical
    patch almost every cell is unchanged, so the eye should be drawn
    only to the ones that moved.  Changed cells show `before -> after`
    and are tinted by the *direction of the change*, not by the
    absolute score -- a cell going 0 -> 5 is good news even though 0
    was bad, and one going 5 -> 0 is bad news even though 5 was good.
    """
    cwe_names = cwe_names or {}
    oos = {_oos_key(c) for c in (out_of_scope or ())}
    before = {r.cwe: r for r in rows_before or ()}
    after = {r.cwe: r for r in rows_after or ()}
    cwes = sorted(set(before) | set(after),
                  key=lambda c: (c is None, c or 0))
    if not cwes:
        return ""
    width = max((len(r.cells) for r in list(before.values())
                 + list(after.values())), default=0)

    n_changed = 0
    rendered = []
    for cwe in cwes:
        rb, ra = before.get(cwe), after.get(cwe)
        cells_b = {c.name: c for c in (rb.cells if rb else ())}
        cells_a = {c.name: c for c in (ra.cells if ra else ())}
        order = [c.name for c in (ra.cells if ra else rb.cells)]
        is_oos = cwe in oos

        row_changed = False
        tds = []
        for name in order:
            cb, ca = cells_b.get(name), cells_a.get(name)
            if cb is None or ca is None:
                tds.append("<td class=\"num\"><span class=\"muted\">"
                           "-</span></td>")
                continue
            kind = "vulnerable" if ca.vulnerable else "clean"
            title = f"{ca.name} ({kind}, {esc(ca.case)})"
            if cb.points == ca.points:
                tds.append(
                    f"<td class=\"num\"><span class=\"cell unchanged\""
                    f" title=\"{esc(title)}\">{ca.points}/"
                    f"{ca.max_points}</span></td>")
                continue
            row_changed = True
            n_changed += 1
            delta = ca.points - cb.points
            direction = "better" if delta > 0 else "worse"
            colour = heat(1.0 if delta > 0 else -1.0)
            tds.append(
                f"<td class=\"num\"><span class=\"cell\""
                f" style=\"background:{colour}\""
                f" title=\"{esc(title)}: {signed(delta, False)}\">"
                f"{cb.points}&#8594;{ca.points}/{ca.max_points}</span>"
                f"</td>")

        pb = rb.points if rb else 0
        pa = ra.points if ra else 0
        mx = (ra or rb).max_points
        score_cell = (f"<strong>{pa}</strong>/{mx}" if pb == pa else
                      tint(f"<strong>{pb}&#8594;{pa}</strong>/{mx}",
                           "better" if pa > pb else "worse"))
        label = _cwe_label(cwe, (ra or rb).bonus, cwe_names, is_oos)
        classes = " ".join(x for x in ("oos" if is_oos else "",
                                       "" if row_changed else "quiet") if x)
        cls_attr = f' class="{classes}"' if classes else ''
        rendered.append(
            f"<tr{cls_attr}>"
            f"<td>{label}</td><td class=\"num\">{score_cell}</td>"
            + "".join(tds) + "</tr>")

    num_cls = ' class="num"'
    header = "".join(
        f"<th{num_cls if i else ''}>{esc(h)}</th>"
        for i, h in enumerate(["CWE", "score"]
                              + [str(i + 1) for i in range(width)]))
    tb = sum(r.points for r in rows_before or ())
    ta = sum(r.points for r in rows_after or ())
    best = sum(r.max_points for r in rows_after or rows_before or ())
    summary = (f"<p>{n_changed} cell(s) moved. Total "
               f"{tb} &#8594; {ta} of a possible {best}.</p>"
               if n_changed else
               f"<p class=\"muted\">No cell moved; total {ta} of a "
               f"possible {best}.</p>")
    return (f"<table><thead><tr>{header}</tr></thead><tbody>"
            f"{''.join(rendered)}</tbody></table>" + summary
            + "<p class=\"muted\">Changed cells show before&#8594;after"
              " and are tinted by the direction of the change. Unchanged"
              " cells are greyed. Greyed rows are weaknesses -fanalyzer"
              " does not attempt.</p>")
