# SPDX-License-Identifier: MIT
# Copyright (c) 2026 David Malcolm
# SPDX-FileContributor: Claude Code (Anthropic), AI assistant
"""The trend view: one column per run, movement between adjacent runs.

`gab trend RUNDIRS...` treats each run directory as one point in a
series (typically: the same suites under a series of compilers), and
shows, per suite and per category, the confusion-matrix counts with
the *change from the previous column* -- so a series of runs becomes
"how the analyzer moved", rather than eight separate scores to hold
in your head.

Group run directories contribute one column with one entry per child
suite; a single-suite run directory contributes one column with one
entry.  Suites missing from a column are reported, not silently
gapped: a trend across incomparable runs is exactly where silent
gaps would mislead.

The data model is deliberately dumb -- a nested dict that the text,
JSON and HTML renderers all consume -- so the numbers cannot disagree
between output formats.  Deltas are derived at render time from
adjacent columns, and their polarity (green for improvement, red for
regression) is always accompanied by an explicit sign, never color
alone.
"""

from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Optional, Sequence

from gab import disputes, scoring
from gab.runner import is_group, load_group, load_run


class TrendError(ValueError):
    """An unusable series: no suite in common, or a broken run dir."""


#: The metrics shown per category, in table order: three counts, then
#: three percentages (None when undefined -- e.g. precision with no
#: findings, or recall with no flaw sites).  Precision before recall,
#: matching "gab score"'s own column order.
METRICS = ("TP", "FN", "FP", "precision", "recall", "accuracy")

#: Whether a metric rising is good (True), bad (False), or neutral
#: (TN, whose delta is always minus FP's).  Used by the renderers to
#: colour the signed deltas.
METRIC_GOOD_WHEN_UP = {"TP": True, "FN": False, "FP": False,
                       "recall": True, "precision": True,
                       "accuracy": True}


def _counts_entry(counts) -> dict:
    return {m: getattr(counts, m.lower() if m in
                       ("recall", "precision", "accuracy") else m,
                       None) for m in METRICS}


def _suite_label(manifest: dict, fallback: str) -> str:
    suite = manifest.get("suite") or {}
    return suite.get("name") or fallback


def _entry(manifest: dict, records, matcher_name: str) -> dict:
    report = scoring.score_variants(records, matcher_name)
    suite = manifest.get("suite") or {}
    return {
        "hash": suite.get("content_hash"),
        "adapter": suite.get("adapter") or suite.get("name"),
        "overall": _counts_entry(report.overall),
        "by_category": {cat: _counts_entry(c) for cat, c in
                        report.by_category.items()},
        # Dispute overlays are per-suite, not per-column; loaded
        # once in collect() below, using this adapter name.
        # The records are kept for the disputes matching there.
        "disputes": _disputes_for(manifest, records, matcher_name),
    }


def _disputes_for(manifest: dict, records, matcher_name: str) -> dict:
    """Load and match the disputes overlay for this suite.

    Returns {"n_active": int, "n_stale": int, "warnings": [...],
             "entries": [{test, kind, rationale, ...}, ...]}
    or {"n_active": 0, "n_stale": 0, "warnings": [], "entries": []}
    when there is no overlay.
    """
    suite = manifest.get("suite") or {}
    adapter = suite.get("adapter") or suite.get("name")
    overlay = disputes.load_overlay(adapter)
    if overlay is None:
        return {"n_active": 0, "n_stale": 0, "warnings": [],
                "entries": []}
    m = disputes.match(overlay, records)
    entries = []
    for e in m.active:
        entries.append({
            "test": e.test,
            "variant": e.variant,
            "kind": e.kind,
            "rationale": e.rationale,
            "url": e.upstream,
        })
    return {
        "n_active": len(entries),
        "n_stale": len(m.stale),
        "warnings": [],
        "entries": entries,
    }


def collect(run_dirs: Sequence[Path], matcher_name: str) -> dict:
    """Build the trend data model from a series of run directories.

    {"columns": [{"label": str, "description": str, "dir": str}, ...],
     "suites": {name: {"hashes": [...],
                       "hash_mismatch": bool,
                       "missing": [str],
                       "overall": {metric: [value per column]},
                       "categories": {cat: {"sites": int,
                                           "rows": {metric:
                                                    [value per column]}}}}}}

    Every per-column list is aligned with "columns": a suite or
    category absent from a column holds None there, so renderers can
    rely on index arithmetic and show an explicit gap.
    """
    columns: List[dict] = []
    per_col: List[Dict[str, dict]] = []
    for rd in run_dirs:
        rd = Path(rd)
        suites: Dict[str, dict] = {}
        if is_group(rd):
            gm, members = load_group(rd)
            tc = gm.get("toolchain") or {}
            for name, child in members:
                manifest, records = load_run(child)
                suites[_suite_label(manifest, name)] = _entry(
                    manifest, records, matcher_name)
        else:
            manifest, records = load_run(rd)
            tc = manifest.get("toolchain") or {}
            name = _suite_label(manifest, rd.name)
            suites[name] = _entry(manifest, records, matcher_name)
        columns.append({
            "label": tc.get("name") or rd.name,
            "description": tc.get("version") or "",
            "dir": str(rd),
        })
        per_col.append(suites)

    all_names: List[str] = []
    for suites in per_col:
        for name in suites:
            if name not in all_names:
                all_names.append(name)
    shared = [name for name in all_names
              if all(name in suites for suites in per_col)]
    if not shared:
        raise TrendError(
            "no suite appears in every run; "
            f"union: {', '.join(all_names) or '(none)'}")

    missing = []
    for i, suites in enumerate(per_col):
        for name in all_names:
            if name not in suites:
                missing.append(f"{columns[i]['label']}: {name}")

    out = {"columns": columns, "suites": {}}
    for name in shared:
        entries = [col[name] for col in per_col]
        hashes = [e["hash"] for e in entries]

        # Union of categories, each aligned across all columns.
        cats: Dict[str, Dict[str, list]] = {}
        sites: Dict[str, int] = {}
        for e in entries:
            for cat, row in e["by_category"].items():
                cats.setdefault(cat, {m: [] for m in METRICS})
        for e in entries:
            for cat, rows in cats.items():
                row = e["by_category"].get(cat)
                for m in METRICS:
                    rows[m].append(None if row is None else row[m])
                if row is not None:
                    sites[cat] = (row["TP"] or 0) + (row["FN"] or 0)

        categories = {}
        for cat, rows in cats.items():
            categories[cat] = {"sites": sites.get(cat, 0), "rows": rows}

        out["suites"][name] = {
            "hashes": hashes,
            "hash_mismatch": len(set(hashes)) > 1,
            "disputes": entries[0].get("disputes", {}),
            "adapter": entries[0].get("adapter"),
            "missing": missing,
            "overall": {m: [e["overall"].get(m) for e in entries]
                        for m in METRICS},
            "categories": categories,
        }
    return out


def moved(category: dict) -> bool:
    """Did any count change anywhere in this category's series?"""
    for m in ("TP", "FN", "FP"):
        vals = [v for v in category["rows"][m] if v is not None]
        if len(set(vals)) > 1:
            return True
    return False


# -- text rendering ------------------------------------------------------

def _fmt_value(metric: str, v) -> str:
    if v is None:
        return "—"
    if metric in ("recall", "precision", "accuracy"):
        return f"{100*v:.1f}%"
    return str(v)


def _fmt_delta(metric: str, prev, cur) -> str:
    """Signed change vs the previous column, or '' when unchanged."""
    if prev is None or cur is None or prev == cur:
        return ""
    d = cur - prev
    if metric in ("recall", "precision", "accuracy"):
        return f" ({100*d:+.1f}pp)"
    return f" ({d:+d})"


def render_text(data: dict, notes: Optional[dict] = None) -> str:
    """Markdown-ish tables with signed deltas in parentheses."""
    out = []
    labels = [c["label"] for c in data["columns"]]
    out.append("Trend across %d runs" % len(labels))
    out.append("=" * (14 + 6 * len(labels)))
    out.append("")
    for name, s in data["suites"].items():
        if s["hash_mismatch"]:
            note = ("  !! content differs between runs: "
                    + ", ".join((h or "?")[:8] for h in s["hashes"]))
        else:
            note = f"  content {(s['hashes'][0] or '?')[:8]} (consistent)"
        out.append(f"## {name}{note}")
        out.append("")
        d = s.get("disputes") or {}
        if d.get("n_active"):
            out.append(f"  !! {d['n_active']} disputed expectation(s)"
                       " -- still counted above; disagreements about"
                       " ground truth, recorded on the side")
            for e in d.get("entries") or []:
                out.append(f"     - {e.get('test')}:"
                           f" {e.get('kind')}:"
                           f" {(e.get('rationale') or '')[:100]}")
            out.append("")
        header = "| category | " + " | ".join(labels) + " |"
        out.append(header)
        out.append("|---|" + "---|" * len(labels))

        def row(label, metric, series, indent="  "):
            cells = []
            for i, v in enumerate(series):
                cell = _fmt_value(metric, v)
                if i > 0:
                    cell += _fmt_delta(metric, series[i-1], v)
                cells.append(cell)
            out.append(f"|{indent}{label} | " + " | ".join(cells) + " |")

        out.append(f"| **Overall** | |" + " |" * (len(labels) - 1))
        for m in METRICS:
            row(m, m, s["overall"][m])
        movers = {cat: c for cat, c in s["categories"].items()
                  if moved(c)}
        static = len(s["categories"]) - len(movers)
        if len(s["categories"]) == 1:
            # A single category is the suite: the Overall block above
            # already says everything the category block would.
            out.append(f"(one category, {next(iter(s['categories']))!r}; "
                       "the Overall block above is the whole suite)")
            out.append("")
            continue
        for cat, c in movers.items():
            out.append(f"| **{cat}** ({c['sites']} flaw sites) | |"
                       + " |" * (len(labels) - 1))
            for m in METRICS:
                row(m, m, c["rows"][m])
        out.append("")
        if static:
            out.append(f"({static} categories never moved; omitted)")
            out.append("")
        suite_notes = sorted(
            ((i, cat, e) for (sname, cat, i), es in
             (notes or {}).get("matched", {}).items()
             if sname == name for e in es),
            key=lambda t: t[0])
        if suite_notes:
            out.append("notes:")
            for i, cat, e in suite_notes:
                what = (f"{e['from']} -> {e['to']}"
                        + (f", {cat}" if cat else ", overall"))
                out.append(f"  - {what}: {e['note']}"
                           + (f" [report: {e.get('report')}]"
                              if e.get("report") else ""))
            out.append("")
    for w in (notes or {}).get("warnings", []):
        out.append(f"!! {w}")
    if (notes or {}).get("warnings"):
        out.append("")
    return "\n".join(out) + "\n"


# -- notes ----------------------------------------------------------------

NOTE_KINDS = ("regression", "improvement", "artifact", "explained")


def load_notes(path) -> list:
    """Load and validate a notes file (scratch, annotate-only).

    Each entry explains the movement between two adjacent columns:
    a short "note" for the footnote, optionally an upstream "url",
    and optionally a "report" file (resolved relative to the notes
    file) whose full text is inlined into the HTML page as a
    collapsible drill-down, keeping the page self-contained.

    Keys are validated against the series at match time (see
    match_notes); a file that cannot be read is an error, since a
    missing annotations file is more likely a typo than an
    intention.
    """
    import json
    entries = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(entries, list):
        raise TrendError("notes file must be a JSON list")
    base = Path(path).resolve().parent
    out = []
    for i, e in enumerate(entries):
        for field in ("suite", "from", "to", "note"):
            if field not in e:
                raise TrendError(
                    f"notes entry {i} missing field {field!r}")
        kind = e.get("kind", "explained")
        if kind not in NOTE_KINDS:
            raise TrendError(
                f"notes entry {i}: unknown kind {kind!r}; "
                f"known: {', '.join(NOTE_KINDS)}")
        report = e.get("report")
        entry = dict(e)
        entry["kind"] = kind
        entry["report_path"] = (base / report) if report else None
        entry["report_text"] = None
        if entry["report_path"] is not None:
            try:
                entry["report_text"] = \
                    entry["report_path"].read_text(encoding="utf-8")
            except OSError:
                # The note still renders; the drill-down is what is
                # lost.  Stale rather than fatal, like disputes.
                entry["report_missing"] = True
        out.append(entry)
    return out


def match_notes(data: dict, notes: list) -> dict:
    """Attach notes to the series: {(suite, category, i): [entries]}
    where i is the index of the "to" column, plus a list of warnings
    for notes that matched nothing (stale keys, like disputes)."""
    labels = [c["label"] for c in data["columns"]]
    pairs = {(a, b): i for i, (a, b) in
             enumerate(zip(labels, labels[1:]), start=1)}
    by_suite = {name: s for name, s in data["suites"].items()}
    out, warnings = {}, []
    for e in notes:
        pair = (e["from"], e["to"])
        if pair not in pairs:
            warnings.append(
                f"note for {e['suite']}: columns {e['from']!r} -> "
                f"{e['to']!r} are not an adjacent pair in this series")
            continue
        i = pairs[pair]
        suite = by_suite.get(e["suite"])
        if suite is None:
            warnings.append(f"note names unknown suite {e['suite']!r}")
            continue
        cat = e.get("category")
        if cat is not None and cat not in suite["categories"]:
            warnings.append(
                f"note names unknown category {cat!r} in {e['suite']}")
            continue
        out.setdefault((e["suite"], cat, i), []).append(e)
    return {"matched": out, "warnings": warnings}
