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

from dataclasses import replace
from pathlib import Path
from typing import Dict, List, Optional, Sequence

from gab import bugmap, disputes, scoring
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

#: What applying a dispute does to the disputed expectation's
#: verdict: we side with the analyzer against the suite's label, so
#: the expectation is re-scored into the "the analyzer was right"
#: cell.  A property-dispute's finding is real but about a
#: different property, so it is not a false positive: FP -> TN.
#: A mislabelled pass expectation hides a flaw the analyzer
#: found: FP -> TP; a mislabelled fail expectation demands a flaw
#: that is not there, so silence on it is correct: FN -> TN.
#: Verdicts not listed here are unchanged by applying the dispute.
APPLIED_VERDICTS = {
    ("property-dispute", "FP"): "TN",
    ("mislabelled", "FP"): "TP",
    ("mislabelled", "FN"): "TN",
}


def _counts_entry(counts) -> dict:
    return {m: getattr(counts, m.lower() if m in
                       ("recall", "precision", "accuracy") else m,
                       None) for m in METRICS}


def _suite_label(manifest: dict, fallback: str) -> str:
    suite = manifest.get("suite") or {}
    return suite.get("name") or fallback


def _entry(manifest: dict, records, matcher_name: str, bm=None) -> dict:
    report = scoring.score_variants(records, matcher_name)
    suite = manifest.get("suite") or {}
    adapter = suite.get("adapter") or suite.get("name")
    # Dispute overlays are per-suite, not per-column, and applying
    # them is a scoring-time decision: the same overlay is matched
    # against every column's records, because a dispute's *verdict*
    # (FP under this compiler, TN under that one) is a property of
    # the compiler under test -- which is exactly what a revised
    # overlay re-scoring old runs needs.
    overlay = disputes.load_overlay(adapter)
    entry = {
        "hash": suite.get("content_hash"),
        "adapter": adapter,
        "overall": _counts_entry(report.overall),
        "by_category": {cat: _counts_entry(c) for cat, c in
                        report.by_category.items()},
        "disputes": _disputes_for(overlay, records),
    }
    if overlay is not None:
        entry["applied"] = _applied_for(overlay, records, matcher_name,
                                        report)
    # The bug map is likewise per-suite, matched per column so a
    # block's state (active here, stale there) can be read as
    # movement -- annotate-only; nothing here touches a score.
    if bm is not None:
        entry["bugmap_match"] = bugmap.match_against(bm, records,
                                                     matcher_name)
        entry["bugmap_coverage"] = bugmap.failure_coverage(
            bm, records, matcher_name)
    return entry


def _disputes_for(overlay, records) -> dict:
    """Match OVERLAY (or None) against a column's records.

    Returns {"n_active": int, "n_stale": int, "warnings": [...],
             "entries": [{test, kind, rationale, ...}, ...]}
    or {"n_active": 0, "n_stale": 0, "warnings": [], "entries": []}
    when there is no overlay.
    """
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


def _applied_for(overlay, records, matcher_name: str, report) -> dict:
    """The scores with every active dispute applied to this column.

    Each active dispute is re-scored into the "the analyzer was
    right" cell (APPLIED_VERDICTS).  The raw counts stay in the
    entry alongside these, so both numbers are always available
    and neither hides the other.
    """
    matcher = scoring.MATCHERS[matcher_name]
    active = {e.key: e for e in disputes.match(overlay, records).active}
    overall = replace(report.overall)
    by_category = {cat: replace(c) for cat, c in
                   report.by_category.items()}
    entries = []
    for rec in records:
        if rec.get("status") != "ok":
            continue
        # The same finding filter as score_variants, so an applied
        # score can never disagree with a raw one about what the
        # analyzer reported.
        findings = [f for f in rec.get("findings") or []
                    if f.get("analyzer") and not f.get("meta")]
        cat = rec.get("category") or "(uncategorised)"
        for exp in rec.get("expectations") or []:
            key = (rec.get("test_case"), rec.get("variant") or "",
                   exp.get("id"))
            d = active.get(key)
            if d is None:
                continue
            verdict = scoring.classify_expectation(exp, findings,
                                                   matcher)
            new = APPLIED_VERDICTS.get((d.kind, verdict))
            if new is None or new == verdict:
                continue
            for counts in (overall,
                           by_category.setdefault(cat, scoring.Counts())):
                setattr(counts, verdict, getattr(counts, verdict) - 1)
                setattr(counts, new, getattr(counts, new) + 1)
            entries.append({
                "test": d.test, "variant": d.variant, "kind": d.kind,
                "rationale": d.rationale, "url": d.upstream,
                "category": cat, "from": verdict, "to": new,
            })
    return {"n": len(entries), "entries": entries,
            "overall": _counts_entry(overall),
            "by_category": {cat: _counts_entry(c)
                            for cat, c in by_category.items()}}


def _bugmap_view(bm, suite_name: str, entries: List[dict]) -> dict:
    """The per-suite view of the bug map, aligned per column.

    {"available": bool,
     "entries": {key: {"id", "summary", "kind", "disposition"}},
     "blocks": [{"entry", "outcome", "expect", "role",
                 "match_kind", "match_names",
                 "states": [per column], "covered": [per column]}],
     "coverage": {"FN": [(total, attributed) per column], "FP": ...}}

    Blocks that are unknown in every column (a subset run never
    consulting them) are omitted, so a suite the map does not
    mention renders nothing at all.
    """
    if bm is None:
        return {"available": False}
    blocks_out, entry_meta = [], {}
    for ent in bm.entries:
        col_results = [e["bugmap_match"][ent.key] for e in entries]
        for j, aff in enumerate(ent.affects):
            if aff.suite is not None and aff.suite != suite_name:
                continue
            states = [col[j]["state"] for col in col_results]
            if all(s == "unknown" for s in states):
                continue
            names = (getattr(aff.match, aff.match.kind)
                     if aff.match.kind in ("categories", "tests", "rules")
                     else [aff.match.test])
            blocks_out.append({
                "entry": ent.key,
                "outcome": aff.outcome,
                "expect": aff.expect,
                "role": aff.role,
                "match_kind": aff.match.kind,
                "match_names": names,
                "states": states,
                "covered": [len(col[j]["covered"]) for col in col_results],
            })
            entry_meta.setdefault(ent.key, {
                "id": ent.id, "summary": ent.summary, "kind": ent.kind,
                "disposition": ent.disposition})
    cov = {"FN": [], "FP": []}
    for e in entries:
        c = e.get("bugmap_coverage") or {}
        for o in ("FN", "FP"):
            cov[o].append(list(c.get(o) or (0, 0)))
    return {
        "available": bool(blocks_out),
        "entries": entry_meta,
        "blocks": blocks_out,
        "coverage": cov,
    }


def collect(run_dirs: Sequence[Path], matcher_name: str) -> dict:
    """Build the trend data model from a series of run directories.

    {"columns": [{"label": str, "description": str, "dir": str}, ...],
     "suites": {name: {"hashes": [...],
                       "hash_mismatch": bool,
                       "missing": [str],
                       "overall": {metric: [value per column]},
                       "overall_applied": {metric: [value per column]},
                       "applied": {"groups": [...], "per_column": [int]},
                       "categories": {cat: {"sites": int,
                                           "rows": {metric:
                                                    [value per column]},
                                           "rows_applied": {metric:
                                                    [value per column]}}}}}}

    Every per-column list is aligned with "columns": a suite or
    category absent from a column holds None there, so renderers can
    rely on index arithmetic and show an explicit gap.  The
    "*_applied" series carry the scores with disputes applied
    (identical to the raw series wherever no dispute applied), so
    --apply-disputes is purely a rendering choice and the two
    numbers can never disagree between output formats.
    """
    columns: List[dict] = []
    per_col: List[Dict[str, dict]] = []
    bm = bugmap.load()
    for rd in run_dirs:
        rd = Path(rd)
        suites: Dict[str, dict] = {}
        if is_group(rd):
            gm, members = load_group(rd)
            tc = gm.get("toolchain") or {}
            for name, child in members:
                manifest, records = load_run(child)
                suites[_suite_label(manifest, name)] = _entry(
                    manifest, records, matcher_name, bm)
        else:
            manifest, records = load_run(rd)
            tc = manifest.get("toolchain") or {}
            name = _suite_label(manifest, rd.name)
            suites[name] = _entry(manifest, records, matcher_name, bm)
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

        # Union of categories, each aligned across all columns, in
        # two parallel series: the suite's own scoring ("rows") and
        # the same scoring with disputes applied ("rows_applied")
        # -- equal to the raw rows wherever no dispute applied.
        cats: Dict[str, Dict[str, list]] = {}
        sites: Dict[str, int] = {}
        for e in entries:
            for cat in e["by_category"]:
                cats.setdefault(cat, {"rows": {m: [] for m in METRICS},
                                      "rows_applied":
                                          {m: [] for m in METRICS}})
        for e in entries:
            applied = e.get("applied")
            for cat, c in cats.items():
                row = e["by_category"].get(cat)
                arow = (applied["by_category"].get(cat)
                        if applied else None)
                for m in METRICS:
                    raw = None if row is None else row[m]
                    c["rows"][m].append(raw)
                    if applied and arow is not None:
                        c["rows_applied"][m].append(arow[m])
                    else:
                        c["rows_applied"][m].append(raw)
                if row is not None:
                    sites[cat] = (row["TP"] or 0) + (row["FN"] or 0)

        categories = {}
        for cat, c in cats.items():
            categories[cat] = {"sites": sites.get(cat, 0), **c}

        overall_applied = {m: [] for m in METRICS}
        for e in entries:
            applied = e.get("applied")
            for m in METRICS:
                if applied:
                    overall_applied[m].append(applied["overall"][m])
                else:
                    overall_applied[m].append(e["overall"].get(m))

        # Applied disputes grouped for the footnotes: one group per
        # distinct (category, rationale, reclassification), with the
        # columns it was applied in -- Juliet's 130 seeded entries
        # collapse into a handful of readable notes this way.
        groups: Dict[tuple, dict] = {}
        per_column = []
        for i, e in enumerate(entries):
            applied = e.get("applied") or {}
            per_column.append(applied.get("n", 0))
            for d in applied.get("entries") or []:
                gk = (d["category"], d["rationale"], d["kind"],
                      d["url"], d["from"], d["to"])
                g = groups.setdefault(gk, {
                    "category": d["category"], "kind": d["kind"],
                    "rationale": d["rationale"], "url": d["url"],
                    "from": d["from"], "to": d["to"],
                    "tests": [], "columns": []})
                if d["test"] not in g["tests"]:
                    g["tests"].append(d["test"])
                if i not in g["columns"]:
                    g["columns"].append(i)

        out["suites"][name] = {
            "hashes": hashes,
            "hash_mismatch": len(set(hashes)) > 1,
            "disputes": entries[0].get("disputes", {}),
            "adapter": entries[0].get("adapter"),
            "missing": missing,
            "overall": {m: [e["overall"].get(m) for e in entries]
                        for m in METRICS},
            "overall_applied": overall_applied,
            "applied": {"groups": list(groups.values()),
                        "per_column": per_column},
            "bugmap": _bugmap_view(bm, name, entries),
            "categories": categories,
        }
    return out


def moved(category: dict, applied: bool = False) -> bool:
    """Did any count change anywhere in this category's series?

    With APPLIED, the question is asked of the dispute-adjusted
    rows -- what the table shows under --apply-disputes.
    """
    rows = category["rows_applied"] if applied else category["rows"]
    for m in ("TP", "FN", "FP"):
        vals = [v for v in rows[m] if v is not None]
        if len(set(vals)) > 1:
            return True
    return False


def col_runs(labels: Sequence[str], indices: Sequence[int]) -> str:
    """The labels of INDICES compressed to contiguous runs.

    "gcc12–gcc17" rather than six separate names, so a dispute
    applied across many columns reads as one range.
    """
    runs = []
    for i in sorted(indices):
        if runs and i == runs[-1][1] + 1:
            runs[-1][1] = i
        else:
            runs.append([i, i])
    return ", ".join(labels[a] if a == b else f"{labels[a]}–{labels[b]}"
                     for a, b in runs)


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


def render_text(data: dict, notes: Optional[dict] = None,
                apply_disputes: bool = False) -> str:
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
            if apply_disputes:
                out.append(f"  !! {d['n_active']} disputed expectation(s)"
                           " -- applied above; the suite's own numbers"
                           " are what a run without --apply-disputes"
                           " shows")
            else:
                out.append(f"  !! {d['n_active']} disputed expectation(s)"
                           " -- still counted above; disagreements about"
                           " ground truth, recorded on the side")
            for e in d.get("entries") or []:
                out.append(f"     - {e.get('test')}:"
                           f" {e.get('kind')}:"
                           f" {(e.get('rationale') or '')[:100]}")
            if apply_disputes:
                for g in (s.get("applied") or {}).get("groups") or []:
                    out.append(f"     - applied in "
                               f"{col_runs(labels, g['columns'])}: "
                               f"{len(g['tests'])} test(s) re-scored "
                               f"{g['from']} -> {g['to']}")
            out.append("")
        bm = s.get("bugmap") or {}
        if bm.get("available"):
            last = len(labels) - 1
            cov = bm["coverage"]
            n_attr = sum(cov[o][last][1] for o in ("FN", "FP"))
            n_total = sum(cov[o][last][0] for o in ("FN", "FP"))
            n_entries = len(bm["entries"])
            out.append(f"  !! known causes: {n_entries} "
                       f"{'entry' if n_entries == 1 else 'entries'}; "
                       f"{n_attr} of {n_total} scored failure(s) "
                       f"attributed in {labels[last]}")
            # A mapped failure that vanishes between adjacent columns
            # is the payoff of the expect field: go validate it.
            for i in range(1, len(labels)):
                for bl in bm["blocks"]:
                    if (bl["states"][i - 1] == "active"
                            and bl["states"][i] == "stale"):
                        out.append(f"     - {bl['entry']}: mapped "
                                   f"failures vanished at "
                                   f"{labels[i - 1]} -> {labels[i]}; "
                                   f"expect: {bl['expect']}")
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

        overall = s["overall_applied"] if apply_disputes else s["overall"]
        out.append(f"| **Overall** | |" + " |" * (len(labels) - 1))
        for m in METRICS:
            row(m, m, overall[m])
        movers = {cat: c for cat, c in s["categories"].items()
                  if moved(c, apply_disputes)}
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
            cat_rows = (c["rows_applied"] if apply_disputes
                        else c["rows"])
            for m in METRICS:
                row(m, m, cat_rows[m])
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
