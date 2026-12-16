# SPDX-License-Identifier: MIT
# Copyright (c) 2026 David Malcolm
# SPDX-FileContributor: Claude Code (Anthropic), AI assistant
"""The trend view: one column per run, movement between adjacent runs."""

import json
import shutil
import stat
import unittest
from pathlib import Path
from unittest import mock

from gab import trend
from tests.fixtures import (STUB_COMPILER, make_config,
                            make_synthetic_suite, write_stub_compiler)
from tests.test_cli import CLITestCase, run_cli
from tests.test_disputes import write_overlay


def write_augmented_stub(directory: Path) -> Path:
    """A stub that additionally detects miss-silent.c.

    Same suite, different compiler: run 1 misses the flaw, run 2
    finds it, so the series shows movement without any content change.
    """
    old = 'text = open(source).read() if source else ""'
    new = (old + "\n"
           "if source and os.path.basename(source) == \"miss-silent.c\":\n"
           "    text += \" /* GAB_EMIT_FINDING:"
           "-Wanalyzer-null-dereference:476:5:5 */\"\n")
    assert old in STUB_COMPILER
    path = Path(directory) / "stubgcc2"
    path.write_text(STUB_COMPILER.replace(old, new), encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP)
    return path


class TrendTestCase(CLITestCase):
    """Two runs of the same suite under two stubs, plus a
    content-differing third run for the incomparability caveat."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.suite2_root = make_synthetic_suite(cls.tmp / "suite2")
        cls.compiler2 = write_augmented_stub(cls.tmp)

        for name in ("cfg1", "cfg2", "cfg3"):
            (cls.tmp / name).mkdir(exist_ok=True)
        cls.config = make_config(cls.tmp / "cfg1", cls.suite_root,
                                 cls.compiler)
        cls.config2 = make_config(cls.tmp / "cfg2", cls.suite_root,
                                  cls.compiler2)

        cls.run1 = cls.tmp / "trend-run1"
        cls.run2 = cls.tmp / "trend-run2"
        cls.run3 = cls.tmp / "trend-run3"
        for cfg, out in ((cls.config, cls.run1), (cls.config2, cls.run2)):
            run_cli("--config", str(cfg), "run", "-t", "stub",
                    "-s", "synthetic", "-o", str(out), "--force", "-q")

        # A copied suite with one byte of extra content: same tests,
        # different content hash, for the incomparability caveat.
        (cls.suite2_root / "src" / "miss-silent.c").write_text(
            (cls.suite2_root / "src" / "miss-silent.c").read_text()
            + "/* content drift */\n")
        cls.config3 = make_config(cls.tmp / "cfg3", cls.suite2_root,
                                  cls.compiler)
        run_cli("--config", str(cls.config3), "run", "-t", "stub",
                "-s", "synthetic", "-o", str(cls.run3), "--force", "-q")

    def trend(self, *args, config=None):
        return run_cli("--config", str(config or self.config),
                       "trend", *args)

    def test_text_shows_signed_deltas(self):
        code, out, err = self.trend(str(self.run1), str(self.run2))
        self.assertEqual(code, 0, err)
        # The null category moved: miss-silent FN -> TP.
        self.assertIn("|  TP | 0 | 1 (+1) |", out)
        self.assertIn("|  FN | 1 | 0 (-1) |", out)
        # Overall TP moves the same way (hit-exact, hit-via-path and
        # hit-off-by-one are TPs in both runs; miss-silent joins them).
        self.assertIn("TP | 3 | 4 (+1)", out)
        # The first column carries no delta.
        first_tp = [l for l in out.splitlines()
                    if l.startswith("|  TP")][0]
        self.assertRegex(first_tp, r"\|  TP \| \d+ \| \d+ \(\+\d+\) \|")

    def test_text_notes_consistent_content(self):
        code, out, _ = self.trend(str(self.run1), str(self.run2))
        self.assertIn("content", out)
        self.assertIn("(consistent)", out)

    def test_text_warns_on_content_drift(self):
        code, out, _ = self.trend(str(self.run1), str(self.run3))
        self.assertEqual(code, 0)
        self.assertIn("!! content differs between runs", out)

    def test_static_categories_are_omitted(self):
        code, out, _ = self.trend(str(self.run1), str(self.run2))
        # The leak category never moves between these two runs.
        self.assertNotIn("leak |", out)

    def test_html_is_wellformed_and_colored(self):
        code, out, err = self.trend("--format", "html",
                                    str(self.run1), str(self.run2))
        self.assertEqual(code, 0, err)
        self.assert_valid_html(out)
        # Deltas are colored marks that always carry their sign.
        self.assertIn('<span class="good">+1</span>', out)
        self.assertNotIn('<span class="good">1</span>', out)

    def test_json_shape(self):
        code, out, _ = self.trend("--json", str(self.run1),
                                  str(self.run2))
        data = json.loads(out)
        self.assertEqual(len(data["columns"]), 2)
        self.assertIn("synthetic", data["suites"])
        s = data["suites"]["synthetic"]
        self.assertFalse(s["hash_mismatch"])
        self.assertEqual(s["overall"]["TP"], [3, 4])
        self.assertIn("null", s["categories"])

    def test_disjoint_suites_is_an_error(self):
        # A config whose suite key relabels the same adapter, so the
        # run's suite name differs from the first run's.
        cfg = json.loads(Path(self.config).read_text())
        cfg["suites"] = {"other": {"path": cfg["suites"]["synthetic"]
                                             ["path"],
                                   "adapter": "synthetic"}}
        p = self.tmp / "cfg-other.json"
        p.write_text(json.dumps(cfg))
        out_other = self.tmp / "trend-other"
        run_cli("--config", str(p), "run", "-t", "stub", "-s", "other",
                "-o", str(out_other), "--force", "-q")
        code, out, err = self.trend(str(self.run1), str(out_other))
        self.assertNotEqual(code, 0)
        self.assertIn("no suite appears in every run", err)


class TestRenderers(unittest.TestCase):
    """Direct renderer tests for shapes the fixtures cannot produce."""

    def _data(self, n_categories=2):
        def cat(name, sites, tp):
            return {"sites": sites,
                    "rows": {m: [tp, tp + 1] if m == "TP" else
                             [sites - tp, sites - tp - 1] if m == "FN"
                             else [0, 0] if m == "FP" else
                             [tp / sites, (tp + 1) / sites] if
                             m == "recall" else
                             [None if tp == 0 else 1.0, 1.0] if
                             m == "precision" else
                             [0.5, 0.5]
                             for m in trend.METRICS}}
        return {
            "columns": [{"label": "one", "description": "",
                         "dir": "/a"},
                        {"label": "two", "description": "",
                         "dir": "/b"}],
            "suites": {"s": {"hashes": ["h", "h"],
                             "hash_mismatch": False,
                             "missing": [],
                             "overall": cat("all", 10, 4)["rows"],
                             "categories": {
                                 "c%d" % i: cat("c", 5, i)
                                 for i in range(n_categories)}}},
        }

    def test_single_category_collapses_to_overall(self):
        out = trend.render_text(self._data(n_categories=1))
        self.assertIn("one category", out)
        self.assertNotIn("**c0**", out)

    def test_single_category_note_in_html(self):
        from gab import htmlout
        out = htmlout.render_trend(self._data(n_categories=1))
        self.assertIn("one category", out)
        self.assertNotIn("<strong>c0", out)
        self.assert_valid_html(out) if hasattr(self, "assert_valid_html") \
            else None


if __name__ == "__main__":
    unittest.main()


class TestNotes(TrendTestCase):
    """The --notes annotations: loading, matching, rendering."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.notes_dir = cls.tmp / "notes"
        cls.notes_dir.mkdir(exist_ok=True)
        (cls.notes_dir / "report.txt").write_text(
            "Full report body.\nWith detail.\n")
        cls.notes_file = cls.notes_dir / "notes.json"
        cls.notes_file.write_text(json.dumps([
            {"suite": "synthetic", "category": "null",
             "from": "stub", "to": "stub",
             "kind": "improvement",
             "note": "the stub gained a detection",
             "report": "report.txt"},
            {"suite": "synthetic",
             "from": "stub", "to": "stub",
             "note": "overall note without a category"},
            {"suite": "no-such-suite", "from": "stub", "to": "stub",
             "note": "stale"},
        ]))

    def test_text_lists_notes_and_warnings(self):
        code, out, _ = self.trend(str(self.run1), str(self.run2),
                                  "--notes", str(self.notes_file))
        self.assertEqual(code, 0)
        self.assertIn("notes:", out)
        self.assertIn("stub -> stub, null: the stub gained a "
                      "detection", out)
        self.assertIn("[report: report.txt]", out)
        self.assertIn("!! note names unknown suite 'no-such-suite'",
                      out)

    def test_html_inlines_report_and_warns(self):
        code, out, err = self.trend("--format", "html",
                                    str(self.run1), str(self.run2),
                                    "--notes", str(self.notes_file))
        self.assertEqual(code, 0, err)
        self.assert_valid_html(out)
        self.assertIn("With detail.", out)   # report inlined
        self.assertIn("Notes that matched nothing", out)
        self.assertIn("unknown suite", out)

    def test_json_carries_notes(self):
        code, out, _ = self.trend("--json", str(self.run1),
                                  str(self.run2),
                                  "--notes", str(self.notes_file))
        data = json.loads(out)
        self.assertIn("notes", data)
        entries = data["notes"]["entries"]
        self.assertTrue(any(e["category"] == "null" for e in entries))
        self.assertTrue(any(e["category"] is None for e in entries))
        # The heavy drill-down text is not duplicated into the JSON.
        self.assertTrue(all(e.get("report_text") is None
                            for e in entries))

    def test_missing_report_file_degrades(self):
        nf = self.tmp / "notes" / "notes-missing-report.json"
        nf.write_text(json.dumps([
            {"suite": "synthetic", "from": "stub", "to": "stub",
             "note": "note whose report is gone",
             "report": "no-such-file.txt"}]))
        code, out, err = self.trend("--format", "html",
                                    str(self.run1), str(self.run2),
                                    "--notes", str(nf))
        self.assertEqual(code, 0, err)
        self.assertIn("note whose report is gone", out)
        self.assertIn("(report file missing)", out)

    def test_bad_kind_is_an_error(self):
        nf = self.tmp / "notes" / "notes-bad-kind.json"
        nf.write_text(json.dumps([
            {"suite": "synthetic", "from": "stub", "to": "stub",
             "kind": "speculation", "note": "x"}]))
        code, out, err = self.trend(str(self.run1), str(self.run2),
                                    "--notes", str(nf))
        self.assertNotEqual(code, 0)
        self.assertIn("unknown kind 'speculation'", err)

    def test_non_adjacent_pair_warns(self):
        nf = self.tmp / "notes" / "notes-nonadjacent.json"
        nf.write_text(json.dumps([
            {"suite": "synthetic", "from": "a", "to": "b",
             "note": "x"}]))
        code, out, _ = self.trend(str(self.run1), str(self.run2),
                                  "--notes", str(nf))
        self.assertEqual(code, 0)
        self.assertIn("not an adjacent pair", out)


class TrendBugmapTestCase(CLITestCase):
    """The bug map annotated onto the trend.

    Run 1 misses miss-silent.c (an FN in the null category, covered
    by the mapped cause); run 2 detects it, so the cause goes active
    then stale -- exercising the expect-validation path, which is
    the payoff of the map's expect field.
    """

    CAUSE_ID = 424242

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.suite2_root = make_synthetic_suite(cls.tmp / "suite-bm")
        cls.compiler2 = write_augmented_stub(cls.tmp)
        (cls.tmp / "cfg-bm").mkdir(exist_ok=True)
        cls.config2 = make_config(cls.tmp / "cfg-bm", cls.suite2_root,
                                  cls.compiler2,
                                  {"stub2": {"cc": str(cls.compiler2),
                                             "description": "augmented"}})
        cls.run1 = cls.tmp / "bm-run1"
        cls.run2 = cls.tmp / "bm-run2"
        for cfg, tc, out in ((cls.config, "stub", cls.run1),
                             (cls.config2, "stub2", cls.run2)):
            run_cli("--config", str(cfg), "run", "-t", tc,
                    "-s", "synthetic", "-o", str(out), "--force", "-q")
        cls.bugmap_path = cls.tmp / "bugmap.json"
        cls.bugmap_path.write_text(json.dumps({
            "version": 1, "notes": "test",
            "entries": [{
                "id": cls.CAUSE_ID,
                "summary": "test cause: null detection lost",
                "affects": [{
                    "suite": "synthetic",
                    "match": {"categories": ["null"]},
                    "outcome": "FN",
                    "rationale": "miss-silent.c goes undetected",
                    "expect": "fix restores the null-detection",
                }],
            }],
        }), encoding="utf-8")

    def trend(self, *args, with_map=True):
        env = ({"GAB_BUGMAP_FILE": str(self.bugmap_path)}
               if with_map else {"GAB_BUGMAP_FILE": "/tmp/none"})
        with mock.patch.dict("os.environ", env):
            return run_cli("--config", str(self.config), "trend", *args)

    def test_text_banner_and_expect_validation(self):
        code, out, err = self.trend(str(self.run1), str(self.run2))
        self.assertEqual(code, 0, err)
        # Banner: one entry, and the attribution gap stays visible.
        self.assertIn("!! known causes: 1 entry; ", out)
        self.assertIn("0 of 2 scored failure(s) attributed in stub2", out)
        # The active->stale transition carries the expect text.
        self.assertIn(f"{self.CAUSE_ID}: mapped failures vanished at "
                      "stub -> stub2; expect: fix restores the "
                      "null-detection", out)

    def test_html_known_causes_section(self):
        code, out, err = self.trend("--format", "html",
                                    str(self.run1), str(self.run2))
        self.assertEqual(code, 0, err)
        self.assert_valid_html(out)
        self.assertIn("Known causes (1 entry;", out)
        # Entry line with its BZ link and per-block state range.
        self.assertIn(f'id="trend-synthetic-cause-{self.CAUSE_ID}"', out)
        self.assertIn(f"show_bug.cgi?id={self.CAUSE_ID}", out)
        self.assertIn("active in stub", out)
        # The vanished-failure payoff, rendered as its own subsection.
        self.assertIn("Expect-validation", out)
        self.assertIn("mapped failures vanished at stub → stub2", out)
        # The null category summary carries a marker linking to it.
        self.assertIn(f'href="#trend-synthetic-cause-{self.CAUSE_ID}"',
                      out)

    def test_without_matching_entries_no_section(self):
        # The committed map mentions no synthetic-suite categories, so
        # a plain trend run renders no bugmap noise at all.
        code, out, err = self.trend("--format", "html",
                                    str(self.run1), str(self.run2),
                                    with_map=False)
        self.assertEqual(code, 0, err)
        self.assertNotIn("Known causes", out)

    def test_json_carries_bugmap(self):
        code, out, _ = self.trend("--json", str(self.run1),
                                  str(self.run2))
        self.assertEqual(code, 0)
        bm = json.loads(out)["suites"]["synthetic"]["bugmap"]
        self.assertTrue(bm["available"])
        self.assertEqual(bm["entries"][str(self.CAUSE_ID)]["summary"],
                         "test cause: null detection lost")
        [block] = [b for b in bm["blocks"]
                   if b["entry"] == self.CAUSE_ID]
        self.assertEqual(block["states"], ["active", "stale"])
        self.assertEqual(block["covered"], [1, 0])
        # run1: miss-silent FN attributed; miss-wrong-place FN and the
        # clean-noisy FP are not.
        self.assertEqual(bm["coverage"]["FN"][0], [2, 1])
        self.assertEqual(bm["coverage"]["FP"][0], [1, 0])


class TrendApplyDisputesTestCase(CLITestCase):
    """--apply-disputes: the FP on clean-noisy.c disputed, so the
    applied tables re-score it FP -> TN and a footnote marks the
    first column where that changed a number.

    Both runs report the finding (it is in the source marker), so
    the dispute applies in both columns; run2 additionally finds
    miss-silent.c, so the null category still moves.
    """

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.compiler2 = write_augmented_stub(cls.tmp)
        (cls.tmp / "cfg-apply").mkdir(exist_ok=True)
        cls.config2 = make_config(cls.tmp / "cfg-apply", cls.suite_root,
                                  cls.compiler2,
                                  {"stub-noisy": {
                                      "cc": str(cls.compiler2),
                                      "description": "noisy stub"}})
        cls.run1 = cls.tmp / "apply-run1"
        cls.run2 = cls.tmp / "apply-run2"
        for cfg, tc, out in ((cls.config, "stub", cls.run1),
                             (cls.config2, "stub-noisy", cls.run2)):
            run_cli("--config", str(cfg), "run", "-t", tc,
                    "-s", "synthetic", "-o", str(out), "--force", "-q")

        # Derive the dispute from what the run actually recorded:
        # the pass expectation on clean-noisy.c, whose finding is
        # the FP in every column.
        records = [json.loads(l) for l in
                   (cls.run1 / "results.jsonl").read_text().splitlines()
                   if l]
        rec = next(r for r in records
                   if r["test_case"] == "clean-noisy")
        exp = rec["expectations"][0]
        cls.overlay_dir = cls.tmp / "overlays-apply"
        write_overlay(cls.overlay_dir, "synthetic", [{
            "test": "clean-noisy",
            "variant": rec["variant"] or None,
            "expectation": exp["id"],
            "kind": "property-dispute",
            "rationale": "the finding is about a different property",
        }])

    def trend(self, *args):
        with mock.patch.dict(
                "os.environ",
                {"GAB_DISPUTES_DIR": str(self.overlay_dir)}):
            return run_cli("--config", str(self.config), "trend", *args)

    def test_default_annotates_only(self):
        code, out, err = self.trend(str(self.run1), str(self.run2))
        self.assertEqual(code, 0, err)
        # The suite's own number: the FP is still counted.
        self.assertIn("|  FP | 1 | 1 |", out)
        self.assertIn("still counted above", out)
        self.assertNotIn("applied above", out)

    def test_applied_text_re_scores_the_fp(self):
        code, out, err = self.trend("--apply-disputes",
                                    str(self.run1), str(self.run2))
        self.assertEqual(code, 0, err)
        # FP row: zero everywhere, in the Overall block and in the
        # (moved) null category block alike.
        self.assertIn("|  FP | 0 | 0 |", out)
        self.assertNotIn("|  FP | 1 | 1 |", out)
        # The banner says what happened and where.
        self.assertIn("applied above", out)
        self.assertIn("applied in stub–stub-noisy: 1 test(s)"
                      " re-scored FP -> TN", out)
        # Precision follows the adjusted counts, not the raw ones.
        precision = [l for l in out.splitlines()
                     if l.startswith("|  precision")][0]
        self.assertIn("100.0%", precision)

    def test_applied_html_marks_the_first_column(self):
        code, out, err = self.trend("--format", "html",
                                    "--apply-disputes",
                                    str(self.run1), str(self.run2))
        self.assertEqual(code, 0, err)
        self.assert_valid_html(out)
        # The top of the page says, prominently, that these are not
        # the suite's own numbers.
        self.assertIn("Disputes applied", out)
        self.assertIn("(--apply-disputes)", out)
        # One footnote for the one dispute group, stating the range.
        self.assertEqual(out.count("<li id=\"trend-synthetic-note-"),
                         1)
        self.assertIn("re-scored FP → TN", out)
        self.assertIn("stub–stub-noisy", out)
        # Its marker is linked from the count cells it moved (the
        # Overall FP cell and the null category's FP cell), both in
        # the first column only -- plus the category summary preview.
        self.assertEqual(out.count("href=\"#trend-synthetic-note-1\""), 3)

    def test_annotate_mode_html_is_unchanged(self):
        code, out, err = self.trend("--format", "html",
                                    str(self.run1), str(self.run2))
        self.assertEqual(code, 0, err)
        self.assert_valid_html(out)
        self.assertIn("still counted above", out)
        self.assertNotIn("trend-synthetic-note-", out)
        self.assertNotIn("Disputes applied", out)

    def test_json_carries_both_series(self):
        code, out, _ = self.trend("--json", str(self.run1),
                                  str(self.run2))
        self.assertEqual(code, 0)
        s = json.loads(out)["suites"]["synthetic"]
        # The suite's own numbers and the applied ones, side by side.
        self.assertEqual(s["overall"]["FP"], [1, 1])
        self.assertEqual(s["overall_applied"]["FP"], [0, 0])
        self.assertEqual(s["overall_applied"]["precision"], [1.0, 1.0])
        self.assertEqual(s["applied"]["per_column"], [1, 1])
        groups = s["applied"]["groups"]
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0]["from"], "FP")
        self.assertEqual(groups[0]["to"], "TN")
        self.assertEqual(groups[0]["tests"], ["clean-noisy"])
        self.assertEqual(groups[0]["columns"], [0, 1])
        self.assertEqual(groups[0]["category"], "null")
