# SPDX-License-Identifier: MIT
# Copyright (c) 2026 David Malcolm
# SPDX-FileContributor: Claude Code (Anthropic), AI assistant
"""The disputes overlay (gab/disputes.py) and its annotations.

Disputes are scoring-time commentary on a run's ground truth: they
annotate `gab score` (banner + pinned overlay hash in --json) and
`gab failures` (per-entry tags) without changing any number, and
`gab diff` caveats movement on disputed expectations.  These tests
cover the overlay format, the active/pending/stale matching rules,
and the three output paths.
"""

import json
import unittest
from pathlib import Path
from unittest import mock

from gab import diff, disputes
from tests.test_cli import CLITestCase


def entry(**overrides):
    base = {
        "test": "t",
        "variant": None,
        "expectation": "CWE-401:pass@-",
        "kind": "property-dispute",
        "rationale": "the good code genuinely leaks",
    }
    base.update(overrides)
    return base


def record(name, test_case, variant, exp_id, status="ok", findings=None,
           category="leak"):
    kind = "pass" if ":pass@" in exp_id else "fail"
    return {
        "name": name,
        "test_case": test_case,
        "variant": variant,
        "status": status,
        "category": category,
        "expectations": [{"id": exp_id, "kind": kind,
                          "locations": []}],
        "findings": findings or [],
        "commands": [],
    }


def write_overlay(directory, adapter, entries, notes="test"):
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{adapter}.json"
    path.write_text(json.dumps(
        {"version": 1, "suite": adapter, "notes": notes,
         "disputes": entries}))
    return path


class TestOverlayValidation(unittest.TestCase):
    def _load(self, entries, tmpdir):
        write_overlay(Path(tmpdir), "suite-x", entries)
        return disputes.load_overlay("suite-x", Path(tmpdir))

    def test_missing_rationale_is_rejected(self):
        with self.assertRaises(disputes.DisputeError):
            self._load([{k: v for k, v in entry().items()
                         if k != "rationale"}], "/tmp/disp-1")

    def test_unknown_kind_is_rejected(self):
        with self.assertRaises(disputes.DisputeError):
            self._load([entry(kind="real-but-different")], "/tmp/disp-2")

    def test_blank_rationale_is_rejected(self):
        with self.assertRaises(disputes.DisputeError):
            self._load([entry(rationale="   ")], "/tmp/disp-3")

    def test_duplicate_entries_are_rejected(self):
        with self.assertRaises(disputes.DisputeError):
            self._load([entry(), entry()], "/tmp/disp-4")

    def test_unknown_version_is_rejected(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "suite-x.json"
            path.write_text(json.dumps(
                {"version": 2, "suite": "suite-x", "disputes": []}))
            with self.assertRaises(disputes.DisputeError):
                disputes.load_overlay("suite-x", Path(tmp))

    def test_no_overlay_is_none(self):
        self.assertIsNone(disputes.load_overlay("no-such-suite"))
        self.assertIsNone(disputes.load_overlay(None))

    def test_env_var_selects_directory(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = write_overlay(Path(tmp), "envsuite", [entry()])
            with mock.patch.dict("os.environ",
                                 {"GAB_DISPUTES_DIR": tmp}):
                overlay = disputes.load_overlay("envsuite")
            self.assertIsNotNone(overlay)
            self.assertEqual(overlay.path, path)
            self.assertEqual(overlay.sha256,
                             disputes.Overlay(path).sha256)


class TestGroupedEntries(unittest.TestCase):
    """The consolidated file format: shared fields, exact test lists."""

    def _load(self, items, tmpdir):
        write_overlay(Path(tmpdir), "suite-g", items)
        return disputes.load_overlay("suite-g", Path(tmpdir))

    def test_group_expands_to_one_entry_per_test(self):
        item = {"tests": ["t1", "t2", "t3"],
                "variant": "omitbad",
                "expectation": "CWE-401:pass@-",
                "kind": "property-dispute",
                "rationale": "shared rationale"}
        overlay = self._load([item], "/tmp/disp-group-1")
        self.assertEqual([e.test for e in overlay.entries],
                         ["t1", "t2", "t3"])
        for e in overlay.entries:
            self.assertEqual(e.rationale, "shared rationale")
            self.assertEqual(e.key,
                             (e.test, "omitbad", "CWE-401:pass@-"))

    def test_group_and_flat_items_mix(self):
        group = {"tests": ["t1"], "expectation": "CWE-401:pass@-",
                 "kind": "mislabelled", "rationale": "group"}
        flat = entry(test="t2", rationale="flat")
        overlay = self._load([group, flat], "/tmp/disp-group-2")
        self.assertEqual(len(overlay.entries), 2)
        self.assertEqual(overlay.entries[0].kind, "mislabelled")
        self.assertEqual(overlay.entries[1].rationale, "flat")

    def test_test_and_tests_together_is_rejected(self):
        with self.assertRaises(disputes.DisputeError):
            self._load([dict(entry(), tests=["t"])], "/tmp/disp-group-3")

    def test_neither_test_nor_tests_is_rejected(self):
        with self.assertRaises(disputes.DisputeError):
            self._load([{"expectation": "x", "kind": "mislabelled",
                         "rationale": "y"}], "/tmp/disp-group-4")

    def test_empty_tests_list_is_rejected(self):
        with self.assertRaises(disputes.DisputeError):
            self._load([{"tests": [], "expectation": "x",
                         "kind": "mislabelled", "rationale": "y"}],
                       "/tmp/disp-group-5")

    def test_group_without_rationale_is_rejected(self):
        with self.assertRaises(disputes.DisputeError):
            self._load([{"tests": ["t"], "expectation": "x",
                         "kind": "mislabelled"}], "/tmp/disp-group-6")


class TestMatch(unittest.TestCase):
    def _match(self, entries, records):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            write_overlay(Path(tmp), "suite-m", entries)
            overlay = disputes.load_overlay("suite-m", Path(tmp))
            return disputes.match(overlay, records)

    def test_active_when_scored_record_carries_the_expectation(self):
        rec = record("t", "t", "", "CWE-401:pass@-")
        m = self._match([entry()], [rec])
        self.assertEqual(len(m.active), 1)
        self.assertEqual(m.pending, [])
        self.assertEqual(m.stale, [])

    def test_pending_when_record_was_skipped(self):
        rec = record("t", "t", "", "CWE-401:pass@-", status="skipped")
        m = self._match([entry()], [rec])
        self.assertEqual(m.active, [])
        self.assertEqual(len(m.pending), 1)
        self.assertEqual(m.stale, [])

    def test_stale_when_test_present_but_expectation_gone(self):
        rec = record("t", "t", "", "CWE-401:fail@t.c:9")
        m = self._match([entry()], [rec])
        self.assertEqual(m.active, [])
        self.assertEqual(m.pending, [])
        self.assertEqual(len(m.stale), 1)

    def test_absent_test_is_silently_neither(self):
        rec = record("other", "other", "", "CWE-401:pass@-")
        m = self._match([entry()], [rec])
        self.assertEqual(m.active, [])
        self.assertEqual(m.pending, [])
        self.assertEqual(m.stale, [])

    def test_variant_must_agree(self):
        rec = record("t.omitbad", "t", "omitbad", "CWE-401:pass@-")
        m = self._match([entry(variant="omitbad")], [rec])
        self.assertEqual(len(m.active), 1)
        m = self._match([entry(variant="omitgood")], [rec])
        self.assertEqual(m.active, [])
        self.assertEqual(len(m.stale), 1)

    def test_verdicts_for_reports_current_outcome(self):
        finding = {"analyzer": True, "rule": "-Wanalyzer-malloc-leak",
                   "line": 9, "message": "leak", "uri": "t.c",
                   "path_lines": []}
        rec = record("t", "t", "", "CWE-401:pass@-", findings=[finding])
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            write_overlay(Path(tmp), "suite-v", [entry()])
            overlay = disputes.load_overlay("suite-v", Path(tmp))
            verdicts = disputes.verdicts_for(overlay, [rec], "path+1")
        key = ("t", "", "CWE-401:pass@-")
        self.assertEqual(verdicts.get(key), "FP")


MANIFEST = {
    "suite": {"name": "suite-m", "adapter": "suite-m",
              "content_hash": "abc"},
    "analyzer_args": ["-fanalyzer"],
    "extra_args": [],
    "toolchain": {"name": "stub", "version": "1", "build_type": "release"},
}


class TestDiffCaveat(unittest.TestCase):
    def _diff(self, records_before, records_after, entries):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            write_overlay(Path(tmp), "suite-m", entries)
            with mock.patch.dict("os.environ",
                                 {"GAB_DISPUTES_DIR": tmp}):
                return diff.diff_runs(
                    MANIFEST, records_before, MANIFEST, records_after,
                    "path+1")

    def test_movement_on_disputed_expectation_caveats(self):
        finding = {"analyzer": True, "rule": "-Wanalyzer-malloc-leak",
                   "line": 9, "message": "leak", "uri": "t.c",
                   "path_lines": []}
        before = [record("t", "t", "", "CWE-401:fail@t.c:9")]
        after = [record("t", "t", "", "CWE-401:fail@t.c:9",
                        findings=[finding])]
        report = self._diff(before, after,
                            [entry(expectation="CWE-401:fail@t.c:9")])
        msgs = [w["message"] for w in report.warnings
                if w["scope"] == "results"]
        self.assertTrue(any("disputed" in m for m in msgs),
                        f"no disputed caveat in {msgs}")

    def test_undisputed_movement_does_not_caveat(self):
        finding = {"analyzer": True, "rule": "-Wanalyzer-malloc-leak",
                   "line": 9, "message": "leak", "uri": "t.c",
                   "path_lines": []}
        before = [record("t", "t", "", "CWE-401:fail@t.c:9")]
        after = [record("t", "t", "", "CWE-401:fail@t.c:9",
                        findings=[finding])]
        report = self._diff(before, after, [])  # no overlay entries
        msgs = [w["message"] for w in report.warnings
                if w["scope"] == "results"]
        self.assertFalse(any("disputed" in m for m in msgs),
                         f"unexpected disputed caveat in {msgs}")

    def test_disputed_but_unchanged_does_not_caveat(self):
        finding = {"analyzer": True, "rule": "-Wanalyzer-malloc-leak",
                   "line": 9, "message": "leak", "uri": "t.c",
                   "path_lines": []}
        rec = record("t", "t", "", "CWE-401:fail@t.c:9",
                     findings=[finding])
        report = self._diff([rec], [dict(rec)],
                            [entry(expectation="CWE-401:fail@t.c:9")])
        msgs = [w["message"] for w in report.warnings
                if w["scope"] == "results"]
        self.assertFalse(any("disputed" in m for m in msgs),
                         f"unexpected disputed caveat in {msgs}")


class TestScoreAndFailuresAnnotation(CLITestCase):
    """End to end: run, then dispute a record, then re-read it."""

    def _run_and_dispute_one(self):
        out_dir = self.tmp / "run-disputes"
        code, out, _ = self.gab("run", "-t", "stub", "-s", "synthetic",
                                "-o", str(out_dir), "--force", "-q")
        self.assertEqual(code, 0)

        # Derive an overlay entry from a real record, so the test
        # keys on what the model actually produced (ids are
        # content-derived; do not hand-guess them).
        records = [json.loads(l) for l in
                   (out_dir / "results.jsonl").read_text().splitlines()
                   if l]
        rec = next(r for r in records
                   if r["status"] == "ok" and r["expectations"])
        exp = rec["expectations"][0]
        entries = [{
            "test": rec["test_case"],
            "variant": rec["variant"] or None,
            "expectation": exp["id"],
            "kind": "property-dispute",
            "rationale": "test dispute",
        }]
        return out_dir, rec, exp, entries

    def test_score_banner_and_json(self):
        out_dir, rec, exp, entries = self._run_and_dispute_one()
        overlay_dir = self.tmp / "overlays"
        write_overlay(overlay_dir, "synthetic", entries)
        with mock.patch.dict("os.environ",
                             {"GAB_DISPUTES_DIR": str(overlay_dir)}):
            code, out, _ = self.gab("score", str(out_dir))
            self.assertIn("!! 1 disputed expectation(s)", out)
            self.assertIn("still counted", out)

            code, out, _ = self.gab("score", "--json", str(out_dir))
            d = json.loads(out)
            self.assertEqual(d["disputes"]["n_active"], 1)
            self.assertEqual(d["disputes"]["n_pending"], 0)
            self.assertEqual(d["disputes"]["n_stale"], 0)
            self.assertEqual(len(d["disputes"]["overlay"]), 64)
            got = d["disputes"]["entries"][0]
            self.assertEqual(got["test"], rec["test_case"])
            self.assertEqual(got["expectation"], exp["id"])
            self.assertIn("verdict", got)

    def test_score_html_shows_disputes(self):
        out_dir, rec, exp, entries = self._run_and_dispute_one()
        overlay_dir = self.tmp / "overlays-html"
        write_overlay(overlay_dir, "synthetic", entries)
        with mock.patch.dict("os.environ",
                             {"GAB_DISPUTES_DIR": str(overlay_dir)}):
            code, out, _ = self.gab("score", "--html", str(out_dir))
        self.assertIn("Disputed ground truth", out)
        self.assertIn("1 disputed expectation(s)", out)
        # The rationale is one scroll away, not one --json away.
        self.assertIn("test dispute", out)

    def test_score_without_overlay_is_unchanged(self):
        out_dir, _, _, _ = self._run_and_dispute_one()
        with mock.patch.dict("os.environ", {"GAB_DISPUTES_DIR": "/tmp"}):
            code, out, _ = self.gab("score", str(out_dir))
            self.assertNotIn("disputed expectation(s)", out)
            code, out, _ = self.gab("score", "--json", str(out_dir))
            d = json.loads(out)
            self.assertIsNone(d["disputes"]["overlay"])

    def test_skipped_dispute_is_pending_not_bannered(self):
        out_dir, rec, exp, entries = self._run_and_dispute_one()
        # Re-point the entry at a variant name that exists but was
        # not the one scored: forces the stale path instead.
        entries[0]["expectation"] = "CWE-401:fail@no-such-file.c:99"
        overlay_dir = self.tmp / "overlays-stale"
        write_overlay(overlay_dir, "synthetic", entries)
        with mock.patch.dict("os.environ",
                             {"GAB_DISPUTES_DIR": str(overlay_dir)}):
            code, out, _ = self.gab("score", str(out_dir))
            self.assertNotIn("disputed expectation(s) -- all still",
                             out)
            self.assertIn("content moved under 1 dispute(s)", out)

    def test_failures_tags_disputed_entries(self):
        out_dir, rec, exp, entries = self._run_and_dispute_one()
        overlay_dir = self.tmp / "overlays-f"
        write_overlay(overlay_dir, "synthetic", entries)
        with mock.patch.dict("os.environ",
                             {"GAB_DISPUTES_DIR": str(overlay_dir)}):
            code, out, _ = self.gab("failures", str(out_dir))
            if "disputed  :" in out:
                # The disputed expectation was a false result, so it
                # is listed and tagged.
                self.assertIn("[disputed: property-dispute]", out)
            else:
                # It was a true positive or true negative: nothing
                # to list, and no claim of a dispute among failures.
                self.assertNotIn("[disputed:", out)


if __name__ == "__main__":
    unittest.main()


class TestDisputesHtmlConsolidation(unittest.TestCase):
    """The score page writes each distinct rationale once."""

    def test_shared_rationale_renders_once(self):
        from gab import htmlout
        disputes = {
            "n_active": 2, "stale": [],
            "entries": [
                {"test": "fam_01", "variant": "omitbad",
                 "kind": "property-dispute", "verdict": "FP",
                 "rationale": "the good code genuinely leaks"},
                {"test": "fam_02", "variant": "omitbad",
                 "kind": "property-dispute", "verdict": "FP",
                 "rationale": "the good code genuinely leaks"},
                {"test": "odd_one", "variant": "omitbad",
                 "kind": "property-dispute", "verdict": "FN",
                 "rationale": "a different, single disagreement"},
            ],
        }
        html_ = htmlout._disputes_html(disputes)
        self.assertEqual(html_.count("the good code genuinely leaks"), 1)
        self.assertEqual(html_.count("a different, single"), 1)
        # All three tests are still individually listed.
        for test in ("fam_01", "fam_02", "odd_one"):
            self.assertIn(test, html_)
        # The group summary carries the member count.
        self.assertIn("2 test(s) [property-dispute]:", html_)
