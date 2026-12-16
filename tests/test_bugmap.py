# SPDX-License-Identifier: MIT
# Copyright (c) 2026 David Malcolm
# SPDX-FileContributor: Claude Code (Anthropic), AI assistant
"""The bug map: failures attributed to causes, keyed by Bugzilla."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from gab import bugmap, scoring
from tests.fixtures import make_finding, make_record
from tests.test_cli import CLITestCase, run_cli


def write_map(tmpdir, entries, notes="test"):
    path = Path(tmpdir) / "bugmap.json"
    path.write_text(json.dumps(
        {"version": 1, "notes": notes, "entries": entries}))
    return path


def category_entry(**overrides):
    entry = {
        "id": 129999,
        "summary": "test bug",
        "affects": [{
            "suite": "synthetic",
            "match": {"categories": ["leak"]},
            "outcome": "FN",
            "rationale": "test rationale",
            "expect": "test expectation",
        }],
    }
    entry.update(overrides)
    return entry


class TestValidation(unittest.TestCase):
    def _load(self, entries, tmpdir=None):
        tmpdir = tmpdir or tempfile.mkdtemp(prefix="gab-test-")
        return bugmap.BugMap(write_map(tmpdir, entries))

    def test_minimal_entry_loads(self):
        m = self._load([category_entry()])
        self.assertEqual(len(m.entries), 1)
        self.assertEqual(m.entries[0].key, 129999)
        self.assertEqual(m.entries[0].kind, "bug")  # default
        self.assertIsNone(m.entries[0].disposition)

    def test_entry_needs_id_or_name(self):
        with self.assertRaises(bugmap.BugMapError):
            self._load([{"summary": "anonymous"}])

    def test_draft_entry_duplicate_name_rejected(self):
        with self.assertRaises(bugmap.BugMapError):
            self._load([{"name": "a", "summary": "x"},
                        {"name": "a", "summary": "y"}])

    def test_duplicate_keys_rejected(self):
        with self.assertRaises(bugmap.BugMapError):
            self._load([category_entry(), category_entry()])

    def test_unresolved_blocks_rejected(self):
        with self.assertRaises(bugmap.BugMapError):
            self._load([{"id": 1, "summary": "x", "blocks": "no-such"}])

    def test_blocks_resolves_to_name(self):
        m = self._load([{"name": "tracker", "summary": "t"},
                        {"name": "child", "summary": "c",
                         "blocks": "tracker"}])
        self.assertEqual(m.entries[1].blocks, "tracker")

    def test_glob_rejected(self):
        with self.assertRaises(bugmap.BugMapError):
            self._load([category_entry(
                affects=[{"suite": "synthetic",
                          "match": {"categories": ["le*"]},
                          "outcome": "FN", "rationale": "r", "expect": "e"}])])

    def test_match_needs_exactly_one_kind(self):
        with self.assertRaises(bugmap.BugMapError):
            self._load([category_entry(
                affects=[{"suite": "synthetic",
                          "match": {"categories": ["leak"],
                                    "tests": ["t"]},
                          "outcome": "FN", "rationale": "r", "expect": "e"}])])

    def test_unknown_outcome_kind_disposition(self):
        with self.assertRaises(bugmap.BugMapError):
            self._load([category_entry(
                affects=[{"suite": "synthetic",
                          "match": {"categories": ["leak"]},
                          "outcome": "maybe", "rationale": "r",
                          "expect": "e"}])])
        with self.assertRaises(bugmap.BugMapError):
            self._load([category_entry(kind="mystery")])
        with self.assertRaises(bugmap.BugMapError):
            self._load([category_entry(disposition="speculating")])

    def test_rationale_and_expect_required(self):
        for missing in ("rationale", "expect"):
            aff = {"suite": "synthetic", "match": {"categories": ["leak"]},
                   "outcome": "FN", "rationale": "r", "expect": "e"}
            del aff[missing]
            with self.assertRaises(bugmap.BugMapError):
                self._load([category_entry(affects=[aff])])

    def test_load_missing_file_is_none(self):
        with mock.patch.dict("os.environ",
                             {"GAB_BUGMAP_FILE": "/tmp/no-such-bugmap"}):
            self.assertIsNone(bugmap.load())

    def test_committed_seed_file_validates(self):
        m = bugmap.load()
        self.assertIsNotNone(m, "gab/data/bugmap.json missing?")
        keys = [e.key for e in m.entries]
        self.assertIn(129555, keys)
        self.assertIn("taint-sink-checks", keys)
        # drafts have names, filed entries have ids
        for e in m.entries:
            if e.id is None:
                self.assertTrue(e.name)
            self.assertTrue(e.summary)


class TestMatching(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="gab-test-")
        # miss-silent.c: a fail expectation that nothing finds -> FN.
        self.fn_record = make_record("miss-silent", vulnerable=True,
                                     category="leak", lines=(5,))
        # hit-exact.c: found -> TP, so the FN mapping goes stale.
        self.tp_record = make_record(
            "hit-exact", vulnerable=True, category="leak", lines=(5,),
            findings=[make_finding(line=5)])
        # clean-noisy.c: a finding on a pass expectation -> FP.
        self.fp_record = make_record(
            "clean-noisy", vulnerable=False, category="null",
            findings=[make_finding(rule="-Wanalyzer-null-dereference",
                                   line=5)])

    def _map(self, entries):
        return bugmap.BugMap(write_map(self.tmp, entries))

    def _blocks(self, m, records):
        out = bugmap.match_against(m, records)
        self.assertEqual(len(out), 1)
        return out[next(iter(out))]

    def test_category_fn_active(self):
        m = self._map([category_entry()])
        [b] = self._blocks(m, [self.fn_record])
        self.assertEqual(b["state"], "active")
        self.assertEqual(b["covered"],
                         [("miss-silent", "", "CWE-401:fail@miss-silent.c:5")])

    def test_category_fn_stale_when_fixed(self):
        m = self._map([category_entry()])
        [b] = self._blocks(m, [self.tp_record])
        # The category is present in the run but has no FNs: the
        # mapped failure no longer occurs.
        self.assertEqual(b["state"], "stale")
        self.assertEqual(b["covered"], [])

    def test_unknown_when_category_absent(self):
        m = self._map([category_entry()])
        [b] = self._blocks(m, [make_record("other", category="loop")])
        self.assertEqual(b["state"], "unknown")

    def test_fp_outcome(self):
        m = self._map([category_entry(
            affects=[{"suite": "synthetic",
                      "match": {"categories": ["null"]},
                      "outcome": "FP", "rationale": "r", "expect": "e"}])])
        [b] = self._blocks(m, [self.fp_record])
        self.assertEqual(b["state"], "active")
        self.assertEqual(b["covered"],
                         [("clean-noisy", "", "CWE-401:pass@-")])

    def test_ice_outcome(self):
        m = self._map([category_entry(
            affects=[{"suite": "synthetic",
                      "match": {"categories": ["leak"]},
                      "outcome": "ICE", "rationale": "r", "expect": "e"}])])
        ice = make_record("crashy", category="leak", status="ice")
        [b] = self._blocks(m, [ice])
        self.assertEqual(b["state"], "active")
        self.assertEqual(b["covered"], [("crashy", "", None)])

    def test_not_scored_outcome(self):
        m = self._map([category_entry(
            affects=[{"suite": "synthetic",
                      "match": {"categories": ["leak"]},
                      "outcome": "not-scored", "rationale": "r",
                      "expect": "e"}])])
        [b] = self._blocks(m, [self.fn_record])
        # Present is enough: nothing is scored for this outcome.
        self.assertEqual(b["state"], "active")

    def test_tests_match(self):
        m = self._map([category_entry(
            affects=[{"suite": "synthetic",
                      "match": {"tests": ["miss-silent"]},
                      "outcome": "FN", "rationale": "r", "expect": "e"}])])
        [b] = self._blocks(m, [self.fn_record])
        self.assertEqual(b["state"], "active")

    def test_expectation_match(self):
        m = self._map([category_entry(
            affects=[{"suite": "synthetic",
                      "match": {"expectation": {
                          "test": "miss-silent",
                          "expectation": "CWE-401:fail@miss-silent.c:5"}},
                      "outcome": "FN", "rationale": "r", "expect": "e"}])])
        [b] = self._blocks(m, [self.fn_record])
        self.assertEqual(b["state"], "active")

    def test_expectations_match_precise(self):
        # The list form: several sites under one rationale, without
        # the coarseness of a tests-level match.
        m = self._map([category_entry(
            affects=[{"suite": "synthetic",
                      "match": {"expectations": [
                          {"test": "miss-silent",
                           "expectation": "CWE-401:fail@miss-silent.c:5"}]},
                      "outcome": "FN", "rationale": "r", "expect": "e"}])])
        [b] = self._blocks(m, [self.fn_record])
        self.assertEqual(b["state"], "active")
        self.assertEqual(b["covered"],
                         [("miss-silent", "", "CWE-401:fail@miss-silent.c:5")])
        # Site fixed: the named expectation no longer fails -> stale,
        # even though the record (and its test) is present.
        fixed = make_record("miss-silent", vulnerable=True, lines=(5,),
                            findings=[make_finding(line=5)])
        [b] = self._blocks(m, [fixed])
        self.assertEqual(b["state"], "stale")
        self.assertEqual(b["covered"], [])

    def test_expectations_match_validation(self):
        for bad in (
            {"expectations": []},
            {"expectations": [{"test": "t"}]},
            {"expectations": [{"test": "t", "expectation": None}]},
        ):
            with self.assertRaises(bugmap.BugMapError):
                self._map([category_entry(
                    affects=[{"suite": "synthetic", "match": bad,
                              "outcome": "FN", "rationale": "r",
                              "expect": "e"}])])

    def test_names_property_covers_all_kinds(self):
        def match_of(d):
            mm = self._map([category_entry(
                affects=[{"suite": "synthetic", "match": d,
                          "outcome": "FN", "rationale": "r",
                          "expect": "e"}])])
            return mm.entries[0].affects[0].match
        self.assertEqual(match_of({"categories": ["a"]}).names, ["a"])
        self.assertEqual(match_of({"tests": ["t1", "t2"]}).names,
                         ["t1", "t2"])
        self.assertEqual(match_of({"expectation": {"test": "t",
                                                  "expectation": "e"}})
                         .names, ["t"])
        self.assertEqual(
            match_of({"expectations": [{"test": "t", "expectation": "e1"},
                                       {"test": "t", "expectation": "e2"},
                                       {"test": "u", "expectation": "e3"}]})
            .names, ["t", "u"])

    def test_rules_match_any_suite(self):
        m = self._map([category_entry(
            id=None, name="rules-entry",
            affects=[{"suite": None,
                      "match": {"rules": ["-Wanalyzer-null-dereference"]},
                      "outcome": "not-scored", "rationale": "r",
                      "expect": "e"}])])
        [b] = self._blocks(m, [self.fp_record])
        self.assertEqual(b["state"], "active")
        self.assertEqual(
            b["covered"],
            [("clean-noisy", "", "-Wanalyzer-null-dereference")])

    def test_boundary_violations_against_disputes(self):
        from tests.test_disputes import write_overlay
        m = self._map([category_entry(
            id=None, name="rules-entry",
            affects=[{"suite": "synthetic",
                      "match": {"expectation": {
                          "test": "clean-noisy",
                          "expectation": "CWE-401:pass@-"}},
                      "outcome": "FP", "rationale": "r", "expect": "e"}])])
        overlay_dir = Path(self.tmp) / "overlays"
        write_overlay(overlay_dir, "synthetic", [{
            "test": "clean-noisy",
            "expectation": "CWE-401:pass@-",
            "kind": "property-dispute",
            "rationale": "test dispute",
        }])
        from gab import disputes
        overlay = disputes.load_overlay("synthetic", overlay_dir)
        violations = bugmap.boundary_violations(m, overlay,
                                                [self.fp_record])
        self.assertEqual(violations,
                         [("rules-entry", "synthetic",
                           ("clean-noisy", "", "CWE-401:pass@-"))])

    def test_summarize_reports_uncovered(self):
        m = self._map([category_entry()])
        text = bugmap.summarize(m, [self.fn_record, self.fp_record])
        self.assertIn("129999  test bug", text)
        self.assertIn("1 active, 0 stale", text)
        # The FP is scored but no entry covers it: the gap must show.
        self.assertIn("1 scored failure(s) not covered", text)
        self.assertIn("active (1 covered)", text)


class FailuresDiffBugmapTestCase(CLITestCase):
    """The bug map as consumed by `gab failures` and `gab diff`.

    Run 1 misses miss-silent.c (an FN in the null category, covered by
    the mapped cause); run 2 detects it, so the cause goes active then
    stale -- exercising the diff's expect-validation caveat.
    """

    CAUSE_ID = 424242

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        from tests.fixtures import make_config
        from tests.test_trend import write_augmented_stub
        cls.compiler2 = write_augmented_stub(cls.tmp)
        (cls.tmp / "cfg-cons").mkdir(exist_ok=True)
        # Same suite root for both runs: the diff refuses to compare
        # runs whose content hashes differ.
        cls.config2 = make_config(cls.tmp / "cfg-cons", cls.suite_root,
                                  cls.compiler2,
                                  {"stub2": {"cc": str(cls.compiler2),
                                             "description": "augmented"}})
        cls.run1 = cls.tmp / "cons-run1"
        cls.run2 = cls.tmp / "cons-run2"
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

    def _env(self):
        return {"GAB_BUGMAP_FILE": str(self.bugmap_path)}

    def test_failures_marks_causes(self):
        with mock.patch.dict("os.environ", self._env()):
            code, out, err = run_cli("--config", str(self.config),
                                     "failures", str(self.run1))
        self.assertEqual(code, 0, err)
        # The covered FN carries the entry key; the uncovered ones
        # (miss-wrong-place FN, clean-noisy FP) do not.
        self.assertIn(f"at line(s) 5 [PR {self.CAUSE_ID}]", out)
        stray = [l for l in out.splitlines()
                 if "miss-wrong-place" in l and f"[PR {self.CAUSE_ID}]" in l]
        self.assertEqual(stray, [])
        # Banner: the attribution gap stays visible.
        self.assertIn("attributed: 1 of 3 false results below", out)
        self.assertIn("2 unattributed", out)

    def test_failures_json_carries_attribution(self):
        with mock.patch.dict("os.environ", self._env()):
            code, out, _ = run_cli("--config", str(self.config),
                                   "failures", "--json", str(self.run1))
        self.assertEqual(code, 0)
        d = json.loads(out)
        self.assertEqual(d["attribution"]["FN"], [2, 1])
        self.assertEqual(d["attribution"]["FP"], [1, 0])
        null = d["by_category"]["null"]
        silenced = [e for e in null if "miss-silent" in e["name"]]
        self.assertEqual(silenced[0]["causes"], [self.CAUSE_ID])

    def test_failures_html_wellformed_with_causes(self):
        with mock.patch.dict("os.environ", self._env()):
            code, out, err = run_cli("--config", str(self.config),
                                     "failures", "--format", "html",
                                     str(self.run1))
        self.assertEqual(code, 0, err)
        self.assert_valid_html(out)
        # Attribution has its own column, with [PR nnnnnn] links.
        self.assertIn("<th>cause</th>", out)
        self.assertIn(
            f'<a href="https://gcc.gnu.org/bugzilla/show_bug.cgi'
            f'?id={self.CAUSE_ID}">[PR {self.CAUSE_ID}]</a>', out)

    def test_diff_caveats(self):
        with mock.patch.dict("os.environ", self._env()):
            code, out, err = run_cli("--config", str(self.config),
                                     "diff", str(self.run1),
                                     str(self.run2))
        self.assertEqual(code, 0, err)
        # Coverage of the after-run, with the gap visible.
        self.assertIn("known causes: 0 of 2 scored failure(s)", out)
        # The vanished mapped failure is the expect-validation payoff.
        self.assertIn(f"bugmap: [{self.CAUSE_ID}] mapped failures "
                      "vanished at this transition", out)
        self.assertIn("expect: fix restores the null-detection", out)

    def test_diff_json_carries_caveats(self):
        with mock.patch.dict("os.environ", self._env()):
            code, out, _ = run_cli("--config", str(self.config),
                                   "diff", "--json", str(self.run1),
                                   str(self.run2))
        self.assertEqual(code, 0)
        warnings = json.loads(out)["warnings"]
        results = [w["message"] for w in warnings
                   if w["scope"] == "results"]
        self.assertTrue(any("known causes" in c for c in results))
        self.assertTrue(any(f"[{self.CAUSE_ID}]" in c and
                            "expect" in c for c in results))

    def test_diff_regression_carries_cause(self):
        # Reversed direction: miss-silent TP -> FN, so the after-verdict
        # is a failure the map attributes.
        with mock.patch.dict("os.environ", self._env()):
            code, out, err = run_cli("--config", str(self.config),
                                     "diff", str(self.run2),
                                     str(self.run1))
        # A regression-bearing diff exits 1 by design.
        self.assertEqual(code, 1, err)
        self.assertIn(f"miss-silent#CWE-476:fail@miss-silent.c:5"
                      " TP -> FN", out)
        self.assertIn(f"null [PR {self.CAUSE_ID}]", out)

    def test_diff_improvement_has_no_cause(self):
        # FN -> TP: the after-verdict passes, so there is nothing to
        # attribute and no tag on the movement line.  (A "was:" tag
        # from the before-run's attribution was tried and reverted:
        # coarse test-level matches made per-site causal claims the
        # map cannot support -- e.g. site 700 of ITC 199235 reading
        # "was: [PR 129579]" when that site was never 129579's.)
        with mock.patch.dict("os.environ", self._env()):
            code, out, err = run_cli("--config", str(self.config),
                                     "diff", str(self.run1),
                                     str(self.run2))
        self.assertEqual(code, 0, err)
        moved = [l for l in out.splitlines() if "miss-silent" in l]
        self.assertTrue(moved)
        self.assertNotIn(f"[PR {self.CAUSE_ID}]",
                         "\n".join(moved))

    def test_diff_html_has_cause_column(self):
        with mock.patch.dict("os.environ", self._env()):
            code, out, err = run_cli("--config", str(self.config),
                                     "diff", "--format", "html",
                                     str(self.run2), str(self.run1))
        # A regression-bearing diff exits 1 in every format.
        self.assertEqual(code, 1, err)
        self.assert_valid_html(out)
        self.assertIn("<th>cause</th>", out)
        self.assertIn(
            f'<a href="https://gcc.gnu.org/bugzilla/show_bug.cgi'
            f'?id={self.CAUSE_ID}">[PR {self.CAUSE_ID}]</a>', out)


    def test_diff_json_carries_delta_causes(self):
        with mock.patch.dict("os.environ", self._env()):
            code, out, _ = run_cli("--config", str(self.config),
                                   "diff", "--json", str(self.run2),
                                   str(self.run1))
        self.assertEqual(code, 1)  # regressions: nonzero by design
        regressed = json.loads(out)["regressed"]
        miss = [d for d in regressed if "miss-silent" in d["name"]]
        self.assertEqual(miss[0]["causes"], [self.CAUSE_ID])

    def test_diff_without_map_no_caveat(self):
        with mock.patch.dict("os.environ",
                             {"GAB_BUGMAP_FILE": "/tmp/no-such-bugmap"}):
            code, out, err = run_cli("--config", str(self.config),
                                     "diff", str(self.run1),
                                     str(self.run2))
        self.assertEqual(code, 0, err)
        self.assertNotIn("known causes", out)


if __name__ == "__main__":
    unittest.main()
