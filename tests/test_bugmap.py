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


if __name__ == "__main__":
    unittest.main()
