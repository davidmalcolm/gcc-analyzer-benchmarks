# SPDX-License-Identifier: MIT
# Copyright (c) 2026 David Malcolm
# SPDX-FileContributor: Claude Opus 5 (Anthropic), AI assistant
"""Tests for the wall-time summary and its two charts."""

import unittest
import xml.etree.ElementTree as ET

from gab import timing
from gab.htmlout import (STYLE, dur, nice_step, render_timing, secs,
                         timeout_cost_chart, timing_histogram)

SVG_NS = "http://www.w3.org/2000/svg"


def recs(*pairs):
    """(wall, status) pairs as run records."""
    return [{"wall_time": w, "status": s} for w, s in pairs]


class TestSummarize(unittest.TestCase):

    def test_empty_input_has_nothing_to_plot(self):
        self.assertIsNone(timing.summarize([]))
        self.assertIsNone(timing.summarize([{"status": "skipped"}]))

    def test_records_without_a_wall_time_are_ignored(self):
        self.assertIsNone(timing.summarize([{"status": "ok"}]))

    def test_buckets_are_powers_of_two(self):
        s = timing.summarize(recs((0.3, "ok"), (0.4, "ok"), (3.0, "ok")))
        self.assertEqual([(b["lo"], b["hi"], b["count"]) for b in s["bins"]],
                         [(0.25, 0.5, 2), (2.0, 4.0, 1)])

    def test_a_failed_compile_still_counts_as_time_spent(self):
        """It can burn the analyzer's whole budget before failing, so it
        is subject to the timeout like any other test."""
        s = timing.summarize(recs((9.0, "ok"), (9.0, "compile-error"),
                                  (9.0, "ice")))
        self.assertEqual(s["n_completed"], 3)

    def test_timeouts_are_counted_apart_from_the_distribution(self):
        s = timing.summarize(recs((1.0, "ok"), (60.0, "timeout")), 60.0)
        self.assertEqual((s["n_completed"], s["n_timeout"]), (1, 1))
        self.assertEqual(sum(b["count"] for b in s["bins"]), 1)

    def test_skipped_tests_are_not_in_the_distribution(self):
        s = timing.summarize(recs((1.0, "ok"), (0.0, "skipped")))
        self.assertEqual(s["n_completed"], 1)

    def test_curve_prices_each_candidate_timeout(self):
        s = timing.summarize(recs((1.0, "ok"), (50.0, "ok"), (100.0, "ok")),
                             300.0)
        by_t = {c["timeout"]: c for c in s["curve"]}
        self.assertEqual(by_t[30]["newly_lost"], 2)
        self.assertEqual(by_t[60]["newly_lost"], 1)
        self.assertEqual(by_t[120]["newly_lost"], 0)

    def test_already_timed_out_tests_stay_lost_at_every_setting(self):
        s = timing.summarize(recs((1.0, "ok"), (300.0, "timeout")), 300.0)
        self.assertTrue(all(c["total_lost"] >= 1 for c in s["curve"]))

    def test_curve_stops_at_the_timeout_the_run_used(self):
        """A longer setting is unpriceable: we cannot know how long a
        test killed at 60s would have taken."""
        s = timing.summarize(recs((1.0, "ok"), (30.0, "timeout")), 60.0)
        self.assertEqual(max(c["timeout"] for c in s["curve"]), 60)

    def test_shorter_timeouts_never_save_less(self):
        s = timing.summarize(
            recs(*[(float(i), "ok") for i in range(1, 200)]), 300.0)
        saved = [c["cpu_saved"] for c in s["curve"]]
        self.assertEqual(saved, sorted(saved, reverse=True))

    def test_percentiles_are_ordered(self):
        s = timing.summarize(
            recs(*[(float(i), "ok") for i in range(1, 1001)]))
        p = s["percentiles"]
        self.assertLess(p["p50"], p["p90"])
        self.assertLess(p["p90"], p["p99"])
        self.assertLessEqual(p["p99"], s["max"])


class TestFormatting(unittest.TestCase):

    def test_durations_use_three_significant_figures(self):
        """%g's default of six renders a 99th percentile as 26.8999s,
        which invites reading precision that is not there."""
        self.assertEqual(dur(26.8999), "26.9s")
        self.assertEqual(dur(0.0312), "31.2ms")
        self.assertEqual(dur(0.254), "254ms")
        self.assertEqual(dur(90), "1.5m")
        self.assertEqual(dur(10817), "3h")
        self.assertEqual(dur(None), "")

    def test_timeouts_are_always_in_seconds(self):
        """--timeout takes seconds, so an axis reading 1.5m makes the
        reader convert before they can use the number."""
        self.assertEqual(secs(90), "90s")
        self.assertEqual(secs(300), "300s")

    def test_nice_step_gives_round_gridlines(self):
        for top in (274, 8, 1000, 37):
            step = nice_step(top)
            self.assertGreater(step, 0)
            self.assertLessEqual(top / step, 10)


class TestCharts(unittest.TestCase):

    def setUp(self):
        self.summary = timing.summarize(
            recs(*([(0.3, "ok")] * 50 + [(40.0, "ok")] * 5
                   + [(300.0, "timeout")] * 2)), 300.0)

    def parse(self, svg):
        root = ET.fromstring(svg)
        self.assertEqual(root.tag, f"{{{SVG_NS}}}svg",
                         "inline SVG needs its own namespace in XHTML")
        return root

    def test_histogram_is_well_formed_namespaced_svg(self):
        self.parse(timing_histogram(self.summary))

    def test_cost_chart_is_well_formed_namespaced_svg(self):
        self.parse(timeout_cost_chart(self.summary))

    def test_every_bar_carries_a_hover_title(self):
        """The page ships no script, so a native title element is the
        only tooltip available."""
        root = self.parse(timing_histogram(self.summary))
        bars = root.findall(f".//{{{SVG_NS}}}rect")
        self.assertTrue(bars)
        for bar in bars:
            self.assertIsNotNone(bar.find(f"{{{SVG_NS}}}title"))

    def test_the_timed_out_bar_is_marked_as_such(self):
        root = self.parse(timing_histogram(self.summary))
        classes = [r.get("class") for r in root.findall(f".//{{{SVG_NS}}}rect")]
        self.assertIn("bar timeout", classes)

    def test_charts_announce_themselves_to_a_screen_reader(self):
        for svg in (timing_histogram(self.summary),
                    timeout_cost_chart(self.summary)):
            root = self.parse(svg)
            self.assertEqual(root.get("role"), "img")
            self.assertTrue(root.get("aria-label"))

    def test_bar_heights_stay_inside_the_plot(self):
        root = self.parse(timing_histogram(self.summary))
        h = float(root.get("height"))
        for r in root.findall(f".//{{{SVG_NS}}}rect"):
            self.assertGreaterEqual(float(r.get("y")), 0)
            self.assertLessEqual(float(r.get("y")) + float(r.get("height")),
                                 h + 0.5)

    def test_a_single_bucket_still_renders(self):
        s = timing.summarize(recs((1.0, "ok")))
        self.parse(timing_histogram(s))

    def test_cost_chart_is_dropped_when_there_is_nothing_to_choose(self):
        s = timing.summarize(recs((1.0, "ok")), 10.0)
        self.assertEqual(timeout_cost_chart(s), "")

    def test_section_renders_both_charts_and_the_numbers(self):
        out = render_timing(self.summary)
        self.assertEqual(out.count("<svg"), 2)
        self.assertIn("percentile", out)
        self.assertIn("cpu saved", out)

    def test_section_is_empty_without_a_summary(self):
        self.assertEqual(render_timing(None), "")

    def test_chart_colours_are_not_the_verdict_colours(self):
        """Green and red mean improved and regressed everywhere else in
        the report; a distribution must not look like a verdict."""
        self.assertIn("svg.chart .bar { fill: #2b6cb0; }", STYLE)
        self.assertNotIn("svg.chart .bar { fill: #0a7a28", STYLE)

    def test_stylesheet_still_has_no_angle_brackets(self):
        """It is served inside a style element; an XML parser reads a
        bare open-angle as the start of a tag."""
        self.assertNotIn("<", STYLE)


if __name__ == "__main__":
    unittest.main()
