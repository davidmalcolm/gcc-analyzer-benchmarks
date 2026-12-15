# SPDX-License-Identifier: MIT
# Copyright (c) 2026 David Malcolm
# SPDX-FileContributor: Claude Opus 5 (Anthropic), AI assistant
"""Historical -fanalyzer output formats: GCC 10 through 14.

GCC's machine-readable diagnostics plumbing changed shape repeatedly:

  GCC 15+   -fdiagnostics-add-output=sarif:file=... (SARIF file + text)
  GCC 13-14 -fdiagnostics-format=sarif-stderr (SARIF replaces stderr text)
  GCC 10-12 -fdiagnostics-format=json (GCC's old JSON array on stderr)

These tests cover the output-mode probe, both stderr-based modes end to
end through the stub compiler, and the old-JSON parser.  No real GCC is
needed: the stub emulates each era's plumbing, and the shapes it emits
were checked against real gcc 13.2.0, 12.3.0 and 10.5.0 in containers
(the GCC_10_LEAK and GCC_12_LEAK documents below are trimmed copies of
that real output).
"""

import json
import shutil
import tempfile
import unittest
from pathlib import Path

from gab import sarif, toolchain
from gab.toolchain import (MODE_JSON_STDERR, MODE_SARIF_FILE,
                           MODE_SARIF_STDERR)
from tests.fixtures import make_synthetic_suite, write_stub_compiler
from tests.test_cli import run_cli


class OldFormatsTestCase(unittest.TestCase):
    """Base: a temp dir, a synthetic suite, and stub compilers per era."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="gab-old-"))
        cls.suite_root = make_synthetic_suite(cls.tmp / "suite")
        cls.compiler = write_stub_compiler(cls.tmp)
        cfg = {
            "toolchains": {
                # GCC 15+ shape.
                "stub": {"cc": str(cls.compiler)},
                # GCC 13-14 shape: only -fdiagnostics-format=sarif-stderr.
                "stub13": {"cc": str(cls.compiler),
                           "env": {"GAB_STUB_MODES": "sarif-stderr"}},
                # GCC 10-12 shape: only -fdiagnostics-format=json.
                "stub10": {"cc": str(cls.compiler),
                           "env": {"GAB_STUB_MODES": "json-stderr"}},
            },
            "suites": {"synthetic": {"path": str(cls.suite_root)}},
            "runs_dir": str(cls.tmp / "runs"),
        }
        cls.config = cls.tmp / "config.json"
        cls.config.write_text(json.dumps(cfg))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def gab(self, *argv):
        return run_cli("--config", str(self.config), *argv)

    def run_stub(self, toolchain_name, out_name, *extra):
        out = self.tmp / out_name
        code, stdout, stderr = self.gab(
            "run", "-t", toolchain_name, "-s", "synthetic",
            "-o", str(out), "--force", "-q", *extra)
        return code, stdout, stderr, out

    def records(self, out_dir):
        return {json.loads(line)["name"]: json.loads(line) for line in
                (out_dir / "results.jsonl").read_text().splitlines() if line}


class TestOutputModeProbe(OldFormatsTestCase):
    """Which plumbing a compiler speaks, discovered by asking it."""

    def tc_for(self, modes=None):
        env = {"GAB_STUB_MODES": modes} if modes is not None else {}
        return toolchain.Toolchain("t", [str(self.compiler)],
                                   env_overrides=env)

    def test_newest_plumbing_wins_by_default(self):
        self.assertEqual(self.tc_for().resolve_output_mode(),
                         MODE_SARIF_FILE)

    def test_sarif_on_stderr_when_add_output_is_absent(self):
        self.assertEqual(self.tc_for("sarif-stderr").resolve_output_mode(),
                         MODE_SARIF_STDERR)

    def test_old_json_when_there_is_no_sarif_at_all(self):
        self.assertEqual(self.tc_for("json-stderr").resolve_output_mode(),
                         MODE_JSON_STDERR)

    def test_compiler_with_no_plumbing_is_an_error(self):
        with self.assertRaises(ValueError):
            self.tc_for("").resolve_output_mode()

    def test_probe_is_cached_per_toolchain(self):
        """One trivial compile, once -- not per test, not per command."""
        tc = self.tc_for()
        calls = []
        real = toolchain.Toolchain._probe_compile
        tc._probe_compile = lambda flags: (calls.append(flags),
                                           real(tc, flags))[1]
        for _ in range(3):
            tc.resolve_output_mode()
        self.assertEqual(len(calls), 1)

    def test_config_override_is_trusted_without_probing(self):
        """For odd builds an explicit output_mode skips the probe -- even
        where the probe would have picked differently."""
        tc = toolchain.Toolchain.from_config(
            "t", {"cc": str(self.compiler),
                  "output_mode": MODE_SARIF_STDERR})
        self.assertEqual(tc.resolve_output_mode(), MODE_SARIF_STDERR)

    def test_unknown_mode_name_is_rejected_at_config_load(self):
        with self.assertRaises(ValueError):
            toolchain.Toolchain.from_config(
                "t", {"cc": str(self.compiler),
                      "output_mode": "carrier-pigeon"})

    def test_unusable_toolchain_fails_loudly_per_command(self):
        """A compiler speaking none of the plumbings must not silently
        score as zero findings: the run aborts before any test, with
        the reason, quoting the compiler's own option diagnostics.
        (Mid-run bad-sarif remains per command, for a compiler that
        resolves a mode but produces unparseable output on a real
        test -- see the truncated-document tests.)"""
        cfg = json.loads(self.config.read_text())
        cfg["toolchains"]["stub-none"] = {
            "cc": str(self.compiler), "env": {"GAB_STUB_MODES": ""}}
        path = self.tmp / "config-none.json"
        path.write_text(json.dumps(cfg))
        out = self.tmp / "run-none"
        code, _out, err = run_cli(
            "--config", str(path), "run", "-t", "stub-none", "-s",
            "synthetic", "-o", str(out), "--force", "-q")
        self.assertEqual(code, 2)
        self.assertIn("TOOLCHAIN MISCONFIGURED", err)
        self.assertIn("supports none of the diagnostics output modes",
                      err)
        self.assertFalse((out / "results.jsonl").exists())


class TestSarifStderrMode(OldFormatsTestCase):
    """GCC 13-14: the SARIF document itself arrives on stderr."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.run_dir = cls.tmp / "run-sarif-stderr"
        run_cli("--config", str(cls.config), "run", "-t", "stub13",
                "-s", "synthetic", "-o", str(cls.run_dir), "--force", "-q")

    def test_findings_survive_the_detour_through_stderr(self):
        recs = self.records(self.run_dir)
        self.assertEqual(recs["hit-exact"]["n_analyzer_findings"], 1)
        f = recs["hit-exact"]["findings"][0]
        self.assertEqual(f["rule"], "-Wanalyzer-malloc-leak")
        self.assertEqual(f["line"], 5)
        self.assertEqual(f["cwes"], [401])

    def test_event_paths_survive(self):
        recs = self.records(self.run_dir)
        f = recs["hit-via-path"]["findings"][0]
        self.assertEqual(f["line"], 9)
        self.assertIn(4, f["path_lines"])

    def test_stderr_is_promoted_to_the_sarif_path(self):
        p = self.run_dir / "sarif" / "hit-exact.sarif"
        self.assertTrue(p.is_file())
        doc = json.loads(p.read_text(encoding="utf-8"))
        self.assertIn("runs", doc)

    def test_clean_compiles_leave_no_duplicate_log(self):
        """The log was the machine-readable output, now kept under
        sarif/; a byte-identical copy in logs/ would be noise."""
        recs = self.records(self.run_dir)
        for name, rec in recs.items():
            if rec["status"] == "ok":
                self.assertIsNone(rec["commands"][0]["log"], name)
        logs = self.run_dir / "logs"
        self.assertEqual(list(logs.iterdir()) if logs.is_dir() else [],
                         [])

    def test_scoring_is_unchanged_from_the_sarif_file_mode(self):
        code, out, _ = self.gab("score", str(self.run_dir), "--json")
        self.assertEqual(code, 0)
        o = json.loads(out)["overall"]
        self.assertEqual((o["TP"], o["FP"], o["FN"], o["TN"]), (3, 1, 2, 2))

    def test_invocation_data_still_parsed(self):
        rec = self.records(self.run_dir)["hit-exact"]
        self.assertTrue(rec["invocation"].get("execution_successful"))

    def test_manifest_records_the_mode(self):
        m = json.loads((self.run_dir / "run.json").read_text())
        self.assertEqual(m["output_mode"], MODE_SARIF_STDERR)


class TestSarifStderrFailureModes(OldFormatsTestCase):
    """A GCC 13-shaped compiler misbehaving, which must never be missed."""

    def _run_one(self, marker, name):
        src = self.suite_root / "src" / f"{name}.c"
        src.write_text(f"/* {marker} */\n"
                       f"int main(void) {{ return 0; }}\n")
        truth = json.loads((self.suite_root / "truth.json").read_text())
        truth["tests"].append({"name": name, "vulnerable": True,
                               "category": "leak", "cwe": 401,
                               "lines": [1]})
        (self.suite_root / "truth.json").write_text(json.dumps(truth))
        out_dir = self.tmp / f"s13-{name}"
        try:
            code, out, err = self.gab(
                "run", "-t", "stub13", "-s", "synthetic", "-o", str(out_dir),
                "--force", "-q", "--filter", name)
            rec = json.loads(
                (out_dir / "results.jsonl").read_text().splitlines()[0])
            return code, out, err, rec, out_dir
        finally:
            src.unlink(missing_ok=True)
            truth["tests"] = [t for t in truth["tests"]
                              if t["name"] != name]
            (self.suite_root / "truth.json").write_text(json.dumps(truth))

    def test_ice_is_detected_and_the_log_is_kept(self):
        """A crash writes a truncated document plus the ICE report to
        stderr; that must land in the ice status, with the log kept as
        evidence, never a hang or silent loss."""
        code, out, err, rec, out_dir = self._run_one("GAB_ICE", "crash13")
        self.assertEqual(rec["status"], "ice")
        self.assertEqual(code, 1)
        self.assertIn("COMPILER FAILURE", err)
        cmd = rec["commands"][0]
        self.assertIsNotNone(cmd["log"])
        log_text = (out_dir / cmd["log"]).read_text(encoding="utf-8")
        self.assertIn("internal compiler error", log_text)

    def test_truncated_document_is_bad_sarif_not_zero_findings(self):
        _, _, _, rec, _ = self._run_one("GAB_BAD_SARIF", "truncated13")
        self.assertEqual(rec["status"], "bad-sarif")

    def test_no_output_at_all_is_bad_sarif(self):
        _, _, _, rec, _ = self._run_one("GAB_NO_SARIF", "silent13")
        self.assertEqual(rec["status"], "bad-sarif")

    def test_compile_error_is_not_an_ice(self):
        """The error itself arrives as machine-readable output; the
        status must come from the exit code, not the stderr text."""
        code, _, _, rec, _ = self._run_one("GAB_COMPILE_ERROR", "broken13")
        self.assertEqual(rec["status"], "compile-error")


class TestJsonStderrMode(OldFormatsTestCase):
    """GCC 10-12: the old -fdiagnostics-format=json array on stderr."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.run_dir = cls.tmp / "run-json-stderr"
        run_cli("--config", str(cls.config), "run", "-t", "stub10",
                "-s", "synthetic", "-o", str(cls.run_dir), "--force", "-q")

    def test_findings_carry_rule_line_and_cwe(self):
        recs = self.records(self.run_dir)
        f = recs["hit-exact"]["findings"][0]
        self.assertEqual(f["rule"], "-Wanalyzer-malloc-leak")
        self.assertTrue(f["analyzer"])
        self.assertEqual(f["line"], 5)
        self.assertEqual(f["column"], 3)
        self.assertTrue(f["uri"].endswith("hit-exact.c"))
        self.assertEqual(f["message"], "synthetic -Wanalyzer-malloc-leak")
        # The old format hides the CWE in "metadata", not taxa.
        self.assertEqual(f["cwes"], [401])
        # But it has no analogue of the pending-diagnostic kind.
        self.assertIsNone(f["kind"])

    def test_the_path_array_feeds_path_lines(self):
        recs = self.records(self.run_dir)
        f = recs["hit-via-path"]["findings"][0]
        self.assertEqual(f["line"], 9)
        self.assertEqual(f["path_lines"], [4, 9])

    def test_meta_diagnostics_still_do_not_count(self):
        recs = self.records(self.run_dir)
        rec = recs["clean-too-complex"]
        self.assertTrue(rec["too_complex"])
        self.assertEqual(rec["n_analyzer_findings"], 0)

    def test_clean_compiles_leave_no_duplicate_log(self):
        recs = self.records(self.run_dir)
        for name, rec in recs.items():
            if rec["status"] == "ok":
                self.assertIsNone(rec["commands"][0]["log"], name)

    def test_scoring_still_matches_on_position(self):
        """Expectations with locations ignore CWE identity, so scoring is
        unchanged even though the old format reports CWEs differently."""
        code, out, _ = self.gab("score", str(self.run_dir), "--json")
        self.assertEqual(code, 0)
        o = json.loads(out)["overall"]
        self.assertEqual((o["TP"], o["FP"], o["FN"], o["TN"]), (3, 1, 2, 2))

    def test_manifest_records_the_mode(self):
        m = json.loads((self.run_dir / "run.json").read_text())
        self.assertEqual(m["output_mode"], MODE_JSON_STDERR)


class TestJsonStderrFailureModes(OldFormatsTestCase):
    """The same crash handling, through the GCC 10-shaped stub."""

    def _run_one(self, marker, name):
        src = self.suite_root / "src" / f"{name}.c"
        src.write_text(f"/* {marker} */\n"
                       f"int main(void) {{ return 0; }}\n")
        truth = json.loads((self.suite_root / "truth.json").read_text())
        truth["tests"].append({"name": name, "vulnerable": True,
                               "category": "leak", "cwe": 401,
                               "lines": [1]})
        (self.suite_root / "truth.json").write_text(json.dumps(truth))
        out_dir = self.tmp / f"s10-{name}"
        try:
            code, out, err = self.gab(
                "run", "-t", "stub10", "-s", "synthetic", "-o", str(out_dir),
                "--force", "-q", "--filter", name)
            rec = json.loads(
                (out_dir / "results.jsonl").read_text().splitlines()[0])
            return code, out, err, rec, out_dir
        finally:
            src.unlink(missing_ok=True)
            truth["tests"] = [t for t in truth["tests"]
                              if t["name"] != name]
            (self.suite_root / "truth.json").write_text(json.dumps(truth))

    def test_ice_is_detected_and_the_log_is_kept(self):
        code, _, err, rec, out_dir = self._run_one("GAB_ICE", "crash10")
        self.assertEqual(rec["status"], "ice")
        self.assertEqual(code, 1)
        cmd = rec["commands"][0]
        self.assertIsNotNone(cmd["log"])
        self.assertIn("internal compiler error",
                      (out_dir / cmd["log"]).read_text(encoding="utf-8"))

    def test_truncated_document_is_bad_sarif_not_zero_findings(self):
        _, _, _, rec, _ = self._run_one("GAB_BAD_SARIF", "truncated10")
        self.assertEqual(rec["status"], "bad-sarif")

    def test_compile_error_is_not_an_ice(self):
        _, _, _, rec, _ = self._run_one("GAB_COMPILE_ERROR", "broken10")
        self.assertEqual(rec["status"], "compile-error")


class TestDiffAcrossModes(OldFormatsTestCase):
    """score and diff consume run directories; the mode must not show
    through into them."""

    def test_diff_between_two_stderr_modes(self):
        _, _, _, a = self.run_stub("stub13", "diff-a")
        _, _, _, b = self.run_stub("stub10", "diff-b")
        code, out, err = self.gab("diff", str(a), str(b), "--force")
        self.assertEqual(code, 0)
        self.assertIn("no regressions", out)

    def test_diff_sarif_file_mode_against_sarif_stderr_mode(self):
        _, _, _, a = self.run_stub("stub", "diff-c")
        _, _, _, b = self.run_stub("stub13", "diff-d")
        code, out, _ = self.gab("diff", str(a), str(b), "--force")
        self.assertEqual(code, 0)
        self.assertIn("no regressions", out)


# -- the old-JSON parser --------------------------------------------------

#: Real `gcc -fanalyzer -fdiagnostics-format=json` output from GCC
#: 10.5.0 for a malloc leak (whitespace-crunched): the event path is the
#: "path" array, the CWE hides in "metadata", and "children" is empty
#: for analyzer diagnostics.
GCC_10_LEAK = [
    {
        "kind": "warning",
        "locations": [
            {
                "caret": {
                    "line": 6,
                    "file": "/work/leak.c",
                    "column": 8,
                }
            }
        ],
        "path": [
            {
                "location": {"line": 5, "file": "/work/leak.c",
                             "column": 15},
                "description": "allocated here",
                "depth": 1,
                "function": "f",
            },
            {
                "location": {"line": 6, "file": "/work/leak.c",
                             "column": 8},
                "description": "assuming 'p' is non-NULL",
                "depth": 1,
                "function": "f",
            },
            {
                "description": "...to here",
                "depth": 1,
                "function": "f",
            },
            {
                "location": {"line": 6, "file": "/work/leak.c",
                             "column": 8},
                "description": "'p' leaks here; was allocated at (1)",
                "depth": 1,
                "function": "f",
            },
        ],
        "option": "-Wanalyzer-malloc-leak",
        "children": [],
        "option_url": "https://gcc.gnu.org/onlinedocs/gcc/"
                      "Static-Analyzer-Options.html#index-Wanalyzer-malloc-leak",
        "message": "leak of 'p'",
        "metadata": {"cwe": 401},
    }
]

#: The same diagnostic from GCC 12.3.0, which adds byte-column /
#: display-column fields the parser must not trip over.
GCC_12_LEAK = [
    {
        "kind": "warning",
        "locations": [
            {
                "caret": {
                    "byte-column": 8,
                    "display-column": 8,
                    "line": 6,
                    "file": "/work/leak.c",
                    "column": 8,
                }
            }
        ],
        "path": [
            {
                "location": {"byte-column": 15, "display-column": 15,
                             "line": 5, "file": "/work/leak.c",
                             "column": 15},
                "description": "allocated here",
                "depth": 1,
                "function": "f",
            },
        ],
        "column-origin": 1,
        "option": "-Wanalyzer-malloc-leak",
        "escape-source": False,
        "children": [],
        "message": "leak of 'p'",
        "metadata": {"cwe": 401},
    }
]


class TestParseFindingsJson(unittest.TestCase):
    def write(self, doc):
        p = Path(tempfile.mkdtemp()) / "x.json"
        p.write_text(json.dumps(doc) if not isinstance(doc, str) else doc,
                     encoding="utf-8")
        return p

    def test_gcc10_shaped_diagnostic(self):
        [f] = sarif.parse_findings_json(self.write(GCC_10_LEAK))
        self.assertEqual(f["rule"], "-Wanalyzer-malloc-leak")
        self.assertTrue(f["analyzer"])
        self.assertFalse(f["meta"])
        self.assertEqual(f["level"], "warning")
        self.assertEqual(f["line"], 6)
        self.assertEqual(f["column"], 8)
        self.assertEqual(f["uri"], "/work/leak.c")
        self.assertEqual(f["cwes"], [401])
        self.assertEqual(f["message"], "leak of 'p'")
        # Events without a location ("...to here") are skipped; the
        # allocation at line 5 survives into the path.
        self.assertEqual(f["path_lines"], [5, 6])
        # The old format has no pending-diagnostic kind property.
        self.assertIsNone(f["kind"])

    def test_gcc12_extra_columns_do_not_trip_the_parser(self):
        [f] = sarif.parse_findings_json(self.write(GCC_12_LEAK))
        self.assertEqual(f["rule"], "-Wanalyzer-malloc-leak")
        self.assertEqual(f["line"], 6)
        self.assertEqual(f["cwes"], [401])
        self.assertEqual(f["path_lines"], [5])

    def test_truncated_document_raises(self):
        """A truncated array means the compiler died partway; that must
        not silently score as zero findings."""
        with self.assertRaises(ValueError):
            sarif.parse_findings_json(self.write('[{"children": [{"re'))

    def test_a_sarif_document_is_rejected(self):
        with self.assertRaises(ValueError):
            sarif.parse_findings_json(self.write({"runs": []}))

    def test_non_option_diagnostics_are_not_analyzer_findings(self):
        doc = [{"kind": "error", "message": "syntax error",
                "locations": [{"caret": {"file": "t.c", "line": 3,
                                         "column": 1}}],
                "children": []}]
        [f] = sarif.parse_findings_json(self.write(doc))
        self.assertEqual(f["rule"], "")
        self.assertFalse(f["analyzer"])
        self.assertEqual(f["cwes"], [])

    def test_null_fields_do_not_crash(self):
        doc = [{"kind": "warning", "message": "x", "option": None,
                "locations": [{"caret": None}],
                "children": [{"kind": "note", "locations": [None]}]}]
        [f] = sarif.parse_findings_json(self.write(doc))
        self.assertIsNone(f["line"])
        self.assertIsNone(f["uri"])
        self.assertEqual(f["path_lines"], [])

    def test_empty_document_means_no_findings(self):
        """A clean GCC 10-12 compile emits `[]` -- genuinely empty, which
        is what the probe also verifies."""
        self.assertEqual(sarif.parse_findings_json(self.write([])), [])


if __name__ == "__main__":
    unittest.main()
