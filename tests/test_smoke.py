# SPDX-License-Identifier: MIT
# Copyright (c) 2026 David Malcolm
# SPDX-FileContributor: Claude Opus 5 (Anthropic), AI assistant
"""The pre-run smoke test of the toolchain.

A misconfigured toolchain -- a missing LD_LIBRARY_PATH, a broken -B
path, a cc that cannot emit SARIF -- would otherwise produce a run of
tens of thousands of compile-error results, with the real diagnostic
buried in one per-test log.  The probe compiles a trivial .c file with
the same invocation shape a real test uses, and aborts the run loudly
before any test starts.

These tests use deliberately broken stub compilers: failure modes that
cannot be provoked on demand with a real GCC.
"""

import contextlib
import io
import json
import shutil
import stat
import tempfile
import unittest
from pathlib import Path

from gab.cli import main
from gab.runner import smoke_probe
from gab.toolchain import Toolchain
from tests.fixtures import make_config, make_synthetic_suite, \
    write_stub_compiler

#: What a toolchain says when its driver runs but cc1 cannot load its
#: shared libraries -- the exact misconfiguration the TODO describes.
LOADER_ERROR = ("cc1: error while loading shared libraries: "
                "libisl.so.15: cannot open shared object file: "
                "No such file or directory")


def run_cli(*argv):
    """Invoke main(), capturing stdout/stderr and the exit code."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = main(list(argv))
        except SystemExit as e:
            code = e.code if isinstance(e.code, int) else 1
    return code, out.getvalue(), err.getvalue()


def write_script(directory: Path, name: str, body: str) -> Path:
    """An executable script, for stub compilers with fixed behaviour."""
    path = Path(directory) / name
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


class SmokeTestCase(unittest.TestCase):
    """Base: a temp dir with a synthetic suite and a stub compiler."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="gab-smoke-test-"))
        cls.suite_root = make_synthetic_suite(cls.tmp / "suite")
        cls.compiler = write_stub_compiler(cls.tmp)
        cls.config = make_config(cls.tmp, cls.suite_root, cls.compiler)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def broken_config(self, cc_path: Path) -> Path:
        """A config whose toolchain points at the given (broken) cc."""
        cfg = json.loads(self.config.read_text())
        cfg["toolchains"]["stub"]["cc"] = str(cc_path)
        path = self.tmp / f"config-{cc_path.name}.json"
        path.write_text(json.dumps(cfg))
        return path


class TestProbeUnit(SmokeTestCase):
    """smoke_probe() directly, without going through the CLI."""

    def test_healthy_stub_passes(self):
        tc = Toolchain("stub", [str(self.compiler)])
        self.assertIsNone(smoke_probe(tc))

    def test_probe_is_cheap_on_a_healthy_toolchain(self):
        import time
        tc = Toolchain("stub", [str(self.compiler)])
        t0 = time.monotonic()
        self.assertIsNone(smoke_probe(tc))
        self.assertLess(time.monotonic() - t0, 5.0)

    def test_loader_style_error_is_reported(self):
        cc = write_script(self.tmp, "broken-loader.sh",
                          "#!/bin/sh\necho '%s' >&2\nexit 1\n" % LOADER_ERROR)
        failure = smoke_probe(Toolchain("broken", [str(cc)]))
        self.assertIsNotNone(failure)
        self.assertEqual(failure["summary"], "exited with status 1")
        self.assertIn(LOADER_ERROR, failure["stderr"])
        # The exact command line is quoted, for reproducing by hand.
        self.assertIn(str(cc), failure["argv"])
        self.assertTrue(failure["argv"][0].endswith("broken-loader.sh"))

    def test_missing_sarif_is_reported(self):
        # A cc that exits 0 without writing the requested SARIF file:
        # a "silent zero findings" misconfiguration.  With output-mode
        # resolution, such a compiler fails one step earlier: none of
        # the three plumbings can be verified, and the message names
        # the config escape hatch.
        cc = write_script(self.tmp, "no-sarif.sh", "#!/bin/sh\nexit 0\n")
        failure = smoke_probe(Toolchain("silent", [str(cc)]))
        self.assertIsNotNone(failure)
        self.assertIn("supports none of the diagnostics output modes",
                      failure["summary"])

    def test_truncated_sarif_is_reported(self):
        # A cc that writes a truncated SARIF: resolution cannot verify
        # any mode, so the failure is reported at probe time with the
        # mode message.  (A compiler that resolves a mode and then
        # truncates mid-run is bad-sarif per command; see
        # test_old_formats.)
        cc = write_script(
            self.tmp, "bad-sarif.sh",
            "#!/bin/sh\n"
            "for a in \"$@\"; do\n"
            "  case \"$a\" in *sarif:file=*) out=${a##*sarif:file=} ;; esac\n"
            "done\n"
            "echo '{\"runs\": [{\"resu' > \"$out\"\n"
            "exit 0\n")
        failure = smoke_probe(Toolchain("truncated", [str(cc)]))
        self.assertIsNotNone(failure)
        self.assertIn("supports none of the diagnostics output modes",
                      failure["summary"])

    def test_unexecutable_cc_is_reported(self):
        cc = write_script(self.tmp, "not-exec.sh", "#!/bin/sh\nexit 0\n")
        cc.chmod(cc.stat().st_mode & ~stat.S_IXUSR)
        failure = smoke_probe(Toolchain("noexec", [str(cc)]))
        self.assertIsNotNone(failure)
        self.assertIn("could not execute", failure["summary"])

    def test_probe_runs_with_the_runners_own_arguments(self):
        # The probe must go through the same flags as a real test,
        # including -fanalyzer, so a toolchain that breaks under the
        # real invocation shape breaks the probe too.
        tc = Toolchain("stub", [str(self.compiler)])
        self.assertIsNone(smoke_probe(tc, analyzer_args=("-fanalyzer",),
                                      extra_args=("-Wno-unknown-pragmas",),
                                      memory_limit_mb=1024))


class TestProbeInRun(SmokeTestCase):
    """`gab run` end to end: abort loudly, or proceed normally."""

    def test_healthy_run_proceeds(self):
        out_dir = self.tmp / "smoke-ok"
        code, out, err = run_cli("--config", str(self.config),
                                 "run", "-t", "stub", "-s", "synthetic",
                                 "-o", str(out_dir), "--force", "-q")
        self.assertEqual(code, 0)
        records = (out_dir / "results.jsonl").read_text().splitlines()
        self.assertEqual(len(records), 8)

    def test_broken_toolchain_aborts_before_running_tests(self):
        cc = write_script(self.tmp, "run-broken-loader.sh",
                          "#!/bin/sh\necho '%s' >&2\nexit 1\n" % LOADER_ERROR)
        cfg = self.broken_config(cc)
        out_dir = self.tmp / "smoke-abort"
        code, out, err = run_cli("--config", str(cfg),
                                 "run", "-t", "stub", "-s", "synthetic",
                                 "-o", str(out_dir), "--force", "-q")
        # Loud, and nonzero: a misconfiguration, not a scored outcome.
        self.assertEqual(code, 2)
        self.assertIn("TOOLCHAIN MISCONFIGURED", err)
        self.assertIn("no tests were run", err)
        # The actual diagnostic is quoted, not buried in a log.
        self.assertIn(LOADER_ERROR, err)
        # The exact command line is quoted.
        self.assertIn(str(cc), err)
        # And the likely cause is suggested.
        self.assertIn("LD_LIBRARY_PATH", err)
        # Nothing was written: no results, no manifest, no logs.
        self.assertFalse((out_dir / "results.jsonl").exists())
        self.assertFalse((out_dir / "run.json").exists())
        self.assertFalse(list(out_dir.glob("logs/*")))

    def test_broken_toolchain_keeps_json_stdout_pure(self):
        cc = write_script(self.tmp, "run-broken-json.sh",
                          "#!/bin/sh\necho '%s' >&2\nexit 1\n" % LOADER_ERROR)
        cfg = self.broken_config(cc)
        out_dir = self.tmp / "smoke-abort-json"
        code, out, err = run_cli("--config", str(cfg),
                                 "run", "-t", "stub", "-s", "synthetic",
                                 "-o", str(out_dir), "--force", "--json")
        self.assertEqual(code, 2)
        # No partial JSON was emitted: stdout is untouched.
        self.assertEqual(out, "")
        self.assertIn("TOOLCHAIN MISCONFIGURED", err)

    def test_missing_sarif_toolchain_aborts(self):
        cc = write_script(self.tmp, "run-no-sarif.sh", "#!/bin/sh\nexit 0\n")
        cfg = self.broken_config(cc)
        out_dir = self.tmp / "smoke-abort-sarif"
        code, out, err = run_cli("--config", str(cfg),
                                 "run", "-t", "stub", "-s", "synthetic",
                                 "-o", str(out_dir), "--force", "-q")
        self.assertEqual(code, 2)
        self.assertIn("TOOLCHAIN MISCONFIGURED", err)
        self.assertIn("supports none of the diagnostics output modes",
                      err)
        self.assertFalse((out_dir / "results.jsonl").exists())

    def test_unexecutable_cc_aborts(self):
        cc = write_script(self.tmp, "run-not-exec.sh", "#!/bin/sh\nexit 0\n")
        cc.chmod(cc.stat().st_mode & ~stat.S_IXUSR)
        cfg = self.broken_config(cc)
        out_dir = self.tmp / "smoke-abort-noexec"
        code, out, err = run_cli("--config", str(cfg),
                                 "run", "-t", "stub", "-s", "synthetic",
                                 "-o", str(out_dir), "--force", "-q")
        # The run path applies the memory-limit wrapper, so the shell
        # reports the refusal: exit 126, "Permission denied" on stderr.
        self.assertEqual(code, 2)
        self.assertIn("TOOLCHAIN MISCONFIGURED", err)
        self.assertIn("Permission denied", err)
        self.assertFalse((out_dir / "results.jsonl").exists())

    def test_group_run_aborts_before_the_first_suite(self):
        cc = write_script(self.tmp, "grp-broken.sh",
                          "#!/bin/sh\necho '%s' >&2\nexit 1\n" % LOADER_ERROR)
        cfg = json.loads(self.config.read_text())
        cfg["toolchains"]["stub"]["cc"] = str(cc)
        cfg["suites"]["synthetic2"] = {"path": str(self.suite_root),
                                       "adapter": "synthetic"}
        path = self.tmp / "config-group-broken.json"
        path.write_text(json.dumps(cfg))
        out_dir = self.tmp / "smoke-abort-group"
        code, out, err = run_cli("--config", str(path),
                                 "run", "-t", "stub", "-s", "all",
                                 "-o", str(out_dir), "--force", "-q")
        self.assertEqual(code, 2)
        self.assertIn("TOOLCHAIN MISCONFIGURED", err)
        # Neither the group manifest nor any member's results exist.
        self.assertFalse((out_dir / "run.json").exists())
        self.assertFalse((out_dir / "synthetic" / "results.jsonl").exists())


if __name__ == "__main__":
    unittest.main()


class TestToolchainsProbe(SmokeTestCase):
    """`gab toolchains` runs the same probe a run would, so a broken
    toolchain is visible without starting one."""

    def test_healthy_toolchain_smokes_ok(self):
        code, out, _ = run_cli("--config", str(self.config), "toolchains")
        self.assertEqual(code, 0)
        self.assertIn("smoke: ok", out)

    def test_broken_toolchain_fails_loudly(self):
        cc = write_script(self.tmp, "tc-broken-loader.sh",
                          "#!/bin/sh\necho '%s' >&2\nexit 1\n" % LOADER_ERROR)
        cfg = self.broken_config(cc)
        code, out, _ = run_cli("--config", str(cfg), "toolchains")
        self.assertEqual(code, 1)
        self.assertIn("smoke: FAILED", out)
        self.assertIn("exited with status 1", out)
        # The actual diagnostic is quoted, not buried in a log.
        self.assertIn(LOADER_ERROR, out)
        self.assertIn("would abort before testing anything", out)

    def test_json_carries_the_smoke_result(self):
        code, out, _ = run_cli("--config", str(self.config),
                               "toolchains", "--json")
        self.assertEqual(code, 0)
        smoke = json.loads(out)["toolchains"]["stub"]["smoke"]
        self.assertEqual(smoke, {"ok": True})

    def test_json_broken_toolchain_reports_the_failure(self):
        cc = write_script(self.tmp, "tc-broken-json.sh",
                          "#!/bin/sh\nexit 3\n")
        cfg = self.broken_config(cc)
        code, out, _ = run_cli("--config", str(cfg), "toolchains", "--json")
        self.assertEqual(code, 1)
        smoke = json.loads(out)["toolchains"]["stub"]["smoke"]
        self.assertFalse(smoke["ok"])
        self.assertIn("exited with status 3", smoke["failure"]["summary"])
