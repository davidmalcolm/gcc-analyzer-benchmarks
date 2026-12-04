# SPDX-License-Identifier: MIT
# Copyright (c) 2026 David Malcolm
# SPDX-FileContributor: Claude Opus 5 (Anthropic), AI assistant
"""Running a suite under a toolchain, and writing a run directory.

Execution notes
---------------

Each test is one compiler invocation.  We spawn it with `os.posix_spawn`
and reap it with `os.wait4`, which hands back that child's own rusage --
peak RSS and user/sys time for this compilation alone.  `subprocess`
cannot do that (`resource.getrusage(RUSAGE_CHILDREN)` is cumulative over
the whole process, which is meaningless once tests run concurrently).

Parallelism is a thread pool: each worker thread spends essentially all
its time blocked in `wait4`, so the GIL is not a factor, and threads
avoid the cost of forking the Python interpreter per test.

Every path handed to the compiler is absolute and output goes to
/dev/null, so no test writes anything into the current directory and
tests cannot collide with each other.

Run directory layout
--------------------

    <run>/run.json          manifest: toolchain identity, suite version, flags
    <run>/results.jsonl     one JSON record per test, ground truth embedded
    <run>/sarif/<name>.sarif
    <run>/logs/<name>.txt   compiler stderr, only when non-empty

Ground truth is embedded in each record deliberately: a run directory is
then self-contained and can be scored, diffed or archived on a machine
that has neither the suite checkout nor the compiler.
"""

from __future__ import annotations

import json
import os
import platform
import re
import signal
import socket
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence

from gab import __version__, model, sarif, scoring

DEFAULT_ANALYZER_ARGS = ("-fanalyzer",)
DEFAULT_TIMEOUT = 300.0

#: Signals that mean the compiler crashed rather than merely failed.
CRASH_SIGNALS = frozenset({signal.SIGSEGV, signal.SIGABRT, signal.SIGILL,
                           signal.SIGBUS, signal.SIGFPE})

ICE_MARKERS = (
    "internal compiler error",
    "in gcc_unreachable",
    "Please submit a full bug report",
)


def _decode_ice(status_text: str, sig: Optional[int], timed_out: bool) -> bool:
    if timed_out:
        return False
    if sig is not None and sig in CRASH_SIGNALS:
        return True
    low = status_text.lower()
    return any(m.lower() in low for m in ICE_MARKERS)


def _spawn_and_wait(argv: Sequence[str], env: Dict[str, str],
                    log_path: Path, timeout: float):
    """Run argv, redirecting stdout+stderr to log_path.

    Returns (exit_code, sig, timed_out, wall, user, sys, maxrss_kb).
    """
    file_actions = [
        (os.POSIX_SPAWN_OPEN, 0, os.devnull, os.O_RDONLY, 0o666),
        (os.POSIX_SPAWN_OPEN, 1, str(log_path),
         os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644),
        (os.POSIX_SPAWN_DUP2, 1, 2),
    ]
    t0 = time.monotonic()
    pid = os.posix_spawn(argv[0], list(argv), env, file_actions=file_actions)

    timed_out = threading.Event()
    reaped = threading.Event()

    def _kill():
        # Guard against racing the normal exit: if wait4 has already
        # returned, the pid may have been recycled by another process.
        if reaped.is_set():
            return
        timed_out.set()
        try:
            os.kill(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass

    timer = threading.Timer(timeout, _kill)
    timer.start()
    try:
        _, status, ru = os.wait4(pid, 0)
    finally:
        reaped.set()
        timer.cancel()
    wall = time.monotonic() - t0

    if os.WIFSIGNALED(status):
        sig, code = os.WTERMSIG(status), None
    else:
        sig, code = None, os.WEXITSTATUS(status)

    return (code, sig, timed_out.is_set(), wall,
            ru.ru_utime, ru.ru_stime, int(ru.ru_maxrss))


def _tally(values) -> Dict[str, int]:
    out: Dict[str, int] = {}
    for v in values:
        out[v] = out.get(v, 0) + 1
    return dict(sorted(out.items()))


def load_run(run_dir: Path) -> tuple:
    """Read a run directory back as (manifest, [record dicts])."""
    run_dir = Path(run_dir)
    manifest_path = run_dir / "run.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"{run_dir} is not a run directory "
                                f"(no run.json)")
    with open(manifest_path, encoding="utf-8") as f:
        manifest = json.load(f)
    if manifest.get("kind") == "group":
        raise IsADirectoryError(
            f"{run_dir} is a multi-suite run; its suites are "
            f"{', '.join(s['suite'] for s in manifest.get('members', []))}"
        )
    records = []
    with open(run_dir / "results.jsonl", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                records.append(json.loads(line))
    return manifest, records


def is_group(path: Path) -> bool:
    """True if this directory holds several suites rather than one run."""
    manifest = Path(path) / "run.json"
    if not manifest.is_file():
        return False
    try:
        with open(manifest, encoding="utf-8") as f:
            return json.load(f).get("kind") == "group"
    except (OSError, json.JSONDecodeError):
        return False


def load_group(path: Path) -> tuple:
    """Read a group directory as (manifest, [(suite_name, run_dir)]).

    Members are returned in the manifest's order, and a member whose
    directory has gone missing is dropped rather than raising -- a
    partially-copied group should still report on what it does have.
    """
    path = Path(path)
    with open(path / "run.json", encoding="utf-8") as f:
        manifest = json.load(f)
    members = []
    for entry in manifest.get("members", []):
        child = path / entry["dir"]
        if (child / "run.json").is_file():
            members.append((entry["suite"], child))
    return manifest, members


def write_group_manifest(out_dir: Path, members: Sequence[dict],
                         toolchain_identity: dict, started: float,
                         elapsed: float, analyzer_args: Sequence[str],
                         extra_args: Sequence[str], jobs: int) -> None:
    """Write the top-level manifest tying several suite runs together.

    The group carries the toolchain identity once: every member ran
    under the same compiler, which is the whole point of grouping them.
    """
    manifest = {
        "kind": "group",
        "gab_version": __version__,
        "schema": 1,
        "started": started,
        "started_iso": time.strftime("%Y-%m-%dT%H:%M:%S%z",
                                     time.localtime(started)),
        "elapsed_wall": elapsed,
        "jobs": jobs,
        "analyzer_args": list(analyzer_args),
        "extra_args": list(extra_args),
        "toolchain": toolchain_identity,
        "members": list(members),
        "host": {
            "hostname": socket.gethostname(),
            "machine": platform.machine(),
            "system": platform.platform(),
            "cpus": os.cpu_count(),
            "python": sys.version.split()[0],
        },
    }
    with open(Path(out_dir) / "run.json", "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2, sort_keys=True)
        f.write("\n")


# -- the new model: running variants -------------------------------------

@dataclass
class VariantResult:
    """One variant's outcome: the findings of all its commands, pooled."""

    name: str                 # "<test case>" or "<test case>/<variant>"
    test_case: str
    variant: str
    suite: str
    category: Optional[str] = None
    status: str = "ok"
    skip_reason: Optional[str] = None
    expectations: List[dict] = field(default_factory=list)
    commands: List[dict] = field(default_factory=list)
    findings: List[dict] = field(default_factory=list)
    n_analyzer_findings: int = 0
    too_complex: bool = False
    invocation: dict = field(default_factory=dict)
    """SARIF invocation data from the first command, for the common
    one-command case; per-command data stays in `commands`."""
    wall_time: float = 0.0
    user_time: float = 0.0
    sys_time: float = 0.0
    maxrss_kb: int = 0


def probe_requirement(req, toolchain, cache: dict) -> bool:
    """Can this machine satisfy a requirement?

    Probes are evaluated once per toolchain and cached: with 64k
    Juliet cases, checking per test case would dominate the run.
    """
    key = (req["kind"], req["value"])
    if key in cache:
        return cache[key]
    ok = True
    if req["kind"] == "header":
        src = f"#include <{req['value']}>\n"
        with tempfile.NamedTemporaryFile("w", suffix=".c",
                                         delete=False) as f:
            f.write(src)
            path = f.name
        try:
            argv = list(toolchain.argv) + ["-fsyntax-only", path]
            code, _sig, _to, *_ = _spawn_and_wait(
                argv, toolchain.env(), Path(os.devnull), 60.0)
            ok = (code == 0)
        except OSError:
            ok = False
        finally:
            os.unlink(path)
    cache[key] = ok
    return ok


class VariantRunner:
    """Runs test cases in the variant model.

    One record per variant.  A variant's commands are run
    independently -- `-fanalyzer` works a translation unit at a time
    -- and their findings are pooled before matching, because an
    expectation names a file and line, not a command.
    """

    def __init__(self, toolchain, suite, out_dir: Path,
                 analyzer_args: Sequence[str] = DEFAULT_ANALYZER_ARGS,
                 extra_args: Sequence[str] = (), timeout: float = DEFAULT_TIMEOUT,
                 jobs: int = 0, keep_sarif: bool = True,
                 time_report: bool = False, langs: Optional[Sequence[str]] = None):
        self.toolchain = toolchain
        self.suite = suite
        self.out_dir = Path(out_dir)
        self.analyzer_args = list(analyzer_args)
        if time_report:
            self.analyzer_args.append("-ftime-report")
        self.extra_args = list(extra_args)
        self.timeout = timeout
        self.jobs = jobs or (os.cpu_count() or 1)
        self.keep_sarif = keep_sarif
        self.langs = list(langs or [])
        self.sarif_dir = self.out_dir / "sarif"
        self.log_dir = self.out_dir / "logs"
        self._probe_cache: Dict[tuple, bool] = {}

    def _run_command(self, cmd, label: str, env) -> dict:
        sarif_path = self.sarif_dir / f"{label}.sarif"
        log_path = self.log_dir / f"{label}.txt"
        argv = [
            *self.toolchain.argv, *cmd["compile_args"], *self.analyzer_args,
            f"-fdiagnostics-add-output=sarif:file={sarif_path}",
            *self.extra_args, "-c", "-o", os.devnull, *cmd["sources"],
        ]
        out = {"label": label, "argv": argv, "status": "ok",
               "findings": [], "sarif": None, "log": None}
        try:
            code, sig, timed_out, wall, utime, stime, maxrss = \
                _spawn_and_wait(argv, env, log_path, self.timeout)
        except OSError as e:
            out.update(status="spawn-error", error=str(e))
            return out
        out.update(exit_code=code, signal=sig, wall_time=wall,
                   user_time=utime, sys_time=stime, maxrss_kb=maxrss)

        try:
            log_text = log_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            log_text = ""
        if timed_out:
            out["status"] = "timeout"
        elif _decode_ice(log_text, sig, timed_out):
            out["status"] = "ice"
        elif code not in (0, None):
            out["status"] = "compile-error"

        if sarif_path.is_file():
            try:
                out["findings"] = sarif.parse_findings(sarif_path)
            except ValueError as e:
                if out["status"] == "ok":
                    out["status"] = "bad-sarif"
                out["error"] = str(e)
            out["invocation"] = sarif.parse_invocation(sarif_path)
            out["sarif"] = str(sarif_path.relative_to(self.out_dir))
            if not self.keep_sarif:
                sarif_path.unlink(missing_ok=True)
                out["sarif"] = None
        elif out["status"] == "ok":
            out["status"] = "bad-sarif"
            out["error"] = "compiler produced no SARIF file"

        if log_text.strip():
            out["log"] = str(log_path.relative_to(self.out_dir))
        else:
            log_path.unlink(missing_ok=True)
        return out

    def run_variant(self, case, variant, env) -> VariantResult:
        label = case.name if not variant.name else f"{case.name}.{variant.name}"
        res = VariantResult(
            name=label, test_case=case.name, variant=variant.name,
            suite=case.suite, category=case.category,
            expectations=[e.as_dict() for e in variant.expectations])

        reason = variant.skip_reason
        if reason is None:
            for req in variant.requires:
                r = {"kind": req.kind, "value": req.value,
                     "packages": req.packages}
                if not probe_requirement(r, self.toolchain,
                                         self._probe_cache):
                    reason = req.describe()
                    break
        if reason is not None:
            res.status = scoring.SKIPPED
            res.skip_reason = reason
            return res

        for i, cmd in enumerate(variant.commands):
            cmd_label = label if len(variant.commands) == 1 \
                else f"{label}.{i}.{cmd.label()}"
            out = self._run_command(
                {"sources": [str(s) for s in cmd.sources],
                 "compile_args": list(cmd.compile_args)},
                _safe(cmd_label), env)
            res.commands.append(out)
            res.findings.extend(out.get("findings") or [])
            res.wall_time += out.get("wall_time", 0.0)
            res.user_time += out.get("user_time", 0.0)
            res.sys_time += out.get("sys_time", 0.0)
            res.maxrss_kb = max(res.maxrss_kb, out.get("maxrss_kb", 0))

        # The variant's status is the worst of its commands': a single
        # ICE must not be hidden by siblings that compiled cleanly.
        for bad in ("ice", "timeout", "spawn-error", "bad-sarif",
                    "compile-error"):
            if any(c["status"] == bad for c in res.commands):
                res.status = bad
                break
        res.invocation = next((c.get("invocation") for c in res.commands
                               if c.get("invocation")), {})
        real = sarif.real_analyzer_findings(res.findings)
        res.n_analyzer_findings = len(real)
        res.too_complex = any(f.get("meta") for f in res.findings)
        return res

    def run(self, cases, progress=None) -> List[VariantResult]:
        """Run every selected variant of every test case."""
        self.sarif_dir.mkdir(parents=True, exist_ok=True)
        self.log_dir.mkdir(parents=True, exist_ok=True)
        env = self.toolchain.env()

        work = [(c, v) for c in cases
                for v in self.suite.variants(c, self.langs)]
        self._content_hash = model.content_hash(list(cases))
        self._n_cases = len(cases)
        try:
            self._n_in_suite = len(self.suite.test_cases())
        except (OSError, ValueError):
            self._n_in_suite = len(cases)

        results: List[VariantResult] = []
        started = time.time()
        t0 = time.monotonic()
        with ThreadPoolExecutor(max_workers=self.jobs) as pool:
            futures = {pool.submit(self.run_variant, c, v, env): (c, v)
                       for c, v in work}
            for n, fut in enumerate(as_completed(futures), 1):
                res = fut.result()
                results.append(res)
                if progress:
                    progress(n, len(work), res)
        elapsed = time.monotonic() - t0
        results.sort(key=lambda r: r.name)
        self._write(results, started, elapsed)
        return results

    def _write(self, results, started: float, elapsed: float) -> None:
        with open(self.out_dir / "results.jsonl", "w", encoding="utf-8") as f:
            for r in results:
                f.write(json.dumps(asdict(r), sort_keys=True) + "\n")

        manifest = {
            "kind": "run",
            "schema": 2,
            "gab_version": __version__,
            "started": started,
            "started_iso": time.strftime("%Y-%m-%dT%H:%M:%S%z",
                                         time.localtime(started)),
            "elapsed_wall": elapsed,
            "n_test_cases": self._n_cases,
            "n_variants": len(results),
            # Kept so that older tooling and scripts still find a count.
            "n_tests": len(results),
            "n_commands": sum(len(r.commands) for r in results),
            "n_expectations": sum(len(r.expectations) for r in results),
            "jobs": self.jobs,
            "timeout": self.timeout,
            "langs": self.langs,
            "analyzer_args": self.analyzer_args,
            "extra_args": self.extra_args,
            "toolchain": self.toolchain.identity(),
            "suite": {
                "name": self.suite.name,
                "adapter": type(self.suite).name,
                "version": self.suite.version(),
                "root": str(self.suite.root),
                "speed": getattr(self.suite, "speed", "fast"),
                "content_hash": self._content_hash,
                "n_tests_in_suite": self._n_in_suite,
                "subset": self._n_in_suite != self._n_cases,
                "out_of_scope_categories":
                    self.suite.out_of_scope_categories(),
                "cwe_names": {str(k): v
                              for k, v in self.suite.cwe_names().items()},
            },
            "host": {
                "hostname": socket.gethostname(),
                "machine": platform.machine(),
                "system": platform.platform(),
                "cpus": os.cpu_count(),
                "python": sys.version.split()[0],
            },
            "totals": {
                "cpu_time": sum(r.user_time + r.sys_time for r in results),
                "max_maxrss_kb": max((r.maxrss_kb for r in results),
                                     default=0),
                "status": _tally(r.status for r in results),
            },
        }
        with open(self.out_dir / "run.json", "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=2, sort_keys=True)
            f.write("\n")



def _safe(label: str) -> str:
    """A filename-safe form of a test-case label."""
    return re.sub(r"[^A-Za-z0-9._+-]", "_", label)
