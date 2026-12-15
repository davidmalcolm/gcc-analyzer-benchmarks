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

For toolchains in the "sarif-file" mode (GCC 15+) the .sarif file is
what the compiler wrote itself and the log is plain-text stderr.  For
the older modes ("sarif-stderr", GCC 13-14; "json-stderr", GCC 10-12)
the machine-readable output *is* stderr, so the captured stderr is
promoted to the .sarif path under the same name and the log is dropped
for clean compiles, where it would be a byte-identical duplicate.  A
crash is the exception: there stderr holds truncated machine-readable
output plus the ICE report, so the log is kept as evidence while the
truncated document fails to parse and lands in the ice/bad-sarif
statuses like any other compiler failure.  See gab/toolchain.py for the
modes themselves.

Ground truth is embedded in each record deliberately: a run directory is
then self-contained and can be scored, diffed or archived on a machine
that has neither the suite checkout nor the compiler.
"""

from __future__ import annotations

import json
import os
import platform
import re
import shlex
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

from gab import __version__, model, sarif, scoring, toolchain
# Bare names: smoke_probe's parameter is named "toolchain" (the
# object), which shadows the module inside that function.
from gab.toolchain import (MODE_JSON_STDERR, MODE_SARIF_FILE,
                           MODE_SARIF_STDERR)  # noqa: F401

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


#: What a compiler says when the allocator finally refuses it.
_OOM_MARKERS = (
    "out of memory",
    "memory exhausted",
    "cannot allocate memory",
    "std::bad_alloc",
    "Killed",
)


# -- the smoke-test probe -------------------------------------------------

#: What the pre-run probe compiles: the smallest meaningful TU.  It must
#: go through the same code path as a real test -- driver, cc1, SARIF
#: emission -- so that anything a real test would trip, the probe trips
#: first.
SMOKE_PROBE_SOURCE = "int main(void) { return 0; }\n"

#: The probe gets its own timeout, much tighter than a test's: it must
#: be near-instant on a healthy toolchain, and a probe that eats the
#: full per-test budget before aborting is not "fail early".
SMOKE_TIMEOUT = 60.0

#: One-line hints for the probe's failure modes, most likely first.
#: An uninstalled GCC is the classic: the driver runs, but cc1 cannot
#: find libisl/libmpc/libmpfr because LD_LIBRARY_PATH was not carried
#: into the toolchain's config.
_SMOKE_HINTS = (
    ('for an uninstalled build: LD_LIBRARY_PATH not set (or wrong), so '
     'the driver cannot load cc1\'s shared libraries -- add "env": '
     '{"LD_LIBRARY_PATH": ...} to this toolchain in the config'),
    "a broken build_dir / -B path: the driver is present, but cc1 or "
    "the support executables are not where it looks",
    "the configured cc is not the compiler you meant, or is itself broken",
    "a compiler too old to support -fdiagnostics-add-output=sarif",
)


def smoke_probe(toolchain, analyzer_args=(), extra_args=(),
                memory_limit_mb=None, timeout=SMOKE_TIMEOUT):
    """Compile a trivial TU exactly the way the runner compiles a test.

    Returns None if the toolchain is healthy, or a dict describing the
    failure if it is not.  A misconfigured toolchain -- a missing
    LD_LIBRARY_PATH, a broken -B path, a cc that cannot emit SARIF --
    would otherwise produce a whole run of compile-error results with
    the real diagnostic buried in one per-test log; this probe makes it
    abort loudly before any test runs.

    The probe runs in its own temporary directory, so it writes nothing
    into the run directory and its resource usage is never recorded.
    """
    with tempfile.TemporaryDirectory(prefix="gab-smoke-") as tmpdir:
        tmp = Path(tmpdir)
        src = tmp / "smoke-probe.c"
        src.write_text(SMOKE_PROBE_SOURCE, encoding="utf-8")
        sarif_path = tmp / "smoke-probe.sarif"
        log_path = tmp / "smoke-probe.txt"

        diag_flag = None
        try:
            mode = toolchain.resolve_output_mode()
        except OSError as e:
            return {"argv": list(toolchain.argv),
                    "summary": f"could not execute the compiler: {e}",
                    "stderr": ""}
        except ValueError as e:
            # None of the known plumbings worked.  That is a
            # misconfiguration as far as a run is concerned -- every
            # command would be bad-sarif -- so the run aborts here
            # rather than produce thousands of identical failures.
            # A plain compile (no diagnostics flag) still runs first,
            # so the banner can quote the compiler's own stderr: for
            # a broken build that is the actual error (a loader
            # failure, say), for a format-less compiler it is the
            # option diagnostics.
            mode = None
            reason = str(e)
        else:
            # The same invocation shape as VariantRunner._run_command,
            # in the toolchain's own output mode, so that whatever a
            # real test would trip, the probe trips too.
            if mode == MODE_SARIF_FILE:
                diag_flag = f"-fdiagnostics-add-output=sarif:file={sarif_path}"
            elif mode == MODE_SARIF_STDERR:
                diag_flag = "-fdiagnostics-format=sarif-stderr"
            else:
                diag_flag = "-fdiagnostics-format=json"

        argv = [
            *toolchain.argv, *analyzer_args,
            *([diag_flag] if diag_flag else []),
            *extra_args, "-S", "-o", os.devnull, str(src),
        ]
        try:
            code, sig, timed_out, *_ = _spawn_and_wait(
                argv, toolchain.env(), log_path, timeout, memory_limit_mb)
        except OSError as e:
            return {"argv": argv,
                    "summary": f"could not execute the compiler: {e}",
                    "stderr": ""}
        try:
            stderr = log_path.read_text(encoding="utf-8",
                                        errors="replace")
        except OSError:
            stderr = ""

        def fail(summary):
            return {"argv": argv, "summary": summary, "stderr": stderr}

        if timed_out:
            return fail(f"timed out after {timeout:g} seconds")
        if sig is not None:
            return fail(f"killed by signal {sig}")
        if code not in (0, None):
            return fail(f"exited with status {code}")
        if mode is None:
            # The plain compile succeeded, so the compiler runs but
            # speaks no format gab knows.
            return fail(reason)
        if mode != MODE_SARIF_FILE and stderr.strip():
            # In the stderr modes the machine-readable output *is* the
            # stderr, exactly as in _run_command: promote it to the
            # SARIF path so validation is the same in every mode.
            sarif_path.write_text(stderr, encoding="utf-8")
        if not sarif_path.is_file():
            return fail("compiled, but produced no machine-readable "
                        "output")
        try:
            if mode == MODE_JSON_STDERR:
                sarif.parse_findings_json(sarif_path)
            else:
                sarif.parse_findings(sarif_path)
        except ValueError as e:
            return fail("compiled, but its machine-readable output is "
                        f"invalid: {e}")
    return None


def _abort_smoke_failure(toolchain, failure: dict) -> None:
    """Abort the run, loudly, for a toolchain the probe rejected.

    Follows the `spawn-error`/`_die` conventions: say what went wrong
    on stderr, name the command to reproduce it with, and exit nonzero
    without having run any test.
    """
    bar = "=" * 68
    w = sys.stderr
    print("\n" + bar, file=w)
    print("  TOOLCHAIN MISCONFIGURED -- no tests were run", file=w)
    print(bar, file=w)
    print(f"\n  Before running a suite, gab compiles a trivial .c file "
          f"with the\n  toolchain, so that a broken setup fails here "
          f"rather than as a run\n  full of compile-error results.  "
          f"The probe of toolchain "
          f"{toolchain.name!r} failed:\n", file=w)
    print(f"    command: {shlex.join(failure['argv'])}", file=w)
    print(f"    probe result: {failure['summary']}", file=w)
    if failure["stderr"].strip():
        print("\n    stderr from the probe:", file=w)
        for line in failure["stderr"].strip().splitlines():
            print(f"      {line}", file=w)
    print("\n  Likely causes:", file=w)
    for hint in _SMOKE_HINTS:
        print(f"    - {hint}", file=w)
    print("\n  Aborting before any test runs; nothing was written.\n",
          file=w)
    raise SystemExit(2)


def _hit_memory_limit(log_text: str, sig, code, limit_mb=None,
                      maxrss_kb: int = 0) -> bool:
    """Did this process die for want of memory rather than from a bug?

    The distinction matters: under a cap, GCC does not always fail
    gracefully.  Refused memory early enough it segfaults and prints
    "internal compiler error", which would otherwise be filed as a
    compiler crash -- a false bug report, and an expensive one to
    chase.  So when a limit is in force and the process died
    abnormally having grown near it, attribute that to the limit.
    """
    low = log_text.lower()
    if any(m.lower() in low for m in _OOM_MARKERS):
        return True
    if sig == signal.SIGKILL or code == 137:
        return True
    if limit_mb and sig is not None:
        # Died by signal with a cap in force.  Treat it as the cap if
        # it had grown into the same order of magnitude; a crash at
        # 30 MiB under an 8 GiB cap is a real crash.
        return maxrss_kb >= limit_mb * 1024 * 0.5
    return False


def _decode_ice(status_text: str, sig: Optional[int], timed_out: bool) -> bool:
    if timed_out:
        return False
    if sig is not None and sig in CRASH_SIGNALS:
        return True
    low = status_text.lower()
    return any(m.lower() in low for m in ICE_MARKERS)


#: Default address-space cap per compiler process, in MiB.  Without
#: one, a single runaway analysis can exhaust the machine and take the
#: whole run -- and everything else on the box -- down with it, which
#: is a far worse outcome than failing that one test.  SV-COMP found
#: this the hard way.  Generous enough that ordinary compiles never
#: notice; small enough that several in parallel cannot exhaust a
#: typical machine.
DEFAULT_MEMORY_LIMIT_MB = 8192

#: Never cap below this: a legitimate analysis that needs more than a
#: gigabyte is unusual but not pathological.
MIN_MEMORY_LIMIT_MB = 1024


def default_memory_limit_mb(jobs: int) -> int:
    """A cap that `jobs` concurrent compilers cannot use to exhaust
    the machine.

    A fixed cap is the wrong shape: 8 GiB is generous for one process
    and catastrophic for eight on a 32 GiB box.  Since a third of
    SV-COMP's tasks ask for more than a gigabyte under -fanalyzer,
    that is not a theoretical concern -- it is how this was found.

    Budget 80% of currently-available memory, split across the jobs,
    so the limit tightens as parallelism rises.
    """
    available_mb = 0
    try:
        with open("/proc/meminfo", encoding="ascii") as f:
            for line in f:
                if line.startswith("MemAvailable:"):
                    available_mb = int(line.split()[1]) // 1024
                    break
    except (OSError, ValueError, IndexError):
        pass
    if not available_mb:
        return DEFAULT_MEMORY_LIMIT_MB
    per_job = int(available_mb * 0.8) // max(1, jobs)
    return max(MIN_MEMORY_LIMIT_MB, min(DEFAULT_MEMORY_LIMIT_MB, per_job))


def _limited_argv(argv: Sequence[str], memory_limit_mb: Optional[int]):
    """Wrap argv so the child caps its own address space.

    posix_spawn cannot set rlimits, and preexec_fn is unsafe in a
    threaded program, so the limit is applied by a shell that then
    execs the compiler.  The shell costs about a millisecond and
    leaves the process tree shape -- and so wait4's rusage -- intact.
    """
    if not memory_limit_mb:
        return list(argv)
    quoted = " ".join(shlex.quote(a) for a in argv)
    return ["/bin/sh", "-c",
            f"ulimit -v {memory_limit_mb * 1024} 2>/dev/null; exec {quoted}"]


def _spawn_and_wait(argv: Sequence[str], env: Dict[str, str],
                    log_path: Path, timeout: float,
                    memory_limit_mb: Optional[int] = None):
    """Run argv, redirecting stdout+stderr to log_path.

    Returns (exit_code, sig, timed_out, wall, user, sys, maxrss_kb).
    """
    argv = _limited_argv(argv, memory_limit_mb)
    file_actions = [
        (os.POSIX_SPAWN_OPEN, 0, os.devnull, os.O_RDONLY, 0o666),
        (os.POSIX_SPAWN_OPEN, 1, str(log_path),
         os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644),
        (os.POSIX_SPAWN_DUP2, 1, 2),
    ]
    t0 = time.monotonic()
    # Put the child in its own process group so that a timeout can
    # kill the whole tree.  `gcc` is only a driver: it forks cc1 and
    # waits.  Killing just the pid we spawned leaves cc1 running,
    # reparented to init or the user's systemd, still burning CPU and
    # memory that nothing is accounting for -- the run then exceeds
    # both its -j and its memory budget, and every timeout makes it
    # worse.  Observed in the wild: 12 leaked cc1 holding 16 GiB
    # against an 8 GiB budget.
    try:
        pid = os.posix_spawn(argv[0], list(argv), env,
                             file_actions=file_actions, setpgroup=0)
        own_group = True
    except (TypeError, NotImplementedError, OSError):
        # Very old or unusual platform: fall back to killing the one
        # process, which is what we did before.
        pid = os.posix_spawn(argv[0], list(argv), env,
                             file_actions=file_actions)
        own_group = False

    timed_out = threading.Event()
    reaped = threading.Event()

    def _kill():
        # Guard against racing the normal exit: if wait4 has already
        # returned, the pid may have been recycled by another process.
        if reaped.is_set():
            return
        timed_out.set()
        try:
            if own_group:
                os.killpg(pid, signal.SIGKILL)
            else:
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
        if own_group and timed_out.is_set():
            # The driver is reaped, but a grandchild may have been
            # forked between the killpg and now, or have ignored the
            # first signal.  Sweep the group once more.
            try:
                os.killpg(pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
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
    if req["kind"] in ("header", "target"):
        # A "target" probe compiles a trivial file with the flags the
        # variant needs.  That is portable in a way a header check is
        # not: -m32 is an x86/ppc/sparc option that simply does not
        # exist on aarch64, so asking for gnu/stubs-32.h there would
        # fail for the right reason but suggest the wrong fix.
        if req["kind"] == "target":
            src = "int main(void) { return 0; }\n"
        else:
            src = f"#include <{req['value']}>\n"
        with tempfile.NamedTemporaryFile("w", suffix=".c",
                                         delete=False) as f:
            f.write(src)
            path = f.name
        try:
            extra = (req["value"].split()
                     if req["kind"] == "target" else [])
            argv = list(toolchain.argv) + extra + ["-fsyntax-only", path]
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
                 time_report: bool = False,
                 langs: Optional[Sequence[str]] = None,
                 memory_limit_mb: Optional[int] = -1,
                 memory_budget_mb: Optional[int] = None):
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
        # A budget caps what the whole run may use, which is what you
        # actually care about when something else is sharing the
        # machine -- a per-process cap times -j is an awkward way to
        # say "do not take more than 4 GiB".
        if memory_budget_mb:
            self.memory_limit_mb = max(MIN_MEMORY_LIMIT_MB // 4,
                                       memory_budget_mb // max(1, self.jobs))
        elif memory_limit_mb == -1:
            # -1 means "choose for me", distinct from None ("no cap").
            self.memory_limit_mb = default_memory_limit_mb(self.jobs)
        else:
            self.memory_limit_mb = memory_limit_mb
        self.memory_budget_mb = memory_budget_mb
        self.sarif_dir = self.out_dir / "sarif"
        self.log_dir = self.out_dir / "logs"
        self._probe_cache: Dict[tuple, bool] = {}

    def _run_command(self, cmd, label: str, env) -> dict:
        sarif_path = self.sarif_dir / f"{label}.sarif"
        log_path = self.log_dir / f"{label}.txt"
        try:
            mode = self.toolchain.resolve_output_mode()
        except ValueError as e:
            # The compiler speaks none of the plumbings gab knows, so
            # no command can produce findings.  Per command rather than
            # aborting the run: the status tally then shows it as
            # loudly as any other "the compiler produced nothing".
            return {"label": label, "argv": list(self.toolchain.argv),
                    "status": "bad-sarif", "findings": [], "sarif": None,
                    "log": None, "error": str(e)}
        if mode == toolchain.MODE_SARIF_FILE:
            diag_flag = f"-fdiagnostics-add-output=sarif:file={sarif_path}"
        elif mode == toolchain.MODE_SARIF_STDERR:
            # The argument really is "sarif-stderr", not "sarif" --
            # that spelling is rejected even by the releases that have
            # the option.
            diag_flag = "-fdiagnostics-format=sarif-stderr"
        else:
            diag_flag = "-fdiagnostics-format=json"
        argv = [
            *self.toolchain.argv, *cmd["compile_args"], *self.analyzer_args,
            diag_flag,
            # -S, not -c: the analyzer runs during compilation
            # proper, so the object file is never wanted, and
            # stopping before the assembler avoids failures that have
            # nothing to do with analysis.  SV-COMP has tasks whose
            # 64-bit constants cannot be relocated into a 32-bit
            # object -- the analysis succeeds and emits every finding,
            # then `as` fails and the whole result was being thrown
            # away.  Verified to give identical findings, slightly
            # faster.
            *self.extra_args, "-S", "-o", os.devnull, *cmd["sources"],
        ]
        out = {"label": label, "argv": argv, "status": "ok",
               "findings": [], "sarif": None, "log": None}
        try:
            code, sig, timed_out, wall, utime, stime, maxrss = \
                _spawn_and_wait(argv, env, log_path, self.timeout,
                                self.memory_limit_mb)
        except OSError as e:
            out.update(status="spawn-error", error=str(e))
            return out
        out.update(exit_code=code, signal=sig, wall_time=wall,
                   user_time=utime, sys_time=stime, maxrss_kb=maxrss,
                   memory_limit_mb=self.memory_limit_mb)

        try:
            log_text = log_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            log_text = ""
        if timed_out:
            out["status"] = "timeout"
        elif _hit_memory_limit(log_text, sig, code,
                               self.memory_limit_mb, maxrss):
            # Distinct from an ICE: the compiler did not malfunction,
            # it was refused memory.  Worth seeing separately, because
            # it says something about the analyzer's appetite rather
            # than its correctness.
            out["status"] = "out-of-memory"
        elif _decode_ice(log_text, sig, timed_out):
            out["status"] = "ice"
        elif code not in (0, None):
            out["status"] = "compile-error"

        if mode != toolchain.MODE_SARIF_FILE and log_text.strip():
            # In the stderr modes the machine-readable output arrives
            # on stderr, so the log file *is* it: promote it to the
            # SARIF path so parsing and the run directory layout are
            # the same in every mode.  On a crash the stderr is a
            # truncated document followed by the ICE report; the
            # truncated document fails to parse below and the log is
            # kept, so nothing is silently lost.
            sarif_path.write_text(log_text, encoding="utf-8")

        parsed = False
        if sarif_path.is_file():
            try:
                if mode == toolchain.MODE_JSON_STDERR:
                    out["findings"] = sarif.parse_findings_json(sarif_path)
                else:
                    out["findings"] = sarif.parse_findings(sarif_path)
                parsed = True
            except ValueError as e:
                if out["status"] == "ok":
                    out["status"] = "bad-sarif"
                out["error"] = str(e)
            if mode != toolchain.MODE_JSON_STDERR:
                out["invocation"] = sarif.parse_invocation(sarif_path)
            out["sarif"] = str(sarif_path.relative_to(self.out_dir))
            if not self.keep_sarif:
                sarif_path.unlink(missing_ok=True)
                out["sarif"] = None
        elif out["status"] == "ok":
            out["status"] = "bad-sarif"
            out["error"] = ("compiler wrote no machine-readable output "
                            "to stderr" if mode != toolchain.MODE_SARIF_FILE
                            else "compiler produced no SARIF file")

        if (mode != toolchain.MODE_SARIF_FILE and parsed
                and out["status"] in ("ok", "compile-error")):
            # The log was pure machine-readable output, already kept
            # under sarif/; a byte-identical copy in logs/ would be
            # noise.  Anything exceptional (ice, timeout, bad-sarif)
            # keeps the log as evidence.
            log_path.unlink(missing_ok=True)
            log_text = ""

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

        # Resolve the data model before anything else: a variant whose
        # model this toolchain cannot produce must be skipped, never
        # built with the wrong one.
        model_flags = []
        if reason is None and variant.data_model:
            model_flags = data_model_flags(variant.data_model,
                                           self.toolchain,
                                           self._probe_cache)
            if model_flags is None:
                reason = (f"toolchain cannot target "
                          f"{variant.data_model}; tried "
                          + ", ".join(DATA_MODEL_FLAGS.get(
                              variant.data_model, ())))
                model_flags = []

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
                 "compile_args": list(model_flags) + list(cmd.compile_args)},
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
        # Fail early and loudly on a misconfigured toolchain, before a
        # broken invocation shape can turn the whole run into
        # compile-error results with the real diagnostic hidden in a
        # per-test log.
        failure = smoke_probe(self.toolchain, self.analyzer_args,
                              self.extra_args, self.memory_limit_mb)
        if failure is not None:
            _abort_smoke_failure(self.toolchain, failure)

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

    def _manifest_output_mode(self) -> Optional[str]:
        """The resolved output mode for the manifest, never an error."""
        try:
            return self.toolchain.resolve_output_mode()
        except ValueError:
            return None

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
            "memory_limit_mb": self.memory_limit_mb,
            "memory_budget_mb": self.memory_budget_mb,
            "langs": self.langs,
            "analyzer_args": self.analyzer_args,
            "extra_args": self.extra_args,
            # How diagnostics were obtained, since it is not derivable
            # from the version string alone (distros backport).  None
            # if the compiler supported none of the plumbings.
            "output_mode": self._manifest_output_mode(),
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


# -- data models ---------------------------------------------------------

#: How each data model might be spelled, most common first.  GCC has
#: no portable option here: `-m32` exists only on i386, PowerPC, SPARC
#: and GCN; s390 spells it `-m31`; aarch64, riscv and MIPS use
#: `-mabi=`.  So a suite declares the model it needs and the runner
#: finds a spelling this toolchain accepts, or reports that it cannot.
DATA_MODEL_FLAGS = {
    # -mx32 is x86-64's own ILP32 ABI: 32-bit pointers, 64-bit
    # registers.  Safe to offer now that candidates are verified
    # rather than merely accepted.
    "ILP32": ("-m32", "-m31", "-mabi=ilp32", "-mabi=32", "-mx32"),
    "LP64": ("-m64", "-mabi=lp64", "-mabi=64"),
}

#: int, long, pointer widths in bytes.
DATA_MODEL_SIZES = {
    "ILP32": (4, 4, 4),
    "LP64": (4, 8, 8),
}


def _data_model_probe_source(model: str) -> Optional[str]:
    """A translation unit that compiles only under `model`.

    `sizeof` is not available to the preprocessor, but GCC predefines
    the widths as macros, so this is a pure `#if` and needs no
    assembly, no linking and no libc -- it works under
    -fsyntax-only on a bare cross-compiler.
    """
    sizes = DATA_MODEL_SIZES.get(model)
    if not sizes:
        return None
    i, l, p = sizes
    return (f"#if __SIZEOF_INT__ != {i} || __SIZEOF_LONG__ != {l} "
            f"|| __SIZEOF_POINTER__ != {p}\n"
            f"#error wrong data model for {model}\n"
            f"#endif\n")


def data_model_flags(model: Optional[str], toolchain,
                     cache: Dict[tuple, object]) -> Optional[List[str]]:
    """Flags that give `model` on this toolchain, or None if it cannot.

    LP64 is resolved explicitly rather than assumed.  Assuming it is
    the quiet failure: on a 32-bit-default toolchain an LP64 task
    would compile against sources whose typedefs expect 64 bits and
    silently analyse a different program, with nothing skipped and no
    error to notice.
    """
    if not model:
        return []
    key = ("data-model", model)
    if key in cache:
        return cache[key]

    source = _data_model_probe_source(model)
    if source is None:
        cache[key] = None
        return None

    # Try the empty flag list first: if the toolchain already gives
    # this model there is no need to ask for it, and on a target with
    # no spelling at all that is the only way to get it.
    resolved = None
    for flag in ("",) + DATA_MODEL_FLAGS.get(model, ()):
        flags = [flag] if flag else []
        if _compiles(source, flags, toolchain):
            resolved = flags
            break
    cache[key] = resolved
    return resolved


def _compiles(source: str, flags: Sequence[str], toolchain) -> bool:
    """Does this source compile with these flags?

    Verification, not acceptance: a flag being understood says
    nothing about what it produces, and building a task under the
    wrong data model is exactly the silent wrong answer the model
    declaration exists to prevent.
    """
    with tempfile.NamedTemporaryFile("w", suffix=".c", delete=False) as f:
        f.write(source)
        path = f.name
    try:
        argv = list(toolchain.argv) + list(flags) + ["-fsyntax-only", path]
        code, _sig, _to, *_ = _spawn_and_wait(
            argv, toolchain.env(), Path(os.devnull), 60.0)
        return code == 0
    except OSError:
        return False
    finally:
        os.unlink(path)
