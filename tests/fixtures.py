# SPDX-License-Identifier: MIT
# Copyright (c) 2026 David Malcolm
# SPDX-FileContributor: Claude Opus 5 (Anthropic), AI assistant
"""Shared test fixtures.

Two things make the whole suite runnable with no GCC and no benchmark
checkout:

  * a synthetic suite whose sources and ground truth are generated into
    a temp directory, and
  * a stub compiler -- a small Python script that speaks enough of GCC's
    command line to be driven by the real `Runner`, and which decides
    what to emit from markers in the source file.

The stub matters more than it looks.  It means the runner's process
handling, SARIF parsing, status classification and crash detection are
exercised end to end on every run of the tests, including the paths for
an ICE, a hang and a malformed SARIF, which are impossible to provoke
on demand with a real compiler.

The stub can also emulate older GCC releases' diagnostics plumbing:
$GAB_STUB_MODES selects which of gab's output modes it accepts
("sarif-file", the default, plus "sarif-stderr" for GCC 13-14 and
"json-stderr" for GCC 10-12), so the probe and both stderr-based modes
are testable with no real compiler either.
"""

from __future__ import annotations

import json
import os
import stat
import textwrap
from pathlib import Path
from typing import List, Optional

from gab.model import (FAIL, PASS, Command, Expectation, Location,
                       TestCase, Variant, single_file_case)
from gab.suite import Suite, register

# Markers a synthetic source file can carry to steer the stub compiler.
MARK_FINDING = "GAB_EMIT_FINDING"     # emit an analyzer finding at a line
MARK_ICE = "GAB_ICE"                  # pretend to be an internal error
MARK_HANG = "GAB_HANG"                # sleep forever, to test timeouts
MARK_FAIL = "GAB_COMPILE_ERROR"       # exit nonzero without an ICE
MARK_BAD_SARIF = "GAB_BAD_SARIF"      # write truncated JSON
MARK_NO_SARIF = "GAB_NO_SARIF"        # write nothing at all


STUB_COMPILER = r'''#!/usr/bin/env python3
"""A fake GCC, just real enough to drive gab's runner."""
import json, os, re, sys, time

argv = sys.argv[1:]
# Which diagnostics plumbing this stub accepts, so that tests can
# emulate GCC releases that predate -fdiagnostics-add-output (see
# gab/toolchain.py's output modes).  gab's probe asks the compiler
# which of the three it understands.
modes = set(m for m in
            os.environ.get("GAB_STUB_MODES", "sarif-file").split(",") if m)

sarif_path = None
diag_format = None
source = None
for a in argv:
    m = re.match(r"-fdiagnostics-add-output=sarif:file=(.*)", a)
    if m:
        sarif_path = m.group(1)
    m = re.match(r"-fdiagnostics-format=([\w-]+)", a)
    if m:
        diag_format = m.group(1)
    if a.endswith(".c"):
        source = a

def unsupported(opt):
    sys.stderr.write("stubgcc: error: unrecognized command line option "
                     "'%s'\n" % opt)
    sys.exit(1)

if sarif_path is not None and "sarif-file" not in modes:
    unsupported("-fdiagnostics-add-output=sarif")
if diag_format == "sarif-stderr" and "sarif-stderr" not in modes:
    unsupported("-fdiagnostics-format=sarif-stderr")
if diag_format == "json" and "json-stderr" not in modes:
    unsupported("-fdiagnostics-format=json")
if diag_format not in (None, "sarif-stderr", "json"):
    unsupported("-fdiagnostics-format=" + diag_format)

# Where this invocation's diagnostics go, mirroring how the real
# compiler behaves in each output mode.
if diag_format == "sarif-stderr":
    emit = "sarif-stderr"
elif diag_format == "json":
    emit = "json-stderr"
elif sarif_path is not None:
    emit = "sarif-file"
else:
    emit = None

if "--version" in argv:
    print("stubgcc (GCC) 99.1.0 20260101 (experimental)")
    sys.exit(0)
if "-dumpversion" in argv:
    print("99.1.0"); sys.exit(0)
if "-dumpmachine" in argv:
    print("x86_64-pc-linux-gnu"); sys.exit(0)
if "-print-prog-name=cc1" in argv:
    print(os.environ.get("GAB_STUB_CC1", "cc1")); sys.exit(0)
if "-v" in argv:
    sys.stderr.write("Target: x86_64-pc-linux-gnu\n")
    sys.stderr.write("Configured with: ../configure "
                     "--enable-checking=release --enable-bootstrap\n")
    sys.exit(0)
if "--help=common" in argv or "-Q" in argv:
    print("  -fchecking=        \t0")
    sys.exit(0)

text = open(source).read() if source else ""

if "GAB_HANG" in text:
    time.sleep(3600)
if "GAB_ICE" in text:
    if emit in ("sarif-stderr", "json-stderr"):
        # Like a real crash on GCC 13/10: the machine-readable output
        # is cut short mid-document and the ICE report is appended to
        # the same stream.
        sys.stderr.write('{"runs": [{"resu' if emit == "sarif-stderr"
                         else '[{"children": [{"re')
    sys.stderr.write("%s: internal compiler error: Segmentation fault\n"
                     % source)
    sys.stderr.write("Please submit a full bug report.\n")
    sys.exit(1)
if "GAB_COMPILE_ERROR" in text and emit in (None, "sarif-file"):
    sys.stderr.write("%s:1:1: error: synthetic failure\n" % source)
    sys.exit(1)
if "GAB_NO_SARIF" in text:
    sys.exit(0)

results = []
oldjson = []
# GAB_EMIT_FINDING:<rule>:<cwe>:<line>:<path lines, dash separated>
for m in re.finditer(r"GAB_EMIT_FINDING:([\w-]+):(\d+):(\d+):([\d-]*)", text):
    rule, cwe, line, path = m.groups()
    path_lines = [int(p) for p in path.split("-") if p]
    results.append({
        "ruleId": rule,
        "level": "warning",
        "message": {"text": "synthetic %s" % rule},
        "taxa": [{"id": cwe, "toolComponent": {"name": "cwe"}}],
        "properties": {"gcc/analyzer/pending_diagnostic/kind": rule},
        "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": os.path.basename(source)},
            "region": {"startLine": int(line), "startColumn": 3}}}],
        "codeFlows": [{"threadFlows": [{"locations": [
            {"location": {"physicalLocation": {
                "artifactLocation": {"uri": os.path.basename(source)},
                "region": {"startLine": int(p)}}}}
            for p in path_lines]}]}] if path_lines else [],
    })
    # The same finding in GCC 10-12's -fdiagnostics-format=json shape:
    # the event path is the "path" array and the CWE hides in
    # "metadata".  Shapes checked against real GCC 10.5.0 and 12.3.0.
    oldjson.append({
        "kind": "warning",
        "message": "synthetic %s" % rule,
        "option": rule,
        "locations": [{"caret": {"file": os.path.abspath(source),
                                 "line": int(line), "column": 3}}],
        "path": [{"location": {"file": os.path.abspath(source),
                               "line": ln, "column": 1},
                  "description": "event at line %d" % ln,
                  "depth": 1, "function": "f"}
                 for ln in path_lines]
                 # Events without a location occur in real output
                 # ("...to here"); the parser must skip them.
                 + [{"description": "...to here", "depth": 1,
                     "function": "f"}],
        "children": [],
        "metadata": {"cwe": int(cwe)},
    })

def make_doc():
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "GNU C23", "version": "99.1.0"}},
            "invocations": [{
                "executionSuccessful": True,
                "startTimeUtc": "2026-01-01T00:00:00Z",
                "endTimeUtc": "2026-01-01T00:00:01Z",
                "properties": {"gcc/timeReport": {"timevars": [
                    {"name": "analyzer: processing worklist",
                     "elapsed": {"wall": 0.01, "ggc_mem": 1234}},
                    {"name": "TOTAL", "elapsed": {"wall": 0.02}},
                ]}} if "-ftime-report" in argv else {},
            }],
            "results": results,
        }],
    }

exit_code = 1 if "GAB_COMPILE_ERROR" in text else 0
if emit == "sarif-stderr":
    if "GAB_BAD_SARIF" in text:
        sys.stderr.write('{"runs": [{"resu')
    else:
        sys.stderr.write(json.dumps(make_doc()))
    sys.exit(exit_code)
if emit == "json-stderr":
    if "GAB_BAD_SARIF" in text:
        sys.stderr.write('[{"children": [{"re')
    else:
        sys.stderr.write(json.dumps(oldjson))
    sys.exit(exit_code)
if sarif_path and "GAB_BAD_SARIF" in text:
    open(sarif_path, "w").write('{"runs": [{"resu')
    sys.exit(0)

if sarif_path:
    with open(sarif_path, "w") as f:
        json.dump(make_doc(), f)
sys.exit(exit_code)
'''


def write_stub_compiler(directory: Path) -> Path:
    path = Path(directory) / "stubgcc"
    path.write_text(STUB_COMPILER, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP)
    return path


# -- synthetic suite -----------------------------------------------------

#: name, vulnerable, category, cwe, truth lines, body markers
SYNTHETIC_SPEC = [
    # A clean detection: finding sits exactly on a ground-truth line.
    ("hit-exact", True, "leak", 401, [5],
     "GAB_EMIT_FINDING:-Wanalyzer-malloc-leak:401:5:4-5"),
    # Leak convention: reported at the closing brace, allocation in path.
    ("hit-via-path", True, "leak", 401, [4],
     "GAB_EMIT_FINDING:-Wanalyzer-malloc-leak:401:9:4-9"),
    # Off by one from truth: only the +-1 and +-2 rules catch it.
    ("hit-off-by-one", True, "loop", 835, [6],
     "GAB_EMIT_FINDING:-Wanalyzer-infinite-loop:835:7:7"),
    # A real finding, but nowhere near the flaw under test.
    ("miss-wrong-place", True, "leak", 401, [5],
     "GAB_EMIT_FINDING:-Wanalyzer-out-of-bounds:787:40:40"),
    # Vulnerable, nothing reported at all.
    ("miss-silent", True, "null", 476, [5], ""),
    # Clean file, correctly silent.
    ("clean-quiet", False, "leak", 401, [], ""),
    # Clean file with a report: a false positive.
    ("clean-noisy", False, "null", 476, [],
     "GAB_EMIT_FINDING:-Wanalyzer-null-dereference:476:5:5"),
    # An analyzer note about the analysis, which must never count.
    ("clean-too-complex", False, "leak", 401, [],
     "GAB_EMIT_FINDING:-Wanalyzer-too-complex:0:5:5"),
]


def make_synthetic_suite(root: Path) -> Path:
    """Write sources + a ground-truth JSON, and return the root."""
    root = Path(root)
    src = root / "src"
    src.mkdir(parents=True, exist_ok=True)
    truth = []
    for name, vuln, cat, cwe, lines, marker in SYNTHETIC_SPEC:
        body = textwrap.dedent(f"""\
            /* synthetic test {name} */
            #include <stdlib.h>
            void {name.replace('-', '_')}(void)
            {{
                char *p = malloc(16);
                if (!p)
                    return;
                /* {marker} */
            }}
            """)
        (src / f"{name}.c").write_text(body, encoding="utf-8")
        truth.append({"name": name, "vulnerable": vuln, "category": cat,
                      "cwe": cwe, "lines": lines})
    (root / "truth.json").write_text(
        json.dumps({"version": "test-1.0", "tests": truth}), encoding="utf-8")
    return root


@register
class SyntheticSuite(Suite):
    """Suite adapter over `make_synthetic_suite`'s output."""

    name = "synthetic"

    def __init__(self, root: Path, options=None):
        super().__init__(root, options)
        self._data = json.loads(
            (self.root / "truth.json").read_text(encoding="utf-8"))

    def version(self) -> str:
        return self._data["version"]

    def test_cases(self) -> List[TestCase]:
        return [
            single_file_case(
                suite=self.name,
                name=t["name"],
                source=self.root / "src" / f"{t['name']}.c",
                vulnerable=t["vulnerable"],
                cwe=t["cwe"],
                category=t["category"],
                lines=t["lines"],
                compile_args=("-std=c11",),
            )
            for t in self._data["tests"]
        ]


def make_config(tmp: Path, suite_root: Path, compiler: Path,
                extra_toolchains: Optional[dict] = None) -> Path:
    """Write a gab config pointing at the stub compiler and suite."""
    cfg = {
        "toolchains": {
            "stub": {"cc": str(compiler), "description": "stub compiler"},
        },
        "suites": {"synthetic": {"path": str(suite_root)}},
        "runs_dir": str(Path(tmp) / "runs"),
    }
    if extra_toolchains:
        cfg["toolchains"].update(extra_toolchains)
    path = Path(tmp) / "config.json"
    path.write_text(json.dumps(cfg), encoding="utf-8")
    return path


# -- synthetic run directories ------------------------------------------

def make_record(name: str, *, vulnerable=True, category="leak", cwe=401,
                lines=(5,), findings=(), status="ok", wall=0.1,
                maxrss=30000, argv=("cc", "x.c"), expectations=None,
                skip_reason=None) -> dict:
    """One results.jsonl record in the variant model.

    The keyword arguments describe the common single-expectation
    shape, so existing tests read unchanged: a vulnerable case becomes
    one `fail` expectation over `lines`, a clean one a `pass`
    expectation over the whole variant.  Pass `expectations=` directly
    for anything richer.
    """
    source = f"/tmp/{name}.c"
    findings = [dict(f, uri=f.get("uri") or source) for f in findings]
    if expectations is None:
        if vulnerable:
            exp = Expectation(
                kind=FAIL, cwe=cwe, category=category,
                locations=tuple(Location(source, n) for n in lines))
        else:
            exp = Expectation(kind=PASS, cwe=cwe, category=category)
        expectations = [exp.as_dict()]
    return {
        "name": name,
        "test_case": name,
        "variant": "",
        "suite": "synthetic",
        "category": category,
        "status": status,
        "skip_reason": skip_reason,
        "expectations": list(expectations),
        "commands": [{
            "label": name, "argv": list(argv),
            "status": status,
            "exit_code": 0 if status == "ok" else 1,
            "signal": 11 if status == "ice" else None,
            "sarif": f"sarif/{name}.sarif", "log": None,
            "findings": list(findings), "invocation": {},
            "wall_time": wall, "user_time": wall * 0.8,
            "sys_time": wall * 0.2, "maxrss_kb": maxrss,
        }],
        "findings": list(findings),
        "n_analyzer_findings": sum(
            1 for f in findings if f.get("analyzer") and not f.get("meta")),
        "too_complex": any(f.get("meta") for f in findings),
        "wall_time": wall,
        "user_time": wall * 0.8,
        "sys_time": wall * 0.2,
        "maxrss_kb": maxrss,
    }


def make_finding(rule="-Wanalyzer-malloc-leak", cwe=401, line=5,
                 path_lines=(), meta=False, uri=None) -> dict:
    return {
        "rule": rule,
        "analyzer": rule.startswith("-Wanalyzer-"),
        "meta": meta,
        "level": "warning",
        "cwes": [cwe] if cwe else [],
        "kind": rule.replace("-Wanalyzer-", ""),
        "line": line,
        "column": 3,
        # Left None so make_record can point it at the record's own
        # source; expectations match findings by file, so the two have
        # to agree the way they do in a real run.
        "uri": uri,
        "path_lines": list(path_lines),
        "message": f"synthetic {rule}",
    }


def write_run(path: Path, records, *, toolchain_name="before",
              cc1_sha="a" * 64, gcc_descr=None, build_type="release",
              content_hash="hash-1", suite_name="synthetic",
              analyzer_args=("-fanalyzer",), target="x86_64-pc-linux-gnu",
              dumpversion="99.1.0", bootstrap=False) -> Path:
    """Write a complete run directory from pre-built records."""
    path = Path(path)
    (path / "sarif").mkdir(parents=True, exist_ok=True)
    with open(path / "results.jsonl", "w", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r, sort_keys=True) + "\n")
    manifest = {
        "kind": "run",
        "gab_version": "test",
        "schema": 2,
        "started": 0,
        "n_tests": len(records),
        "jobs": 1,
        "analyzer_args": list(analyzer_args),
        "extra_args": [],
        "toolchain": {
            "name": toolchain_name,
            "version": f"gcc (GCC) {dumpversion} (experimental)",
            "dumpversion": dumpversion,
            "target": target,
            "host": target,
            "build_type": build_type,
            "fchecking": 0 if build_type == "release" else 2,
            "bootstrap": bootstrap,
            "cc1": {"path": "/x/cc1", "sha256": cc1_sha,
                    "has_debug_info": False},
            "git": ({"gcc_descr": gcc_descr, "head": "deadbeef",
                     "branch": "b", "dirty": False} if gcc_descr else None),
        },
        "suite": {"name": suite_name, "adapter": suite_name,
                  "version": "test-1.0", "speed": "fast",
                  "content_hash": content_hash, "cwe_parents": {},
                  "out_of_scope_categories": [], "cwe_names": {}},
        "host": {"hostname": "testhost", "cpus": 1},
        "totals": {},
    }
    with open(path / "run.json", "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2, sort_keys=True)
    return path
