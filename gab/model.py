# SPDX-License-Identifier: MIT
# Copyright (c) 2026 David Malcolm
# SPDX-FileContributor: Claude Opus 5 (Anthropic), AI assistant
"""The data model: test case, variant, command, expectation.

See DATA-MODEL.md for the reasoning.  In brief:

    suite
     └── test case          the suite's own unit of grouping
          └── variant       one way of building that test case
               ├── command(s)       one spawned process each
               └── expectation(s)   what the analyzer ought to say

The old model had a single `TestCase` that was simultaneously one
source file, one compiler run, one unit of ground truth and one row in
every report.  That holds only for suites where all four coincide.
ITC has 2-3 sources per test case and up to 60 ground-truth sites in
one file; Juliet wants the same sources built twice with opposite
expectations.

Scoring is per *expectation*:

    kind=fail, matched    -> true positive
    kind=fail, unmatched  -> false negative
    kind=pass, matched    -> false positive
    kind=pass, unmatched  -> true negative

A variant that cannot run at all -- an unmet dependency, a language
version the test case does not support -- is **skipped with a
reason**, which is neither a pass nor a failure and is excluded from
scoring but always reported.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

#: Expectation kinds, borrowed from SARIF's `result.kind`, which ITC's
#: manifests already use.
FAIL = "fail"   # a flaw is here; finding it is a true positive
PASS = "pass"   # nothing is here; finding something is a false positive


@dataclass(frozen=True)
class Location:
    """A (file, line) site.  `line` may be None to mean "this file"."""

    file: str
    """Path as the compiler will report it, so that findings can be
    matched without re-deriving it."""

    line: Optional[int] = None

    def key(self) -> Tuple[str, Optional[int]]:
        return (Path(self.file).name, self.line)


@dataclass(frozen=True)
class Expectation:
    """One claim about what the analyzer ought to say.

    `locations` are **alternatives**: a finding at any of them
    satisfies the expectation.  Independent defects are separate
    expectations -- see DATA-MODEL.md.  An expectation with no
    location is a claim about the whole variant ("there is a leak
    somewhere in this program", or "this program is clean").
    """

    kind: str = FAIL
    cwe: Optional[int] = None
    cwes: Tuple[int, ...] = ()
    """Acceptable CWEs when there is no single one.

    SV-COMP states a property over the whole program -- "this program
    violates valid-deref" -- with no line number, so the CWE family is
    the only thing distinguishing "found the bug" from "found some
    other bug".  Used *only* when the expectation has no location:
    where a line pins the claim down, CWE identity is deliberately
    ignored (see DATA-MODEL.md)."""
    locations: Tuple[Location, ...] = ()
    category: Optional[str] = None
    message: Optional[str] = None
    """What the suite says is wrong here, for reports."""

    @property
    def is_fail(self) -> bool:
        return self.kind == FAIL

    def accepted_cwes(self) -> Tuple[int, ...]:
        return self.cwes or ((self.cwe,) if self.cwe else ())

    def ident(self) -> str:
        """Stable identity, for diffing runs.

        Built from content rather than position so that it survives an
        adapter emitting expectations in a different order.
        """
        sites = ",".join(f"{Path(l.file).name}:{l.line}"
                         for l in self.locations) or "-"
        if self.cwe:
            prefix = f"CWE-{self.cwe}:"
        elif self.cwes:
            # A set is usually a property family (SV-COMP's
            # valid-deref and friends); name it rather than listing
            # nine CWEs in every identifier.
            prefix = f"{self.category}:" if self.category else "cwes:"
        else:
            prefix = ""
        return f"{prefix}{self.kind}@{sites}"

    def as_dict(self) -> dict:
        return {
            "kind": self.kind,
            "cwe": self.cwe,
            "cwes": list(self.cwes),
            "category": self.category,
            "message": self.message,
            "locations": [{"file": l.file, "line": l.line}
                          for l in self.locations],
            "id": self.ident(),
        }


@dataclass(frozen=True)
class Command:
    """One compiler process to spawn.

    The runner supplies the toolchain and the analyzer/SARIF options;
    a suite supplies only what is specific to the code being built.
    """

    sources: Tuple[Path, ...]
    compile_args: Tuple[str, ...] = ()

    def label(self) -> str:
        return "+".join(Path(s).name for s in self.sources)


@dataclass(frozen=True)
class Requirement:
    """Something the machine must provide for a variant to run.

    A probe gab can evaluate, with package names as a hint for the
    error message only -- package naming is not portable, so gab
    checks the capability and merely suggests the package.
    """

    kind: str
    """header | define | target"""

    value: str
    """e.g. "curl/curl.h" for kind=header"""

    packages: Dict[str, str] = field(default_factory=dict)
    """distro family -> package name, e.g. {"dnf": "libcurl-devel"}"""

    def describe(self) -> str:
        hint = ""
        if self.packages:
            hint = "; try " + ", ".join(
                f"{mgr} install {pkg}"
                for mgr, pkg in sorted(self.packages.items()))
        return f"missing {self.kind} {self.value}{hint}"


@dataclass(frozen=True)
class Variant:
    """One way of building a test case, with its own expectations."""

    name: str
    """Distinguishes variants of one test case: "omitbad", "c++11".
    Empty when a test case has only one."""

    commands: Tuple[Command, ...] = ()
    expectations: Tuple[Expectation, ...] = ()
    language: str = "c"
    lang_version: Optional[str] = None
    data_model: Optional[str] = None
    """The data model this variant's sources assume: "ILP32" or
    "LP64".  Declared rather than spelled as a flag, because the
    spelling is target-specific -- x86 and PowerPC say -m32, s390
    says -m31, aarch64 and riscv say -mabi=ilp32.  The runner knows
    the toolchain's target and resolves it; see
    gab.runner.data_model_flags."""

    requires: Tuple[Requirement, ...] = ()
    skip_reason: Optional[str] = None
    """Set by the adapter when it already knows this cannot run, e.g.
    a Windows-only test case.  The runner also sets it when a
    requirement probe fails."""

    @property
    def fail_expectations(self) -> List[Expectation]:
        return [e for e in self.expectations if e.is_fail]

    @property
    def pass_expectations(self) -> List[Expectation]:
        return [e for e in self.expectations if not e.is_fail]

    def as_dict(self) -> dict:
        return {
            "name": self.name,
            "language": self.language,
            "lang_version": self.lang_version,
            "data_model": self.data_model,
            "commands": [
                {"sources": [str(s) for s in c.sources],
                 "compile_args": list(c.compile_args)}
                for c in self.commands
            ],
            "expectations": [e.as_dict() for e in self.expectations],
            "requires": [{"kind": r.kind, "value": r.value,
                          "packages": r.packages} for r in self.requires],
            "skip_reason": self.skip_reason,
        }


@dataclass(frozen=True)
class TestCase:
    """The suite's own unit of grouping.

    Owns sources but makes no claim by itself: the claims live on its
    variants, because two variants of one test case can expect
    opposite things.
    """

    suite: str
    name: str
    variants: Tuple[Variant, ...] = ()
    category: Optional[str] = None
    description: Optional[str] = None

    def sources(self) -> List[Path]:
        seen, out = set(), []
        for v in self.variants:
            for c in v.commands:
                for s in c.sources:
                    if s not in seen:
                        seen.add(s)
                        out.append(s)
        return out

    def as_dict(self) -> dict:
        return {
            "suite": self.suite,
            "name": self.name,
            "category": self.category,
            "description": self.description,
            "variants": [v.as_dict() for v in self.variants],
        }


# -- convenience for the simple suites -----------------------------------

def single_file_case(
    suite: str, name: str, source: Path, *,
    vulnerable: bool, cwe: Optional[int] = None,
    category: Optional[str] = None, lines: Sequence[int] = (),
    compile_args: Sequence[str] = (), language: str = "c",
    requires: Sequence[Requirement] = (),
) -> TestCase:
    """Build the one-file, one-variant, one-expectation shape.

    BenchProctor and CASTLE are entirely this, and keeping it a
    one-liner is what stops the new model from making the simple
    suites worse.  A vulnerable file becomes one `fail` expectation
    whose acceptable locations are the ground-truth lines (empty when
    the suite has none, meaning "anywhere in this file"); a clean file
    becomes one `pass` expectation over the whole variant.
    """
    locs = tuple(Location(str(source), n) for n in lines)
    if vulnerable:
        expectation = Expectation(kind=FAIL, cwe=cwe, locations=locs,
                                  category=category)
    else:
        expectation = Expectation(kind=PASS, cwe=cwe, locations=(),
                                  category=category)
    variant = Variant(
        name="",
        commands=(Command(sources=(source,),
                          compile_args=tuple(compile_args)),),
        expectations=(expectation,),
        language=language,
        requires=tuple(requires),
    )
    return TestCase(suite=suite, name=name, variants=(variant,),
                    category=category)


def content_hash(cases: Sequence[TestCase]) -> str:
    """Hash of the exact test data a run was executed against.

    Covers each case's identity, its variants' commands and
    expectations, and the bytes of every source file -- so that two
    runs are comparable only if they really saw the same tests.
    """
    h = hashlib.sha256()
    for case in sorted(cases, key=lambda c: c.name):
        h.update(case.name.encode())
        h.update(repr(case.as_dict()).encode())
        for src in case.sources():
            try:
                with open(src, "rb") as f:
                    h.update(hashlib.sha256(f.read()).digest())
            except OSError:
                h.update(b"<unreadable>")
    return h.hexdigest()
