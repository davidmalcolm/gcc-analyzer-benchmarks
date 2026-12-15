# SPDX-License-Identifier: MIT
# Copyright (c) 2026 David Malcolm
# SPDX-FileContributor: Claude Opus 5 (Anthropic), AI assistant
"""SV-COMP's C benchmarks.

https://gitlab.com/sosy-lab/benchmarking/sv-benchmarks
https://sv-comp.sosy-lab.org/

A task is a YAML file naming its input, the properties it is expected
to satisfy or violate, and how to build it:

    format_version: '2.0'
    input_files: 'array-realloc-1.i'
    properties:
      - property_file: ../properties/valid-memsafety.prp
        expected_verdict: false
        subproperty: valid-free
    options:
      language: C
      language_version: c99
      data_model: ILP32

This is a third shape of ground truth, after BenchProctor's
file-level labels and SARD's located SARIF results: a **claim about
the whole program with no line number**.  It is why an expectation
may name a set of acceptable CWEs -- with no location to pin it down,
the weakness family is the only thing separating "found the bug" from
"found a different bug".

Scope
-----

Only properties `-fanalyzer` actually attempts are scored by default:

    valid-memsafety   valid-free / valid-deref / valid-memtrack
    valid-memcleanup  all memory released before exit

`unreach-call` (half the suite), `termination`, `no-data-race` and
the `coverage-*` properties are test-generation and reachability
targets, not analyzer territory.  `no-overflow` is excluded for a
different reason: 6,156 of its 9,278 tasks carry no `expected_verdict`
at all, so their ground truth is unknown rather than "clean".

Set `properties` in the suite's config entry to widen this.  With
`properties: "all"` every task becomes a variant, and those whose
property we cannot score carry **no expectations** -- they still run,
so an ICE or a timeout is still caught, but they contribute nothing
to the confusion matrix.  That is a deliberate crash sweep, best run
on a big machine rather than in a laptop loop.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence

from gab.model import (FAIL, PASS, Command, Expectation, TestCase,
                       Variant)
from gab.suite import Suite, register

#: SV-COMP property -> the CWEs a GCC finding must relate to in order
#: to count as having found it.  Relatedness is used, not equality, so
#: a child or parent of these also counts (see gab.cwe).
PROPERTY_CWES: Dict[str, tuple] = {
    # G valid-free: no invalid or repeated deallocation.
    "valid-free": (415, 416, 590, 761),
    # G valid-deref: every dereference is of valid memory.
    "valid-deref": (476, 125, 787, 824, 416),
    # G valid-memtrack: no memory is leaked.
    "valid-memtrack": (401,),
    # The property as a whole, when the task does not say which part.
    "valid-memsafety": (415, 416, 590, 761, 476, 125, 787, 824, 401),
    # All allocated memory is released before exit.
    "valid-memcleanup": (401, 775),
}

#: GCC 14 promoted these to errors.  SV-COMP's tasks are largely
#: CIL-generated or derived from old kernel sources and trip them
#: routinely -- 12% of a stratified sample failed to compile on
#: nothing else.  Downgrading them back to warnings is what lets the
#: analyzer see the code at all, and none of them is the property
#: under test here (unlike CASTLE, where a couple of tests *are* the
#: int-conversion).  `-std=` does not control these; the defaults
#: changed independently of it.  The two GCC 14+ newcomers use the
#: plain -Wno- spelling: unknown -Wno- options are silently ignored
#: by older compilers, whereas the -Wno-error= form of an unknown
#: option is a hard error pre-GCC 14.
GCC14_DOWNGRADES = (
    "-Wno-error=implicit-function-declaration",
    "-Wno-error=int-conversion",
    "-Wno-error=incompatible-pointer-types",
    "-Wno-implicit-int",
    "-Wno-return-mismatch",
)

DEFAULT_PROPERTIES = ("valid-memsafety", "valid-memcleanup")

#: Directories to leave out.  Empty by default: SV-COMP's Juliet
#: tasks are worth running.
#:
#: 90% of the memory-safety tasks here are Juliet 1.3, preprocessed
#: and relabelled by ISPRAS (see c/Juliet_Test/README.md), and
#: SV-COMP has already done most of what a Juliet adapter would have
#: to: the good/bad split is materialised as separate `_good` and
#: `_bad` tasks, the sources are self-contained so there is no
#: testcasesupport to wire up and no Windows-only cases to skip, and
#: the 924 multi-translation-unit cases are merged into single files,
#: so the cross-TU flows are analysable without LTO.
#:
#: What is lost is the per-flaw line numbers: SV-COMP states a
#: whole-program verdict, so a miss says "unsafe somewhere" rather
#: than naming a line.  A dedicated Juliet adapter is still worth
#: having for that, and for the other 103 CWEs SV-COMP drops -- at
#: which point set `exclude_dirs: Juliet_Test` here to avoid
#: counting the same tests twice.
EXCLUDE_DIRS: tuple = ()

_PROPERTY_RE = re.compile(
    r"-\s*property_file:[^\n]*?([\w-]+)\.prp"
    r"((?:\n(?!\s*-\s*property_file)[^\n]*)*)")


def _scalar(text: str, key: str) -> Optional[str]:
    m = re.search(rf"^\s*{key}:\s*(.+?)\s*$", text, re.M)
    if not m:
        return None
    return m.group(1).strip().strip("'\"")


@register
class SvComp(Suite):
    """SV-COMP C tasks, scoped to the memory-safety properties."""

    name = "sv-comp"
    speed = "slow"

    SUBDIR = Path("c")

    def __init__(self, root: Path, options=None):
        super().__init__(root, options)
        self.base = self.root / self.SUBDIR
        if not self.base.is_dir():
            raise FileNotFoundError(
                f"{self.name}: expected {self.SUBDIR} under {self.root}")
        want = (self.options or {}).get("properties") or DEFAULT_PROPERTIES
        if isinstance(want, str):
            want = ("all",) if want == "all" else tuple(
                p.strip() for p in want.split(",") if p.strip())
        self.wanted = tuple(want)
        exclude = (self.options or {}).get("exclude_dirs")
        if exclude is None:
            exclude = EXCLUDE_DIRS
        elif isinstance(exclude, str):
            exclude = tuple(d.strip() for d in exclude.split(",")
                            if d.strip())
        self.exclude_dirs = tuple(exclude)
        self._cases: Optional[List[TestCase]] = None

    def version(self) -> str:
        rev = self._git_describe()
        return f"git-{rev}" if rev else "unknown"

    # -- parsing ---------------------------------------------------------

    def _properties(self, text: str) -> List[dict]:
        out = []
        for name, body in _PROPERTY_RE.findall(text):
            verdict = _scalar(body, "expected_verdict")
            out.append({
                "name": name,
                "verdict": verdict,
                "subproperty": _scalar(body, "subproperty"),
            })
        return out

    def _expectations(self, props: Sequence[dict]) -> List[Expectation]:
        """One expectation per scoreable property claim.

        A verdict of `false` means the program violates the property,
        so the analyzer ought to report it; `true` means it holds, so
        any report of that kind is a false positive.  A property with
        no verdict is not evidence either way and yields nothing --
        the task still runs, it just scores nothing.
        """
        out = []
        for p in props:
            if p["name"] not in PROPERTY_CWES:
                continue
            if p["verdict"] not in ("true", "false"):
                continue
            key = p["subproperty"] or p["name"]
            cwes = PROPERTY_CWES.get(key) or PROPERTY_CWES[p["name"]]
            out.append(Expectation(
                kind=FAIL if p["verdict"] == "false" else PASS,
                cwes=tuple(cwes),
                category=key,
                message=f"{p['name']} expected to be {p['verdict']}",
            ))
        return out

    def _scoreable(self, props: Sequence[dict]) -> bool:
        if "all" in self.wanted:
            return True
        return any(p["name"] in self.wanted for p in props)

    # -- assembly --------------------------------------------------------

    def test_cases(self) -> List[TestCase]:
        if self._cases is not None:
            return self._cases
        out: List[TestCase] = []
        for yml in sorted(self.base.rglob("*.yml")):
            try:
                text = yml.read_text(errors="replace")
            except OSError:
                continue
            if "input_files:" not in text:
                continue
            rel = yml.relative_to(self.base)
            if rel.parts and rel.parts[0] in self.exclude_dirs:
                continue
            props = self._properties(text)
            if not self._scoreable(props):
                continue

            raw = _scalar(text, "input_files")
            if not raw:
                continue
            sources = [yml.parent / f.strip().strip("'\"")
                       for f in raw.split(",") if f.strip()]
            if not all(s.is_file() for s in sources):
                continue

            lang_version = _scalar(text, "language_version") or "c99"
            data_model = _scalar(text, "data_model") or "LP64"
            # The data model is baked into these preprocessed
            # sources -- an ILP32 task spells out
            # `typedef unsigned int size_t;` -- so it must be built
            # that way or it is a different program.  Declare it and
            # let the runner find a spelling the toolchain accepts;
            # -m32 is an x86/PowerPC/SPARC option, not a universal one.
            args = [f"-std={lang_version}", *GCC14_DOWNGRADES]

            expectations = self._expectations(props)
            category = (expectations[0].category if expectations
                        else "unscored")
            out.append(TestCase(
                suite=self.name,
                name=str(yml.relative_to(self.base).with_suffix("")),
                category=category,
                description=_scalar(text, "description"),
                variants=(Variant(
                    name="",
                    commands=(Command(sources=tuple(sources),
                                      compile_args=tuple(args)),),
                    expectations=tuple(expectations),
                    language="c",
                    lang_version=lang_version,
                    data_model=data_model,
                ),),
            ))
        self._cases = out
        return out

    def out_of_scope_categories(self) -> List[str]:
        return ["unscored"]
