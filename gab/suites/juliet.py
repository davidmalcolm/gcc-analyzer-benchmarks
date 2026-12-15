# SPDX-License-Identifier: MIT
# Copyright (c) 2026 David Malcolm
# SPDX-FileContributor: Claude Code (Anthropic), AI assistant
"""Juliet C/C++ Test Suite v1.3.1 (SARD, "with extra support" release).

https://samate.nist.gov/SARD/test-suites

Download:
  https://samate.nist.gov/SARD/downloads/test-suites/2022-08-11-juliet-c-cplusplus-v1-3-1-with-extra-support.zip
  sha256 331b288f17ea95076d76e7bcc1d0e307f9e78241b16e744340213c8e2986919a
and point the config at a directory containing an unzipped copy:
  unzip 2022-08-11-juliet-c-cplusplus-v1-3-1-with-extra-support.zip \
    -d 2022-08-11-juliet-c-cplusplus-v1-3-1-with-extra-support

The distribution is one directory per test case (<SARD-id>-v<version>/),
each holding its sources under src/testcases/ plus a private copy of
src/testcasesupport/, a per-case Makefile, and the SARD ground truth.
Ground truth is aggregated at the top level in sarifs.json: a
{"testCases": [{"identifier": ..., "sarif": {"runs": [...]}}]} object,
which is the shape gab.suites.sard.SardSuite already reads for ITC and
SARD-89.  Every test case is "mixed" (good and bad flows in the same
sources), every result is a flaw (kind "fail"); there are no pass
markers, so the false-positive measure comes from the variant split
below rather than from the manifest.

Each test case becomes two variants, per DATA-MODEL.md:

* "omitgood"  (-DOMITGOOD): the good code is compiled out, leaving the
  flawed flow.  The manifest's flaw lines become fail expectations:
  a finding at any of a result's locations is a true positive.
* "omitbad"   (-DOMITBAD): the flawed code is compiled out, leaving
  only the fixed code.  One whole-variant pass expectation: *any*
  finding in this variant is a false positive.  This is Juliet's own
  convention (build twice; detect in the bad build, silence in the
  good one), and mirrors how SV-COMP's embedded Juliet splits its
  _bad/_good tasks.

A SARIF result may carry several locations: the CWE-617 cases mark
both the bad source and the sink of the same flaw.  Those are
*alternatives* (anyOf), so they become one expectation with several
acceptable sites -- unlike ITC, where each location is an independent
defect and becomes its own expectation.

Multi-file cases (flow variants 22, 53, 61, 66: sources in one TU,
sinks in another) are kept as one test case, one command per source
file: -fanalyzer works per translation unit, and the cross-TU flow is
invisible to it by construction (the LTO motivation in DATA-MODEL.md).
The support files (io.c, std_thread.c, ...) are never compiled -- they
are identical across all 64k cases and only matter at link time, which
gab never does -- but testcasesupport is on the include path.

Cases that cannot run are enumerated anyway, so their absence is
visible rather than silent: Windows-only cases (w32 in the source
name) skip with a reason, and the C++ test cases skip until -fanalyzer
gains C++ support.

A curated smoke subset is available for laptop-scale iteration, where
a full run is ~109k commands.  Configure a second suite entry with the
same path and adapter plus a "sample_per_cwe" option:

  "juliet-smoke": {"path": "...", "adapter": "juliet",
                   "sample_per_cwe": 8}

which keeps N cases per CWE family, spread deterministically across
flow variants, so the laptop and the compile farm see the same
subset.  The C and C++ strata are sampled separately, so the smoke
subset keeps its full analyzable size while still exercising the
C++ skip path.
"""

from __future__ import annotations

import os
import re
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Optional, Sequence

from gab.model import (FAIL, PASS, Command, Expectation, Location,
                       TestCase, Variant)
from gab.suites.sard import SardSuite
from gab.suite import register

SKIP_W32 = "Windows-only test case (w32)"
SKIP_CPP = "-fanalyzer has no C++ support yet"

#: The templates predate GCC 14, where implicit-function-declaration,
#: int-conversion and incompatible-pointer-types became errors.  Most
#: visibly, the CWE-242 family's premise is calling gets(), which
#: modern glibc no longer declares at all.  Downgrade to warnings so
#: the analyzer gets to run on the code, as svcomp.py does.  The two
#: GCC 14+ newcomers use the plain -Wno- spelling: unknown -Wno-
#: options are silently ignored by older compilers, whereas the
#: -Wno-error= form of an unknown option is a hard error pre-GCC 14.
#: Silencing them costs nothing here -- they are front-end warnings,
#: and only analyzer findings are scored.
GCC14_DOWNGRADES = (
    "-Wno-error=implicit-function-declaration",
    "-Wno-error=int-conversion",
    "-Wno-error=incompatible-pointer-types",
    "-Wno-implicit-int",
    "-Wno-return-mismatch",
)

#: Categories -fanalyzer does not attempt, from the triage of the smoke
#: run runs/20261214-144228-system-juliet-smoke (system GCC 16.2.1,
#: triaged 2026-12-14).  Every category below was SILENT there -- zero
#: true positives, zero false positives -- and silent for a reason that
#: is about what the analyzer is rather than what it happened to miss.
#: The list is deliberately conservative: borderline categories are
#: left out so that they stay visible as false negatives.  As of that
#: triage the borderlines are: Integer Overflow, Integer Underflow,
#: Assignment of Fixed Address to Pointer, and Improper Initialization.
#: Categories the analyzer does detect (Use After Free, Memory Leak,
#: the file-descriptor categories, ...) are of course not listed, even
#: where a single flow variant happened to stay silent.
OUT_OF_SCOPE = (
    # Code-quality and compiler-warning territory: correct, semantics-
    # preserving code that -Wall-family warnings and style checkers
    # police, not a memory-safety analyzer.
    "Unused Variable",
    "Poor Code Quality",
    "Comparing Instead of Assigning",
    "Assigning Instead of Comparing",
    "Incorrect Block Delimitation",
    "Omitted Break Statement in Switch",
    "Missing Default Case in Switch",
    "Use of Incorrect Operator",
    "Suspicious Comment",
    # The -Wformat/-Wconversion domains and close kin: the analyzer
    # models what the code does, not whether the types or the call
    # shape were what the author meant.
    "Incorrect Conversion Between Numeric Types",
    "Numeric Truncation Error",
    "Unsigned To Signed Conversion Error",
    "Function Call With Incorrect Number of Arguments",
    "Function Call With Incorrect Variable or Reference as Argument",
    "Use of sizeof() on a Pointer Type",
    "Incorrect Pointer Scaling",
    "Addition of Data Structure Sentinel",
    # In bounds on every mainstream ABI: the write lands exactly on
    # intSecond; the defect is a portability assumption, not a
    # target-visible memory error.
    "Reliance on Data Memory Layout",
    # API and semantic policy: whether a result was checked, a path
    # trusted, or a cleanup completed is a policy question about the
    # program's intent, not a memory-safety defect the analyzer can
    # see.  Borderline: "Use of Inherently Dangerous Function" is
    # listed, though its cases are silent because of the incidental
    # gets() calls, which gets() modeling could in principle catch.
    "Use of Inherently Dangerous Function",
    "Untrusted Search Path",
    "Insecure Temporary File",
    "Unchecked Return Value",
    "Unchecked Error Condition",
    "Incorrect Check of Return Value",
    "Detection of Error Condition Without Action",
    "Incomplete Cleanup",
    # The analyzer has embryonic "infoleak" machinery
    # (-Wanalyzer-exposure-through-uninit-copy, via
    # region_model::maybe_complain_about_infoleak, plugin-gated), but
    # it detects *uninitialized* bytes crossing a trust boundary
    # (CWE-200-shaped).  Catching this suite's "print an initialized
    # env var" flaw would additionally need a notion of sensitive
    # sources -- the dual of taint -- which does not exist yet.
    "Information Exposure Through Environment Variables",
    "Multiple Binds to the Same Port",
    # Would need a "tainted loop bound" consumer check that no tool
    # family has agreed on: every CWE-400 shape here sinks via an
    # attacker-controlled for-loop bound (printLine/fwrite/sleep),
    # not a tainted size arg -- verified that even direct tainted
    # fwrite sizes do not fire, as glibc's fwrite carries no access
    # attribute.  Contrast CWE-134/78, which are blocked only on
    # taint seeding (PR analyzer/129555) against canonical sinks.
    "Resource Exhaustion",
    # Same attacker-controlled-loop-bound shape as CWE-400 above.
    "Unchecked Input For Loop Condition",
    # Intent and race detection: deciding that code is malicious
    # (malware, time bombs, trapdoors) or reasoning about interleaving
    # needs a model of the attacker's or scheduler's intent that a
    # per-function static analyzer does not have.
    "Embedded Malicious Code",
    "Logic Time Bomb",
    "Trapdoor",
    "Race Condition Within a Thread",
    "Signal Handler Race Condition",
    "Time-of-Check Time-Of-Use Race Condition",
    "Improper Locking",
    "Unlock Of Resource That Is Not Locked",
)

# Deliberately *not* out of scope, though silent in the triage run:
# "Uncontrolled Format String" (CWE-134) and "OS Command Injection"
# (CWE-78) are taint-consumer checks in exactly the mold of the
# existing -Wanalyzer-tainted-* family -- recv()-derived data reaching
# fprintf's format argument, and an execl() argument.  Their silence
# is a consequence of taint being seeded only from fread (PR
# analyzer/129555), not a property of the weakness class, so they
# stay scored as visible false negatives -- and the trend series
# will show the win when the taint work lands.


@register
class Juliet(SardSuite):
    """Juliet C/C++ v1.3.1, as distributed by SARD."""

    name = "juliet"
    speed = "slow"

    MANIFEST = Path("sarifs.json")

    #: std_testcase.h does `#define true 1` for C, which is invalid
    #: under C23; pin the language version the suite was written for.
    COMPILE_ARGS: Sequence[str] = ("-std=gnu17",) + GCC14_DOWNGRADES

    def __init__(self, root: Path, options=None):
        super().__init__(root, options)
        self._creation_date = self.manifest.get("creationDate")
        self._cwe_names: Optional[Dict[int, str]] = None
        self._cases: Optional[List[TestCase]] = None

    # -- the adapter's own shape ----------------------------------------

    def version(self) -> str:
        return str(self._creation_date or "?")

    def cwe_names(self) -> Dict[int, str]:
        if self._cwe_names is None:
            names: Dict[int, str] = {}
            for entry in self.manifest.get("testCases") or []:
                for run in (entry.get("sarif") or {}).get("runs") or []:
                    for tax in run.get("taxonomies") or []:
                        for taxon in tax.get("taxa") or []:
                            tid = taxon.get("id")
                            nm = taxon.get("name")
                            if isinstance(tid, str) and tid.isdigit() and nm:
                                names[int(tid)] = nm
            self._cwe_names = names
        return dict(self._cwe_names)

    def test_cases(self) -> List[TestCase]:
        if self._cases is None:
            cases = self._enumerate()
            per_family = self.options.get("sample_per_cwe")
            if per_family:
                cases = self._sample(cases, int(per_family))
            self.cwe_names()  # cache while the manifest is still loaded
            self._cases = cases
            # The parsed manifest is ~800 MiB of Python objects and is
            # no longer needed: everything downstream works from the
            # TestCase objects.  Let it go.
            self.manifest = None
        return self._cases

    def _enumerate(self) -> List[TestCase]:
        out: List[TestCase] = []
        for entry in self.manifest.get("testCases") or []:
            case = self._case_of(entry)
            if case is not None:
                out.append(case)
        return out

    def _resolve(self, ident: str, uri: str) -> Path:
        """Absolute path of a manifest URI.

        sarifs.json prefixes every URI with the test case's identifier
        ("109524-v1.0.0/src/..."); the per-case manifest.sarif files do
        not ("src/...").  Strip the prefix when present so either form
        resolves the same way.
        """
        prefix = f"{ident}/"
        if uri.startswith(prefix):
            uri = uri[len(prefix):]
        return self.root / ident / uri

    def _case_of(self, entry: dict) -> Optional[TestCase]:
        ident = entry.get("identifier") or "?"
        runs = (entry.get("sarif") or {}).get("runs") or []
        if not runs:
            return None
        run = runs[0]
        props = run.get("properties") or {}
        lang = props.get("language") or "c"

        # Split the artifacts into test-case sources and support files.
        # The support code (io.c, std_thread.c, the headers) is never
        # compiled: it is identical across every test case, matters
        # only at link time, and gab never links.
        sources: List[Path] = []
        include_dirs = set()
        for artifact in run.get("artifacts") or []:
            uri = (artifact.get("location") or {}).get("uri")
            if not uri:
                continue
            path = self._resolve(ident, uri)
            if path.suffix in (".h", ".hpp"):
                include_dirs.add(path.parent)
            elif "/testcases/" in uri and path.suffix in (".c", ".cpp",
                                                          ".cc", ".cxx"):
                sources.append(path)
        if not sources:
            return None

        name = os.path.commonprefix([p.stem for p in
                                     sorted(sources)]).rstrip("_")
        category = self._category(run, name)
        primary_cwe = self._primary_cwe(run, category)
        includes = []
        for d in sorted(include_dirs):
            includes += ["-I", str(d)]

        if lang != "c":
            # Out of scope until -fanalyzer gains C++ support; the
            # cases are enumerated so the skip count is visible.
            return TestCase(
                suite=self.name, name=name,
                variants=(Variant(name="", language="c++",
                                  skip_reason=SKIP_CPP),),
                category=category)

        skip = SKIP_W32 if any("w32" in p.name for p in sources) else None
        args = tuple(self.COMPILE_ARGS) + tuple(includes)
        og_commands = tuple(
            Command(sources=(p,), compile_args=args + ("-DOMITGOOD",))
            for p in sorted(sources))
        ob_commands = tuple(
            Command(sources=(p,), compile_args=args + ("-DOMITBAD",))
            for p in sorted(sources))
        fail_exps = self._expectations(run, ident, category)

        return TestCase(
            suite=self.name, name=name,
            variants=(
                # -DOMITGOOD: only the flawed flow remains.  One fail
                # expectation per manifest result; its locations are
                # alternatives.
                Variant(name="omitgood", commands=og_commands,
                        expectations=tuple(fail_exps),
                        language="c", skip_reason=skip),
                # -DOMITBAD: only the fixed code remains.  One
                # whole-variant pass expectation: any finding here is
                # a false positive.
                Variant(name="omitbad", commands=ob_commands,
                        expectations=(Expectation(kind=PASS,
                                                  cwe=primary_cwe,
                                                  category=category),),
                        language="c", skip_reason=skip),
            ),
            category=category)

    # -- helpers ----------------------------------------------------------

    def _category(self, run: dict, name: str) -> Optional[str]:
        """CWE family name from the description's first line.

        86 of the 64k test cases have no "CWE: NNN Name" line: SARD
        seems to have regenerated their descriptions as plain prose
        ("Unused function declaration", "Return of local buffer
        address to local buffer"), which used to drop them into the
        "(uncategorised)" grab-bag.  Fall back to the family part of
        the test case's name, which follows Juliet's own
        "CWE561_Dead_Code__<flaw>_<flow>" naming.  Verified against
        the whole manifest (2026-12-14): that spelling matches the
        description-line name for every CWE where both spellings
        exist.  The one divergence, CWE-397 ("Throw Generic Exception"
        vs the description line's "Declaration of Throws for Generic
        Exception"), only affects C++ cases that skip anyway.
        """
        desc = (run.get("properties") or {}).get("description") or ""
        m = re.match(r"CWE: \d+ (.+)", desc)
        if m:
            return m.group(1).strip()
        m = re.match(r"CWE\d+_(.+?)(?:__.*)?$", name)
        return m.group(1).replace("_", " ") if m else None

    def out_of_scope_categories(self) -> List[str]:
        return list(OUT_OF_SCOPE)

    def _primary_cwe(self, run: dict, category: Optional[str]) -> Optional[int]:
        m = re.match(r"CWE: (\d+)", (run.get("properties") or {})
                     .get("description") or "")
        if m:
            return int(m.group(1))
        for result in run.get("results") or []:
            cwe = self._cwe_of(result)
            if cwe:
                return cwe
        return None

    def _expectations(self, run: dict, ident: str,
                      category: Optional[str]) -> List[Expectation]:
        """One fail expectation per manifest *result*.

        A result's locations are alternatives -- the CWE-617 cases mark
        both the bad source and the sink of the one flaw, either of
        which a tool may reasonably report -- so they all become
        acceptable sites of a single expectation.  (ITC's multi-location
        results, by contrast, are several independent defects; see
        sard.py.)
        """
        out: List[Expectation] = []
        for result in run.get("results") or []:
            cwe = self._cwe_of(result)
            message = ((result.get("message") or {}).get("text") or "")[:200]
            locs = []
            for loc in result.get("locations") or []:
                phys = loc.get("physicalLocation") or {}
                uri = (phys.get("artifactLocation") or {}).get("uri")
                line = (phys.get("region") or {}).get("startLine")
                if uri:
                    locs.append(Location(str(self._resolve(ident, uri)),
                                         line))
            out.append(Expectation(kind=FAIL, cwe=cwe,
                                   locations=tuple(locs),
                                   category=category,
                                   message=message or None))
        return out

    # -- the smoke subset --------------------------------------------------

    def _sample(self, cases: List[TestCase], per_family: int) -> List[TestCase]:
        """N cases per CWE family, spread across flow variants.

        Deterministic, so every machine sees the same subset: within a
        family the cases are sorted by name and drawn round-robin from
        their flow-variant groups (the trailing _NN of the name), so
        the sample covers many flow shapes rather than an alphabetical
        clump of them.  C and C++ cases are sampled separately: the
        point of the subset is analyzable C cases, but a proportional
        slice of C++ keeps the skip count meaningful too.
        """
        strata: Dict[tuple, List[TestCase]] = defaultdict(list)
        for c in cases:
            is_c = any(v.language == "c" for v in c.variants)
            strata[(c.category or "?", "c" if is_c else "cpp")].append(c)

        out: List[TestCase] = []
        for key in sorted(strata):
            group = sorted(strata[key], key=lambda c: c.name)
            by_flow: Dict[int, List[TestCase]] = defaultdict(list)
            for c in group:
                m = re.search(r"_(\d+)$", c.name)
                by_flow[int(m.group(1)) if m else -1].append(c)
            flows = sorted(by_flow)
            picked = rounds = 0
            while picked < per_family and any(by_flow.values()):
                bucket = by_flow[flows[rounds % len(flows)]]
                rounds += 1
                if not bucket:
                    continue
                out.append(bucket.pop(0))
                picked += 1
        return out
