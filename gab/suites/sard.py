# SPDX-License-Identifier: MIT
# Copyright (c) 2026 David Malcolm
# SPDX-FileContributor: Claude Opus 5 (Anthropic), AI assistant
"""Suites unpacked from a SARD archive.

https://samate.nist.gov/SARD/test-suites

A SARD download contains a `manifest.sarif` or a `sarifs.json`:
a JSON object with a `testCases` array, each entry carrying an
`identifier` and a `sarif` log describing that test case's
sources and ground truth.

The ground truth is SARIF, which maps onto the model directly:

* one SARD test case          -> one TestCase
* each `.c` artifact          -> one Command in its variant
* each location of each result -> one Expectation

and SARIF's own `result.kind` gives the polarity for free:

* `kind` absent (SARIF's default, "fail") -> a flaw is here
* `kind: "pass"`                          -> deliberately *not* a flaw;
                                             reporting here is a false
                                             positive

That last point dissolves what the first ITC adapter called the
"mixed" problem.  A test case's `state` property (good/bad/mixed) is
just a summary of which kinds appear, so "mixed" is simply a case
holding both polarities and needs no special handling.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Optional, Sequence

from gab.model import (FAIL, PASS, Command, Expectation, Location, TestCase,
                       Variant)
from gab.suite import Suite, register


class SardSuite(Suite):
    """Base for suites unpacked from a SARD archive."""

    MANIFEST = Path("manifest.sarif")

    #: Flags every test case in this suite needs.  Subclasses override.
    COMPILE_ARGS: Sequence[str] = ()

    def __init__(self, root: Path, options=None):
        super().__init__(root, options)
        self.manifest_path = self.root / self.MANIFEST
        if not self.manifest_path.is_file():
            raise FileNotFoundError(
                f"{self.name}: expected {self.MANIFEST} under {self.root}")
        with open(self.manifest_path, encoding="utf-8") as f:
            self.manifest = json.load(f)

    def version(self) -> str:
        rev = self.manifest.get("creationDate") or "?"
        return str(rev)

    # -- ground truth ----------------------------------------------------

    @staticmethod
    def _cwe_of(result: dict) -> Optional[int]:
        """CWE from `taxa`, falling back to the ruleId."""
        for taxon in result.get("taxa") or []:
            tid = taxon.get("id")
            if isinstance(tid, str) and tid.isdigit():
                return int(tid)
        m = re.match(r"CWE-(\d+)", str(result.get("ruleId") or ""))
        return int(m.group(1)) if m else None

    def _expectations(self, run: dict) -> List[Expectation]:
        """One expectation per *location* of each result.

        A SARD result may carry many locations -- ITC's CWE-1335 case
        has 15 in one file -- and each is an independent defect, so
        each becomes its own expectation rather than one expectation
        with fifteen alternatives.
        """
        out: List[Expectation] = []
        for result in run.get("results") or []:
            kind = result.get("kind") or FAIL     # SARIF's default
            cwe = self._cwe_of(result)
            message = ((result.get("message") or {}).get("text") or "")[:200]
            for loc in result.get("locations") or []:
                phys = loc.get("physicalLocation") or {}
                uri = (phys.get("artifactLocation") or {}).get("uri")
                line = (phys.get("region") or {}).get("startLine")
                if not uri:
                    continue
                out.append(Expectation(
                    kind=PASS if kind == PASS else FAIL,
                    cwe=cwe,
                    locations=(Location(str(self.root / uri), line),),
                    category=self._category(run),
                    message=message or None,
                ))
        return out

    @staticmethod
    def _category(run: dict) -> Optional[str]:
        desc = (run.get("properties") or {}).get("description") or ""
        m = re.match(r"Defect Type: (.+)", desc)
        return m.group(1).strip() if m else None

    # -- sources ---------------------------------------------------------

    def _commands(self, run: dict) -> List[Command]:
        """One command per C source file.

        Every `.c` artifact is compiled, including the `_main.c`
        drivers: `-fanalyzer` works a translation unit at a time, so
        compiling them separately is what it is designed for, and the
        driver is real code that can carry findings of its own.  The
        previous adapter guessed which single file was "the real one"
        and discarded any test case where the guess was ambiguous.

        Headers are not compiled, but their directories become `-I`.
        """
        sources, include_dirs = [], set()
        for artifact in run.get("artifacts") or []:
            uri = (artifact.get("location") or {}).get("uri")
            if not uri:
                continue
            path = Path(uri)
            if path.suffix in (".c", ".cpp", ".cc"):
                sources.append(path)
            elif path.suffix in (".h", ".hpp"):
                include_dirs.add(path.parent)

        args = list(self.COMPILE_ARGS)
        for d in sorted(include_dirs):
            args += ["-I", str(self.root / d)]
        return [Command(sources=(self.root / s,), compile_args=tuple(args))
                for s in sorted(sources)]

    # -- assembly --------------------------------------------------------

    def test_cases(self) -> List[TestCase]:
        out: List[TestCase] = []
        for entry in self.manifest.get("testCases") or []:
            name = entry.get("identifier") or "?"
            sarif = entry.get("sarif") or {}
            variants: List[Variant] = []
            category = None
            for run in sarif.get("runs") or []:
                commands = self._commands(run)
                expectations = self._expectations(run)
                category = category or self._category(run)
                if not commands:
                    continue
                variants.append(Variant(
                    name="",
                    commands=tuple(commands),
                    expectations=tuple(expectations),
                    language="c",
                ))
            if variants:
                out.append(TestCase(suite=self.name, name=name,
                                    variants=tuple(variants),
                                    category=category))
        return out

    def cwe_names(self) -> Dict[int, str]:
        """Names from the manifest's taxonomies, where present."""
        names: Dict[int, str] = {}
        for entry in self.manifest.get("testCases") or []:
            for run in (entry.get("sarif") or {}).get("runs") or []:
                for tax in run.get("taxonomies") or []:
                    for taxon in tax.get("taxa") or []:
                        tid = taxon.get("id")
                        nm = taxon.get("name") or taxon.get("shortDescription")
                        if isinstance(nm, dict):
                            nm = nm.get("text")
                        if isinstance(tid, str) and tid.isdigit() and nm:
                            names[int(tid)] = nm
        return names


@register
class Itc(SardSuite):
    """ITC-Benchmarks, SARD test suite 104.

    https://samate.nist.gov/SARD/test-suites/104

    Download:
      https://samate.nist.gov/SARD/downloads/test-suites/2016-09-12-itc-benchmarks.zip
      sha256 7940a898b8a0159239e1687e5af0a3db220a2b6fdc8811a87d01e4b6a62f6514
    and point the config at a directory containing an unzipped copy:
      unzip 2016-09-12-itc-benchmarks.zip -d 2016-09-12-itc-benchmarks-unzipped

    The test cases are Copyright (c) 2012-2014, under the BSD License.
    See Shin'ichi Shiraishi, Veena Mohan and Hemalatha Marimuthu,
    "Test Suites for Benchmarks of Static Analysis Tools", ISSRE'15,
    doi:10.1109/ISSREW.2015.7392027.  SARD obtained these from
    https://github.com/regehr/itc-benchmarks and added the SARIF
    ground-truth labelling.
    """

    name = "itc"
    speed = "fast"

    COMPILE_ARGS = (
        "-std=gnu11",
        # 199275-v1.0.0 deliberately assigns an int to a pointer; GCC 14
        # made that an error, which would stop the analyzer ever seeing
        # the defect under test.
        "-Wno-int-conversion",
    )

@register
class Sard89(SardSuite):
    """'A Taxonomy of Buffer Overflows' (SARD testsuite 89)

    https://samate.nist.gov/SARD/test-suites/89

    Download:
      https://samate.nist.gov/SARD/downloads/test-suites/2014-06-08-a-taxonomy-of-buffer-overflows.zip
      sha256 79ab9203a8e66271ad623a9feef19c32a6a10e2cebbdf54fd3c4d7c01cad6e80
    and point the config at a directory containing an unzipped copy:
      unzip 2014-06-08-a-taxonomy-of-buffer-overflows.zip -d 2014-06-08-a-taxonomy-of-buffer-overflows-unzipped
    """

    name = "sard-89"
    speed = "fast"

    COMPILE_ARGS = (
    )

    def __init__(self, root: Path, options=None):
        self.MANIFEST = Path('sarifs.json')
        super().__init__(root, options)
