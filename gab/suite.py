# SPDX-License-Identifier: MIT
# Copyright (c) 2026 David Malcolm
# SPDX-FileContributor: Claude Opus 5 (Anthropic), AI assistant
"""Suite abstraction.

A *suite* is a named collection of single-file test cases, each carrying
"ground truth": whether the file contains a flaw, which CWE, and (if the
suite records it) which lines.

Suites differ in the shape of their ground truth.  BenchProctor knows only
"this file is/isn't vulnerable, in this category"; CASTLE additionally
pins down the offending lines.  `TestCase` is the union: `lines` is empty
when a suite has no line-level truth, and scorers must cope with that.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

from gab.model import TestCase as ModelTestCase
from gab.model import Variant as ModelVariant
from typing import Dict, List, Optional, Sequence, Type


class Suite:
    """Base class for suite adapters."""

    name: str = "<unnamed>"

    def __init__(self, root: Path, options: Optional[dict] = None):
        self.root = Path(root).expanduser().resolve()
        self.options = dict(options or {})
        if not self.root.is_dir():
            raise FileNotFoundError(
                f"suite {self.name!r}: checkout not found at {self.root}"
            )

    def version(self) -> str:
        """Human-readable version of the *data*, so a run can be tied to the
        exact ground truth it was scored against."""
        raise NotImplementedError

    #: Rough cost, so that `gab run` can offer "everything quick".
    #: Per suite rather than per test case: that covers the real use
    #: (laptop loop vs compile-farm run) and costs nothing.
    speed: str = "fast"

    def test_cases(self) -> List["ModelTestCase"]:
        """The suite's test cases, in the model of DATA-MODEL.md.

        Adapters that have nothing but single-file cases can build
        these with `gab.model.single_file_case` and ignore variants
        entirely.
        """
        raise NotImplementedError

    def variants(self, case: "ModelTestCase",
                 langs: Optional[Sequence[str]] = None) -> List["ModelVariant"]:
        """Which variants of `case` to run, given the requested
        language versions.

        The adapter is the only thing that knows a test case's axes --
        Juliet's OMITGOOD/OMITBAD, or that a case cannot be built as
        C23 because it defines `true` -- so selection lives here
        rather than in the runner.  The default keeps every variant
        whose language version was asked for, which is right for
        suites with a single variant per case.
        """
        if not langs:
            return list(case.variants)
        wanted = {l.strip() for l in langs if l.strip()}
        out = [v for v in case.variants
               if v.lang_version is None or v.lang_version in wanted]
        return out

    def cwe_parents(self) -> Dict[int, List[int]]:
        """Optional CWE hierarchy shipped with the suite: child -> parents."""
        return {}

    def cwe_names(self) -> Dict[int, str]:
        """Optional CWE -> human-readable name, if the suite ships them.

        Used for hover help in HTML, so a reader need not remember what
        CWE-nnn means.  Only suite-supplied names are used; we do not
        guess at them.
        """
        return {}

    def out_of_scope_categories(self) -> List[str]:
        """Categories -fanalyzer does not attempt, and never will.

        Listing a whole category as a false negative is noise, not a
        finding: GCC's analyzer has nothing to say about SQL injection
        or weak ciphers, so those tests are not "areas for improvement"
        in any useful sense.  Reports that are about improving the
        analyzer skip these by default.

        Scoring does *not* skip them automatically -- a score silently
        computed over a subset would be misleading, and comparability
        with published numbers depends on saying which categories were
        counted.  Pass --skip-category there, as the suite's own
        scorers expect.
        """
        return []

    # -- helpers for subclasses ------------------------------------------

    def _git_describe(self) -> Optional[str]:
        """Best-effort revision of the suite checkout, for provenance."""
        try:
            out = subprocess.run(
                ["git", "-C", str(self.root), "rev-parse", "--short", "HEAD"],
                capture_output=True, text=True, timeout=10,
            )
            if out.returncode == 0:
                return out.stdout.strip()
        except (OSError, subprocess.SubprocessError):
            pass
        return None


_REGISTRY: Dict[str, Type[Suite]] = {}


def register(cls: Type[Suite]) -> Type[Suite]:
    _REGISTRY[cls.name] = cls
    return cls


def suite_names() -> List[str]:
    _load_builtin()
    return sorted(_REGISTRY)


def get_suite(name: str, root: Path, options: Optional[dict] = None,
              label: Optional[str] = None) -> Suite:
    """Instantiate a suite adapter.

    `name` selects the adapter; `label` is what this particular instance
    is called in run directories and reports.  They differ when the same
    adapter is configured twice -- two BenchProctor releases side by
    side, say -- which a config entry requests with "adapter": "<name>".
    """
    _load_builtin()
    try:
        cls = _REGISTRY[name]
    except KeyError:
        raise KeyError(
            f"unknown suite adapter {name!r}; "
            f"known: {', '.join(sorted(_REGISTRY))}"
        ) from None
    suite = cls(root, options)
    if label and label != cls.name:
        # Shadow the class attribute on this instance only; the registry
        # still keys off the adapter's own name.
        suite.name = label
    return suite


_loaded = False


def _load_builtin() -> None:
    global _loaded
    if _loaded:
        return
    _loaded = True
    # sard.py supersedes the original itc.py, which is kept
    # unimported until its remaining suites are ported.
    from gab.suites import benchproctor, castle, juliet, sard, svcomp  # noqa: F401
