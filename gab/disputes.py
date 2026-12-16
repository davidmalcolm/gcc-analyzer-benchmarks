# SPDX-License-Identifier: MIT
# Copyright (c) 2026 David Malcolm
# SPDX-FileContributor: Claude Code (Anthropic), AI assistant
"""The disputes overlay: ground truth we disagree with, on the side.

Suites sometimes label tests in ways we cannot honestly score against,
and the disagreement itself is worth recording -- on the side, where
it cannot silently change a number.  This module implements the
"disputes" design from TODO.md:

* **Disputes apply to the scoring of a run, never to the run.**  A
  run records what the suite said, pinned by its content hash --
  data; the overlay is our commentary on it -- opinion, and opinions
  get revised.  Scoring-time application is what lets a revised
  overlay re-score old runs, which the trend series needs.

* **Annotate only, unless asked.**  `gab score` prints the suite's
  own number with an `N disputed` banner; nothing is excluded, no
  confusion-matrix cell moves.  `gab trend --apply-disputes` is
  where application lives: it re-scores each disputed expectation
  into the "the analyzer was right" cell (see trend.APPLIED_VERDICTS)
  and footnotes the first column where that changed a number, so
  the suite's own numbers are never more than one flag away.
  Applying to `gab score`'s own headline numbers -- with the
  macro-average, CASTLE Score and diff exit-code interactions --
  is deliberately still unimplemented.

* **One overlay file per suite adapter, committed to this repo**
  (gab/data/disputes/<adapter>.json), so it is reviewable, hashable
  for provenance, and available on a network-less test box.

* **The score output pins the overlay.**  The run is immutable and
  the overlay is not, so a score is only reproducible if it records
  which overlay produced it: the overlay's sha256 appears in `gab
  score --json`, the way the run manifest carries `content_hash`.

* **"Active" means consulted by this run**, not merely present in
  the overlay: a dispute against a test the run skipped, or that is
  not in a subset run, must not raise the banner, or the banner
  becomes background noise and stops being read.

* **Every entry carries a rationale** (and an upstream link and
  status where applicable).  If a disagreement cannot be written
  down that way, it is not a dispute -- it belongs in a matcher, an
  adapter override, or a scoring-policy discussion instead.

Two kinds of dispute exist, per TODO.md's taxonomy, and they are
kept distinct precisely because one is expected to disappear:

* ``mislabelled`` -- the suite's label is simply wrong (CASTLE's
  "not vulnerable" files with unchecked ``socket()`` fds).
  Reportable upstream; the disagreement is *temporary*.
* ``property-dispute`` -- the suite is right under its own property
  and so are we (SV-COMP's valid-memsafety vs C11 6.2.4 on dangling
  values, Juliet's omitbad builds whose "good" code genuinely leaks).
  Nobody will fix this; the disagreement is *permanent*.

Entries key on test name plus the expectation's content-derived id
(gab.model.Expectation.ident), at expectation granularity: two
variants of one test case can expect opposite things, and a dispute
may apply to only one of them.  When a test is present in a run but
the disputed expectation is not, the content has moved under the
dispute -- reported as a skew warning, never silently ignored.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Dict, List, Optional, Sequence

#: The two kinds of dispute, and the only two: TODO.md kinds 3-5
#: (configuration metadata, convention mismatches, real-but-different
#: bugs) are adapter overrides, matcher policy and scoring policy
#: respectively -- not per-test annotations.
KINDS = ("mislabelled", "property-dispute")

#: Where the committed overlays live.  Tests point this at a
#: temporary directory with $GAB_DISPUTES_DIR.
DEFAULT_DIR = Path(__file__).resolve().parent / "data" / "disputes"

#: Statuses an entry may declare.  Free-form beyond the convention
#: that "open" is the default and "fixed-upstream" means the
#: disagreement should have gone away.
STATUSES = ("open", "reported", "fixed-upstream", "withdrawn")


class DisputeError(ValueError):
    """A malformed overlay.  Overlays are committed data, so a broken
    one should fail loudly rather than be silently ignored."""


class Entry:
    """One disputed expectation."""

    def __init__(self, d: dict):
        try:
            self.test: str = d["test"]
            self.expectation: str = d["expectation"]
            self.kind: str = d["kind"]
            self.rationale: str = d["rationale"]
        except KeyError as missing:
            raise DisputeError(
                f"dispute entry missing field {missing}: {d!r}"
            ) from None
        self.variant: Optional[str] = d.get("variant")
        self.status: str = d.get("status", "open")
        self.upstream: Optional[str] = d.get("upstream")
        if self.kind not in KINDS:
            raise DisputeError(
                f"dispute for {self.test!r} has unknown kind "
                f"{self.kind!r}; known: {', '.join(KINDS)}")
        if not self.rationale.strip():
            raise DisputeError(
                f"dispute for {self.test!r} has no rationale; "
                f"a dispute that cannot be written down is not one")
        if self.status not in STATUSES:
            raise DisputeError(
                f"dispute for {self.test!r} has unknown status "
                f"{self.status!r}; known: {', '.join(STATUSES)}")

    @property
    def key(self) -> tuple:
        return (self.test, self.variant or "", self.expectation)

    def as_dict(self) -> dict:
        return {
            "test": self.test,
            "variant": self.variant,
            "expectation": self.expectation,
            "kind": self.kind,
            "status": self.status,
            "rationale": self.rationale,
            "upstream": self.upstream,
        }


#: Shared entry fields that a group declares once for all its tests.
_GROUP_FIELDS = ("kind", "status", "rationale", "upstream")


def _expand(item: dict) -> List[Entry]:
    """One overlay item to flat entries.

    Two shapes are accepted, so a template family's near-identical
    entries can share one rationale instead of repeating it per test:

    * flat -- {"test": "...", "variant": ..., "expectation": ...,
      "kind": ..., "rationale": ...} -- one entry, exactly as before;
    * grouped -- {"tests": ["...", ...], "variant": ...,
      "expectation": "...", "kind": ..., "rationale": ...} -- the
      shared fields apply to every listed test.

    Test names are exact in both shapes: no globs, so a renamed or
    newly-added test cannot silently fall under a dispute -- a rename
    surfaces through the existing stale/skew warning.
    """
    if "test" in item and "tests" in item:
        raise DisputeError(
            f"overlay item has both 'test' and 'tests': {item!r}")
    if "test" in item:
        return [Entry(item)]
    if "tests" not in item:
        raise DisputeError(
            f"overlay item has neither 'test' nor 'tests': {item!r}")
    tests = item["tests"]
    if not isinstance(tests, list) or not tests:
        raise DisputeError(
            f"grouped item needs a non-empty 'tests' list: {item!r}")
    shared = {f: item[f] for f in _GROUP_FIELDS if f in item}
    if "rationale" not in shared:
        raise DisputeError(
            f"grouped item has no rationale; a dispute that cannot "
            f"be written down is not one: {item!r}")
    out = []
    for test in tests:
        if not isinstance(test, str):
            raise DisputeError(f"non-string test name {test!r} in "
                               f"{item!r}")
        entry = dict(shared)
        entry["test"] = test
        if "variant" in item:
            entry["variant"] = item["variant"]
        entry["expectation"] = item["expectation"]
        out.append(Entry(entry))
    return out


class Overlay:
    """A loaded, validated overlay for one suite adapter."""

    def __init__(self, path: Path):
        self.path = path
        raw_bytes = path.read_bytes()
        self.sha256 = hashlib.sha256(raw_bytes).hexdigest()
        try:
            raw = json.loads(raw_bytes)
        except json.JSONDecodeError as e:
            raise DisputeError(f"{path}: invalid JSON: {e}") from None
        for field in ("version", "suite", "disputes"):
            if field not in raw:
                raise DisputeError(f"{path}: missing {field!r}")
        if raw["version"] != 1:
            raise DisputeError(
                f"{path}: unsupported overlay version {raw['version']!r}")
        self.suite: str = raw["suite"]
        self.notes: str = raw.get("notes", "")
        self.entries: List[Entry] = []
        for item in raw["disputes"]:
            self.entries.extend(_expand(item))
        keys = [e.key for e in self.entries]
        if len(keys) != len(set(keys)):
            dupes = sorted(k for k in keys if keys.count(k) > 1)
            raise DisputeError(f"{path}: duplicate entries: {dupes}")

    def by_key(self) -> Dict[tuple, Entry]:
        return {e.key: e for e in self.entries}

    def by_test(self) -> Dict[str, List[Entry]]:
        out: Dict[str, List[Entry]] = {}
        for e in self.entries:
            out.setdefault(e.test, []).append(e)
        return out


def load_overlay(adapter: Optional[str],
                 directory: Optional[Path] = None) -> Optional[Overlay]:
    """The committed overlay for ADAPTER, or None when there is none.

    A missing overlay is normal (most suites have no disputes yet);
    a malformed one is not, and raises.
    """
    if not adapter:
        return None
    where = Path(directory or os.environ.get("GAB_DISPUTES_DIR")
                 or DEFAULT_DIR)
    path = where / f"{adapter}.json"
    if not path.is_file():
        return None
    return Overlay(path)


class MatchResult:
    """What a run says about an overlay.

    ``active``    -- the disputed expectation is present in a scored
                     (status "ok") record: the run consulted it, so
                     the banner applies.
    ``pending``   -- present, but only in a record that was skipped
                     or excluded: not consulted, so it must not raise
                     the banner.
    ``stale``     -- the test is present but no record carries the
                     disputed expectation id: the content has moved
                     under the dispute.  Reported as a skew warning.
    Entries for tests absent from the run (e.g. a subset run) are
    silently neither: the run never consulted them.
    """

    def __init__(self):
        self.active: List[Entry] = []
        self.pending: List[Entry] = []
        self.stale: List[Entry] = []

    def counts_by_kind(self) -> Dict[str, int]:
        out: Dict[str, int] = {}
        for e in self.active:
            out[e.kind] = out.get(e.kind, 0) + 1
        return out


def match(overlay: Overlay, records: Sequence[dict]) -> MatchResult:
    """Classify every overlay entry against a run's records."""
    out = MatchResult()
    by_test: Dict[str, List[dict]] = {}
    for r in records:
        by_test.setdefault(r.get("test_case"), []).append(r)

    for entry in overlay.entries:
        recs = by_test.get(entry.test, [])
        if not recs:
            continue  # not in this run (subset or different suite)
        candidates = [r for r in recs
                      if entry.variant is None
                      or r.get("variant") == entry.variant]
        hit = next((r for r in candidates
                    if any(e.get("id") == entry.expectation
                           for e in r.get("expectations") or [])),
                   None)
        if hit is None:
            out.stale.append(entry)
        elif hit.get("status") == "ok":
            out.active.append(entry)
        else:
            out.pending.append(entry)
    return out


def verdicts_for(overlay: Overlay, records: Sequence[dict],
                 matcher_name: str) -> Dict[tuple, str]:
    """The current confusion-matrix verdict of each active dispute.

    So a report can say "32 disputed, of which 32 currently count as
    false positives" rather than making the reader cross-reference.
    """
    from gab.scoring import classify_expectation, MATCHERS
    matcher = MATCHERS[matcher_name]
    out: Dict[tuple, str] = {}
    m = match(overlay, records)
    active_keys = {e.key for e in m.active}
    for r in records:
        if r.get("status") != "ok":
            continue
        # The same finding filter as scoring.score_variants, so a
        # dispute's verdict here can never disagree with the cell
        # the score actually counted it in.
        findings = [f for f in r.get("findings") or []
                    if f.get("analyzer") and not f.get("meta")]
        for e in r.get("expectations") or []:
            key = (r.get("test_case"), r.get("variant") or "", e.get("id"))
            if key in active_keys:
                out[key] = classify_expectation(e, findings, matcher)
    return out
