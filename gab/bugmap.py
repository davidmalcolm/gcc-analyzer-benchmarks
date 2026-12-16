# SPDX-License-Identifier: MIT
# Copyright (c) 2026 David Malcolm
# SPDX-FileContributor: Claude Code (Anthropic), AI assistant
"""The bug map: benchmark failures attributed to causes, keyed by Bugzilla.

Bugzilla is the source of truth for GCC's bugs.  This file is the other
half of that relationship: the index BZ cannot have, mapping benchmark
artifacts (FNs, FPs, ICEs, coverage gaps) to the BZ entries that explain
them -- and recording what fixing each entry should do to the numbers.
This module loads and validates `gab/data/bugmap.json` and matches it
against runs; nothing here ever changes a score.

Design decisions (2026-12-16 discussion; kept here as the canon):

* **A consolidation funnel, not a mirror.**  Many granular failures go
  in; few high-level BZ entries come out.  BZ is human-consumable and
  must not be swamped with per-test minutiae: subagents and local
  triage consolidate here first, and only consolidated causes -- one
  entry per thing someone would act on -- become BZ reports.  The many
  affected tests compress into each entry's `affects` match blocks.

* **Entries are keyed by BZ; the file owns the benchmark side.**
  Division of responsibility, field by field:

    ========================  =========================================
    `id`                      the link: BZ's key, never invented by us
    `summary`                 CACHED from BZ, one line, readability
                              only; updated on sight, no sync
    `affects` (suite, match,  OURS: benchmark-side knowledge BZ
    outcome, role),             cannot have
    `rationale`, `expect`
    `disposition`, `kind`,    OURS: our workflow, not the bug's --
    `name`, `blocks`, `draft`   `disposition` (drafting/planned/
                              wontfile) is OUR filing intent, never
                              a cache of BZ's bug status
    active / stale vs a run   DERIVED at read time, never stored
    ========================  =========================================

  BZ-owned state (bug status, resolution, assignee, milestones) is
  never cached here.  "Probably fixed" is *derived from our own runs*
  (the mapped failures vanished), which is stronger than a cached
  status anyway; a per-bug status side-cache remains explicitly out of
  scope until a need appears.

* **Staleness is signal, not bookkeeping.**  Matching an entry against
  a run yields active (the mapped failures still occur), stale (they
  do not -- the bug was fixed, so go validate the entry's `expect`
  prediction, or the mapping/content is wrong), or unknown (the run
  never consulted the matched artifacts).  Stale entries are reported
  loudly, never silently retained.

* **No BZ hierarchy is mirrored.**  Tracker-with-children structure
  lives in BZ; this file references ids flat.  A tracker bug appears
  here only when referenced by an entry's `blocks` or when it carries
  benchmark-side knowledge of its own.  `blocks` (a BZ id or another
  entry's `name`) is advisory and transitional: for filed entries BZ
  owns the relation, for drafts it doubles as the filing checklist.

* **Drafts are first-class.**  `id: null` plus a unique `name` covers
  bug reports in preparation (`disposition: "drafting"`, `draft`
  pointing at the draft file), causes we may or may not ever file
  (`"planned"`), and deliberately-unfiled knowledge (`"wontfile"`) --
  including non-BZ causes: `harness-gap` (e.g. an uncompiled support
  TU), `scoring-convention` (matcher/policy work), and `suite-scope`
  (a category whose in-scope-ness is pending decision; the map is the
  bridge between OUT_OF_SCOPE and a someday-RFE).  Filed-ness is the
  `id` field; it is independent of committedness.

* **The commit line is "survived human review", not "filed in BZ".**
  The working tree is the earlier part of the funnel; an entry whose
  epistemic state is explicit in its fields (`id: null`,
  `disposition`) can be committed without claiming certainty -- which
  also makes it visible to other machines and lets every run re-match
  it as a nagging checklist item.

* **Human-consumable first.**  This file is read by people, not just
  by gab and subagents: one entry per cause so it reads like a
  checklist; affected tests compressed into lists rather than one
  entry each; `summary` cached so reading needs no BZ access; the
  same information never repeated across entries -- where a category
  has several causes, each appearance carries its own `role`, so
  repetition is information, never boilerplate.  Agent-readability
  turned out to be the same requirement stated differently: the map
  is the first thing a triage agent reads and the last thing it
  writes.

* **Boundaries with the other annotation files.**  Disputes say "GCC
  is right" (score-adjusting under --apply-disputes); OUT_OF_SCOPE
  says "category excluded by policy"; the bug map says "remaining
  failure, attributed".  An expectation must belong to at most one of
  disputes and bugmap -- `boundary_violations()` enforces that.  The
  map may reference OUT_OF_SCOPE categories (outcome "not-scored")
  for future-RFE tracking.

* **Match grammar.**  A match block is exactly one of: `categories`
  (a list), `tests` (a list), `expectation` (one test + expectation
  id, the same key form as disputes), `expectations` (a list of such
  pairs -- the precise form for causes covering specific sites, so a
  per-site claim never rides on a coarser match than it can support),
  or `rules` (analyzer warning names; for causes that are not
  per-expectation failures).  Names are exact, never globs, so
  renames surface as stale/unknown rather than silently widening.
  Lists consolidate one cause over many artifacts; the same category
  may appear under several entries when it has several causes -- each
  appearance carries its own `role`.

* **Subagent contract.**  A triage agent reads this file (and the
  disputes overlays) *before* diving, so known causes are not
  re-derived; classifies every failure as disputed / known-cause /
  new; and writes its output as `id: null` draft entries -- never
  inventing ids, never editing filed entries without review.  Load-
  time validation is the safety net for uncommitted drafts: a
  malformed entry fails the next command that loads the file.

* **Annotate-only, always.**  Nothing in this module changes a
  score.  Consumers so far envisioned: `failures` tags, score/trend
  banners, and `expect`-validation when a mapped bug actually lands.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Dict, List, Optional, Sequence

from gab import scoring

#: Where the committed map lives.  Tests point this at a temporary
#: file with $GAB_BUGMAP_FILE.
DEFAULT_PATH = Path(__file__).resolve().parent / "data" / "bugmap.json"

#: What an entry is.  "bug"/"rfe"/"regression"/"tracker" mirror BZ's
#: nature of the entry; the rest are local causes that may never be
#: filed but are worth recording canonically.
KINDS = ("bug", "rfe", "regression", "tracker",
         "harness-gap", "scoring-convention", "suite-scope")

#: OUR filing intent for not-yet-filed entries (a filed entry has an
#: id and needs none of these).  Deliberately NOT called "status":
#: that word belongs to Bugzilla and is never cached here.
DISPOSITIONS = ("drafting", "planned", "wontfile")

#: The failure kinds a match block can attribute.  "not-scored" is for
#: artifacts the run does not score (out-of-scope categories, rules
#: without a CWE taxon) -- the entry records the cause anyway.
OUTCOMES = ("FN", "FP", "ICE", "not-scored")


class BugMapError(ValueError):
    """A malformed bug map.  Committed data and uncommitted drafts
    alike should fail loudly rather than be silently ignored."""


# A match must not look like a glob: a rename must surface as
# stale/unknown, never silently widen to everything.
_GLOB_CHARS = "*?["


class Match:
    """Which benchmark artifacts an affects block covers.

    Exactly one kind: `categories` (suite category names), `tests`
    (test case names), `expectation` (one test plus a content-derived
    expectation id, as in the disputes overlay), `expectations` (a
    list of such test/id pairs -- the precise form for entries whose
    cause covers specific sites rather than a whole test, e.g. the
    nine expectations a regression actually lost; the list shares one
    rationale instead of repeating it per single-expectation block),
    or `rules` (analyzer warning names, for causes that live on
    findings rather than on expectations).
    """

    def __init__(self, d: dict):
        given = [k for k in ("categories", "tests", "expectation",
                             "expectations", "rules")
                 if k in d]
        if len(given) != 1:
            raise BugMapError(
                f"match must have exactly one of categories/tests/"
                f"expectation/expectations/rules: {d!r}")
        self.kind = given[0]
        if self.kind in ("categories", "tests", "rules"):
            names = d[self.kind]
            if not isinstance(names, list) or not names:
                raise BugMapError(
                    f"match {self.kind} must be a non-empty list: {d!r}")
            for n in names:
                if not isinstance(n, str) or not n:
                    raise BugMapError(
                        f"non-string name {n!r} in match {self.kind}")
                if any(c in n for c in _GLOB_CHARS):
                    raise BugMapError(
                        f"glob character in {n!r}: matches are exact, "
                        "so a rename surfaces rather than silently "
                        "widening")
            setattr(self, self.kind, list(names))
        elif self.kind == "expectations":
            items = d["expectations"]
            if not isinstance(items, list) or not items:
                raise BugMapError(
                    f"match expectations must be a non-empty list: {d!r}")
            self.pairs: Dict[str, set] = {}
            for item in items:
                test = (item or {}).get("test")
                eid = (item or {}).get("expectation")
                if not test or not eid:
                    raise BugMapError(
                        f"expectations items need test and expectation: "
                        f"{item!r}")
                self.pairs.setdefault(test, set()).add(eid)
        else:
            self.test = d["expectation"].get("test")
            self.expectation = d["expectation"].get("expectation")
            if not self.test or not self.expectation:
                raise BugMapError(
                    f"expectation match needs test and expectation: {d!r}")
            self.pairs = {self.test: {self.expectation}}

    @property
    def names(self) -> list:
        """A human-readable name list for the matched artifacts:
        the names themselves for list kinds, the test names for
        expectation kinds."""
        if self.kind in ("categories", "tests", "rules"):
            return list(getattr(self, self.kind))
        out = []
        for t in self.pairs:
            if t not in out:
                out.append(t)
        return out


class Affects:
    """One suite's worth of artifacts an entry covers."""

    def __init__(self, d: dict):
        for field in ("match", "outcome", "rationale", "expect"):
            if field not in d:
                raise BugMapError(f"affects block missing {field!r}: {d!r}")
        # None means "any suite": for causes that cut across suites
        # (e.g. a missing CWE taxon in SARIF output).
        self.suite: Optional[str] = d.get("suite")
        self.match = Match(d["match"])
        self.outcome: str = d["outcome"]
        if self.outcome not in OUTCOMES:
            raise BugMapError(
                f"unknown outcome {self.outcome!r}; known: "
                f"{', '.join(OUTCOMES)}")
        # role distinguishes this entry's contribution where a
        # category has several causes (repetition is information).
        self.role: Optional[str] = d.get("role")
        self.rationale: str = d["rationale"]
        self.expect: str = d["expect"]


class Entry:
    """One BZ entry (or local cause) and its benchmark impact."""

    def __init__(self, d: dict):
        self.id: Optional[int] = d.get("id")
        self.name: Optional[str] = d.get("name")
        if self.id is None and not self.name:
            raise BugMapError(
                f"entry needs an id or a local name: {d!r}")
        if self.id is not None and not isinstance(self.id, int):
            raise BugMapError(f"non-integer id {self.id!r}: {d!r}")
        if "summary" not in d:
            raise BugMapError(f"entry missing summary: {d!r}")
        self.summary: str = d["summary"]
        self.kind: str = d.get("kind", "bug")
        if self.kind not in KINDS:
            raise BugMapError(
                f"unknown kind {self.kind!r}; known: {', '.join(KINDS)}")
        self.disposition: Optional[str] = d.get("disposition")
        if (self.disposition is not None
                and self.disposition not in DISPOSITIONS):
            raise BugMapError(
                f"unknown disposition {self.disposition!r}; known: "
                f"{', '.join(DISPOSITIONS)}")
        self.blocks = d.get("blocks")     # a BZ id or another entry's name
        self.draft = d.get("draft")       # path to an unfiled bug report
        self.notes: Optional[str] = d.get("notes")
        self.affects: List[Affects] = [Affects(a)
                                       for a in d.get("affects") or []]

    @property
    def key(self):
        return self.id if self.id is not None else self.name


class BugMap:
    """A loaded, validated bug map."""

    def __init__(self, path: Path):
        self.path = path
        raw_bytes = path.read_bytes()
        self.sha256 = hashlib.sha256(raw_bytes).hexdigest()
        try:
            raw = json.loads(raw_bytes)
        except json.JSONDecodeError as e:
            raise BugMapError(f"{path}: invalid JSON: {e}") from None
        for field in ("version", "entries"):
            if field not in raw:
                raise BugMapError(f"{path}: missing {field!r}")
        if raw["version"] != 1:
            raise BugMapError(
                f"{path}: unsupported bug map version {raw['version']!r}")
        self.notes: str = raw.get("notes", "")
        self.entries: List[Entry] = [Entry(e) for e in raw["entries"]]

        keys = [e.key for e in self.entries]
        dupes = sorted({k for k in keys if keys.count(k) > 1})
        if dupes:
            raise BugMapError(f"{path}: duplicate entries: {dupes}")
        by_key = {e.key: e for e in self.entries}
        for e in self.entries:
            if e.blocks is not None and e.blocks not in by_key:
                raise BugMapError(
                    f"{path}: entry {e.key!r} blocks unknown "
                    f"{e.blocks!r}")

    def by_key(self) -> Dict:
        return {e.key: e for e in self.entries}


def cause_label(key) -> str:
    """How to show an entry key to a human: BZ numbers read as
    "PR nnnnnn", local draft names as themselves."""
    return f"PR {key}" if isinstance(key, int) else str(key)


def cause_url(key) -> Optional[str]:
    """The Bugzilla URL for a filed entry's key, None for drafts
    (there is nothing to link to until the bug is filed)."""
    if not isinstance(key, int):
        return None
    return f"https://gcc.gnu.org/bugzilla/show_bug.cgi?id={key}"


def load(path: Optional[Path] = None) -> Optional[BugMap]:
    """The bug map at PATH (or $GAB_BUGMAP_FILE, or the committed
    default), or None when there is none.  A missing file is normal
    (the map starts empty); a malformed one is not, and raises."""
    where = Path(path or os.environ.get("GAB_BUGMAP_FILE") or DEFAULT_PATH)
    if not where.is_file():
        return None
    return BugMap(where)


# -- matching against a run ------------------------------------------------

def _block_result(aff: Affects, recs: Sequence[dict], matcher) -> dict:
    """Active / stale / unknown for one affects block against the
    records of its suite, plus the covered artifact keys."""
    covered = set()
    present = False
    m = aff.match
    for r in recs:
        if r.get("status") == scoring.SKIPPED:
            continue
        # The same category fallback as scoring.score_variants, so a
        # suite with unlabelled records (sard-89) matches the same
        # "(uncategorised)" bucket the trend tables show.
        rec_cat = r.get("category") or "(uncategorised)"
        if m.kind == "rules":
            for f in r.get("findings") or []:
                if (f.get("analyzer") and not f.get("meta")
                        and f.get("rule") in m.rules):
                    covered.add((r.get("test_case"), r.get("variant") or "",
                                 f.get("rule")))
            continue
        if m.kind == "categories":
            hit = rec_cat in m.categories
        elif m.kind == "tests":
            hit = r.get("test_case") in m.tests
        else:
            # Both expectation kinds: the record's test must be one
            # the pairs name; per-expectation filtering happens below.
            hit = r.get("test_case") in m.pairs
        if not hit:
            continue
        present = True
        if aff.outcome == "ICE":
            if r.get("status") in scoring.BAD_STATUSES:
                covered.add((r.get("test_case"), r.get("variant") or "",
                             None))
            continue
        if aff.outcome == "not-scored":
            covered.add((r.get("test_case"), r.get("variant") or "", None))
            continue
        if r.get("status") != "ok":
            continue
        # The same finding filter as scoring, so a mapped outcome can
        # never disagree with the score that counted it.
        findings = [f for f in r.get("findings") or []
                    if f.get("analyzer") and not f.get("meta")]
        for exp in r.get("expectations") or []:
            if m.kind == "categories":
                if (exp.get("category") or rec_cat) not in m.categories:
                    continue
            elif m.kind in ("expectation", "expectations"):
                if exp.get("id") not in m.pairs.get(r.get("test_case"),
                                                    ()):
                    continue
            verdict = scoring.classify_expectation(exp, findings, matcher)
            if verdict == aff.outcome:
                covered.add((r.get("test_case"), r.get("variant") or "",
                             exp.get("id")))
    # unknown: this run never consulted the matched artifacts (the
    # suite or category/test is absent -- e.g. a subset run), so
    # nothing can be said.  stale: the artifacts were consulted and
    # the mapped failure no longer occurs -- the bug may be fixed
    # (validate the entry's expect) or the mapping is wrong.
    if m.kind == "rules":
        present = bool(recs)
    if not recs or not present:
        state = "unknown"
    elif covered:
        state = "active"
    else:
        state = "stale"
    return {"suite": aff.suite, "outcome": aff.outcome,
            "state": state, "covered": sorted(covered)}


def match_against(bugmap: BugMap, records: Sequence[dict],
                  matcher_name: str = scoring.DEFAULT_MATCHER) -> dict:
    """Match every entry's affects blocks against a run's records.

    Returns {entry key: [block result, ...]} where each block result
    carries its active/stale/unknown state and the covered artifact
    keys -- (test, variant, expectation-id) triples for expectation
    outcomes, (test, variant, rule) for rules matches.
    """
    matcher = scoring.MATCHERS[matcher_name]
    out = {}
    for e in bugmap.entries:
        blocks = []
        for aff in e.affects:
            recs = [r for r in records
                    if aff.suite is None or r.get("suite") == aff.suite]
            blocks.append(_block_result(aff, recs, matcher))
        out[e.key] = blocks
    return out


def causes_against(bugmap: Optional[BugMap], records: Sequence[dict],
                   matcher_name: str = scoring.DEFAULT_MATCHER) \
        -> Optional[Dict[tuple, list]]:
    """Active bug-map entries keyed per failure: (test, variant,
    expectation id) -> [entry key, ...].  None when there is no map.
    A failure covered by several entries lists them all -- that is
    information, not duplication."""
    if bugmap is None:
        return None
    out: Dict[tuple, list] = {}
    for key, blocks in match_against(bugmap, records,
                                     matcher_name).items():
        for b in blocks:
            if b["outcome"] not in ("FN", "FP") or b["state"] != "active":
                continue
            for covered in b["covered"]:
                lst = out.setdefault(covered, [])
                if key not in lst:
                    lst.append(key)
    return out


def boundary_violations(bugmap: Optional[BugMap],
                        overlay,
                        records: Sequence[dict],
                        matcher_name: str = scoring.DEFAULT_MATCHER) \
        -> List[tuple]:
    """Expectations claimed by both a disputes overlay and the bug
    map: the two must stay disjoint (disputes say "GCC is right";
    the map says "failure, attributed")."""
    from gab import disputes
    if bugmap is None or overlay is None:
        return []
    active = {e.key for e in disputes.match(overlay, records).active}
    if not active:
        return []
    out = []
    for key, blocks in match_against(bugmap, records,
                                     matcher_name).items():
        for b in blocks:
            for covered in b["covered"]:
                if covered in active:
                    out.append((key, b["suite"], covered))
    return out


def failure_coverage(bugmap: BugMap, records: Sequence[dict],
                     matcher_name: str = scoring.DEFAULT_MATCHER) -> dict:
    """Per-outcome (total, attributed) counts for the scored failures a
    run actually has -- so a report can say "attributed: X of Y" and
    keep the unattributed remainder visible, never letting the map
    imply a completeness it does not have."""
    covered = {"FN": set(), "FP": set()}
    for blocks in match_against(bugmap, records, matcher_name).values():
        for b in blocks:
            if b["outcome"] in covered:
                covered[b["outcome"]].update(b["covered"])
    matcher = scoring.MATCHERS[matcher_name]
    out = {}
    for outcome in ("FN", "FP"):
        total = set()
        for r in records:
            if r.get("status") != "ok":
                continue
            findings = [f for f in r.get("findings") or []
                        if f.get("analyzer") and not f.get("meta")]
            for exp in r.get("expectations") or []:
                if scoring.classify_expectation(exp, findings,
                                                matcher) == outcome:
                    total.add((r.get("test_case"), r.get("variant") or "",
                               exp.get("id")))
        out[outcome] = (len(total), len(total & covered[outcome]))
    return out


def summarize(bugmap: BugMap, records: Sequence[dict],
              matcher_name: str = scoring.DEFAULT_MATCHER) -> str:
    """A human-readable report of the map against one run: entry by
    entry, active/stale/unknown, and -- so the map never implies a
    completeness it does not have -- the failure expectations no
    entry covers."""
    results = match_against(bugmap, records, matcher_name)
    lines = []
    n_active = n_stale = 0
    for e in bugmap.entries:
        blocks = results[e.key]
        if not blocks:
            continue  # tracker / pure-knowledge entry: nothing to match
        states = [b["state"] for b in blocks]
        if "active" in states:
            n_active += 1
        elif "stale" in states:
            n_stale += 1
        label = f"{e.key}  {e.summary}"
        if e.id is None:
            label += f"  [draft: {e.disposition or e.kind}]"
        lines.append(label)
        for b in blocks:
            n = len(b["covered"])
            lines.append(f"    {b['suite'] or '(any suite)'} "
                         f"{b['outcome']}: {b['state']} ({n} covered)")
    lines.append(f"{n_active} active, {n_stale} stale")
    cov = failure_coverage(bugmap, records, matcher_name)
    uncovered = ((cov["FN"][0] - cov["FN"][1])
                 + (cov["FP"][0] - cov["FP"][1]))
    lines.append(f"{uncovered} scored failure(s) not covered by any "
                 "entry")
    return "\n".join(lines) + "\n"
