# SPDX-License-Identifier: MIT
# Copyright (c) 2026 David Malcolm
# SPDX-FileContributor: Claude Opus 5 (Anthropic), AI assistant
"""Turning a run directory into true/false positives and negatives.

Scoring never runs a compiler.  It reads the records written by `gab
run`, which embed both the findings and the ground truth, so a run can
be re-scored under a different matching rule as often as you like.

Matching rules
--------------

What counts as "the analyzer detected this flaw" is the one genuinely
contentious choice in the whole harness, so it is selectable rather than
baked in, and every report says which rule produced it.

The interesting case is a leak.  Ground truth typically marks the
allocation site, while GCC reports the point where the last reference
dies -- a `return`, or the closing brace of the function.  Those are
different line numbers for the same bug.  Rather than paper over it with
a tolerance window, the `path` rules look at the diagnostic's codeFlow:
the allocation site is in the event path even when it is not the primary
location, so the match is exact rather than approximate.

Asymmetry between the vulnerable and non-vulnerable halves is
deliberate.  A file labelled vulnerable is detected only if a finding
lands on the flaw.  A file labelled non-vulnerable should produce *no*
analyzer report at all, so any finding in one is a false positive --
line matching cannot apply, as there is no ground-truth line to match
against.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence

Matcher = Callable[[dict, Sequence[int]], bool]

#: SARIF's word for "a flaw is here"; see gab.model.
FAIL_KIND = "fail"

#: A variant that could not run at all.
SKIPPED = "skipped"

_NUM_CHUNK = re.compile(r"(\d+)")


def category_key(name: str):
    """Sort key that orders embedded numbers numerically.

    Category names are often CWE identifiers, and plain alphabetical
    order puts CWE-190 before CWE-22, which reads as a mistake every
    time.  Splitting into text and number chunks sorts them the way a
    reader expects while leaving word-shaped categories (BenchProctor's
    `null_deref`, `sqli`) in alphabetical order.
    """
    parts = _NUM_CHUNK.split(str(name))
    return tuple((1, int(p)) if p.isdigit() else (0, p) for p in parts)


def _primary_within(finding: dict, lines: Sequence[int], tol: int) -> bool:
    ln = finding.get("line")
    return ln is not None and any(abs(ln - L) <= tol for L in lines)


def _path_hits(finding: dict, lines: Sequence[int]) -> bool:
    return bool(set(finding.get("path_lines") or []) & set(lines))


MATCHERS: Dict[str, Matcher] = {
    # Any analyzer report anywhere in the file.  Generous: it credits
    # the analyzer for finding a different bug than the one under test.
    "file": lambda f, lines: True,
    # The primary location is exactly on a ground-truth line.
    "line": lambda f, lines: _primary_within(f, lines, 0),
    # ... or within two lines of one.
    "line2": lambda f, lines: _primary_within(f, lines, 2),
    # The diagnostic's event path touches a ground-truth line.
    "path": _path_hits,
    # Either of the above: handles the leak convention via the path, and
    # loop-header-vs-body style off-by-ones via the primary location.
    "path+1": lambda f, lines: _path_hits(f, lines) or _primary_within(f, lines, 1),
}

DEFAULT_MATCHER = "path+1"

#: Statuses that mean the compiler did not deliver a usable verdict.
#: These are excluded from the confusion matrix -- counting a crash as a
#: missed detection would quietly hide it.
BAD_STATUSES = frozenset({"ice", "timeout", "compile-error", "spawn-error",
                          "bad-sarif"})


def analyzer_findings(record: dict) -> List[dict]:
    return [f for f in record.get("findings") or []
            if f.get("analyzer") and not f.get("meta")]


@dataclass
class Verdict:
    name: str
    category: Optional[str]
    vulnerable: bool
    status: str
    outcome: str
    """TP | FP | FN | TN | excluded"""
    n_findings: int = 0
    matched: List[dict] = field(default_factory=list)
    unmatched: List[dict] = field(default_factory=list)

    @property
    def scored(self) -> bool:
        return self.outcome != "excluded"


def classify(record: dict, matcher: Matcher) -> Verdict:
    """Roll a variant record up to a single verdict.

    Scoring proper is per expectation (`score_variants`); this is the
    record-level summary that `gab diff` compares, where the question
    is "did this test case get better or worse" rather than "how did
    each site fare".  A variant counts as detected if any of its
    `fail` expectations was matched, and as a false positive if any of
    its `pass` expectations was.
    """
    status = record.get("status", "ok")
    category = record.get("category")
    expectations = record.get("expectations") or []
    vulnerable = any(e.get("kind", FAIL_KIND) == FAIL_KIND
                     for e in expectations)
    findings = analyzer_findings(record)

    if status == SKIPPED or status in BAD_STATUSES:
        return Verdict(record.get("name", "?"), category, vulnerable,
                       status, "excluded", len(findings))

    matched, unmatched = [], []
    outcome = "TN"
    for exp in expectations:
        hit = expectation_matched(exp, findings, matcher)
        if exp.get("kind", FAIL_KIND) == FAIL_KIND:
            if hit:
                matched.extend(hit)
                outcome = "TP"
            elif outcome != "TP":
                outcome = "FN"
        else:
            if hit:
                unmatched.extend(hit)
                if outcome in ("TN",):
                    outcome = "FP"
    if not expectations:
        outcome = "FP" if findings else "TN"
    return Verdict(record.get("name", "?"), category, vulnerable, status,
                   outcome, len(findings), matched, unmatched)


@dataclass
class Counts:
    TP: int = 0
    FP: int = 0
    FN: int = 0
    TN: int = 0
    excluded: int = 0

    def add(self, outcome: str) -> None:
        setattr(self, outcome, getattr(self, outcome) + 1)

    @property
    def scored(self) -> int:
        return self.TP + self.FP + self.FN + self.TN

    @property
    def precision(self) -> Optional[float]:
        d = self.TP + self.FP
        return self.TP / d if d else None

    @property
    def recall(self) -> Optional[float]:
        """True positive rate."""
        d = self.TP + self.FN
        return self.TP / d if d else None

    @property
    def fpr(self) -> Optional[float]:
        d = self.FP + self.TN
        return self.FP / d if d else None

    @property
    def accuracy(self) -> Optional[float]:
        return (self.TP + self.TN) / self.scored if self.scored else None

    @property
    def f1(self) -> Optional[float]:
        p, r = self.precision, self.recall
        if not p or not r:
            return None
        return 2 * p * r / (p + r)

    def as_dict(self) -> dict:
        return {
            "TP": self.TP, "FP": self.FP, "FN": self.FN, "TN": self.TN,
            "excluded": self.excluded,
            "precision": self.precision, "recall": self.recall,
            "fpr": self.fpr, "accuracy": self.accuracy, "f1": self.f1,
        }


@dataclass
class Report:
    matcher: str
    overall: Counts
    by_category: Dict[str, Counts]
    verdicts: List[Verdict]
    scope: dict
    excluded: List[Verdict]
    skipped: List[Verdict] = field(default_factory=list)
    """Variants that could not run: unmet dependency, unsupported
    language version.  Excluded from the matrix, always reported."""

    @property
    def macro(self) -> dict:
        """Category-averaged TPR and FPR, and TPR-FPR.

        This is BenchProctor's own headline metric.  Averaging per
        category rather than over all tests stops a large category from
        drowning out a small one.
        """
        tprs = [c.recall for c in self.by_category.values() if c.recall is not None]
        fprs = [c.fpr for c in self.by_category.values() if c.fpr is not None]
        tpr = sum(tprs) / len(tprs) if tprs else None
        fpr = sum(fprs) / len(fprs) if fprs else None
        return {
            "tpr": tpr,
            "fpr": fpr,
            "score": (tpr - fpr) if (tpr is not None and fpr is not None) else None,
            "n_categories": len(self.by_category),
        }

    def as_dict(self) -> dict:
        return {
            "matcher": self.matcher,
            "scope": self.scope,
            "overall": self.overall.as_dict(),
            "category_averaged": self.macro,
            "by_category": {k: v.as_dict()
                            for k, v in sorted(self.by_category.items(),
                                               key=lambda kv:
                                               category_key(kv[0]))},
            "excluded": [
                {"name": v.name, "status": v.status} for v in self.excluded
            ],
            "skipped": [
                {"name": v.name, "reason": v.status} for v in self.skipped
            ],
        }


def score(
    records: Sequence[dict],
    matcher_name: str = DEFAULT_MATCHER,
    categories: Optional[Sequence[str]] = None,
    skip_categories: Optional[Sequence[str]] = None,
) -> Report:
    """Deprecated name for `score_variants`."""
    return score_variants(records, matcher_name, categories,
                          skip_categories)


def compare_matchers(records: Sequence[dict], **kwargs) -> Dict[str, Counts]:
    """Every matching rule's confusion matrix, for seeing how much the
    choice of rule is driving the headline number."""
    return {name: score(records, name, **kwargs).overall for name in MATCHERS}


# -- the new model: scoring per expectation ------------------------------

def expectation_matched(expectation: dict, findings: Sequence[dict],
                        matcher: Matcher) -> List[dict]:
    """Findings that satisfy an expectation.

    `locations` are alternatives: a finding at any of them counts.

    An expectation with **no location** is a claim about the whole
    variant -- SV-COMP says "this program violates valid-deref" and
    names no line.  There the CWE family is the only thing separating
    "found the bug" from "found a different bug", so it is applied;
    CWE relatedness is used, so a child or parent of the stated
    weakness counts.  Where a location *is* given, CWE identity is
    deliberately ignored: the line pins the claim down, and suites
    disagree with GCC about taxonomy more often than about position.
    """
    locations = expectation.get("locations") or []
    lines = [l["line"] for l in locations if l.get("line") is not None]
    files = {Path(l["file"]).name for l in locations if l.get("file")}

    # Only an explicit `cwes` set turns CWE filtering on.  A single
    # `cwe` is descriptive -- CASTLE labels a clean file with the
    # weakness it is *about*, and any finding there is a false
    # positive regardless of what GCC called it.
    accepted = expectation.get("cwes") or []

    out = []
    for f in findings:
        if files:
            uri = f.get("uri") or ""
            if uri and Path(uri).name not in files:
                continue
        if lines and not matcher(f, lines):
            continue
        if accepted and not locations:
            from gab import cwe as cwedb
            got = f.get("cwes") or []
            if not any(cwedb.related(a, g) for a in accepted for g in got):
                continue
        out.append(f)
    return out


def classify_expectation(expectation: dict, findings: Sequence[dict],
                         matcher: Matcher) -> str:
    """TP / FP / FN / TN for one expectation.

        kind=fail, matched   -> TP      unmatched -> FN
        kind=pass, matched   -> FP      unmatched -> TN
    """
    hit = bool(expectation_matched(expectation, findings, matcher))
    if expectation.get("kind", "fail") == "fail":
        return "TP" if hit else "FN"
    return "FP" if hit else "TN"


def score_variants(records: Sequence[dict],
                   matcher_name: str = DEFAULT_MATCHER,
                   categories: Optional[Sequence[str]] = None,
                   skip_categories: Optional[Sequence[str]] = None) -> "Report":
    """Score records written in the variant model.

    One record per variant; each carries its expectations and the
    findings pooled from all of its commands.
    """
    try:
        matcher = MATCHERS[matcher_name]
    except KeyError:
        raise KeyError(f"unknown matcher {matcher_name!r}; "
                       f"known: {', '.join(MATCHERS)}") from None

    keep = set(categories) if categories else None
    drop = set(skip_categories) if skip_categories else set()

    overall = Counts()
    by_category: Dict[str, Counts] = {}
    verdicts: List[Verdict] = []
    excluded: List[Verdict] = []
    skipped: List[Verdict] = []
    n_in_scope = 0

    for rec in records:
        cat = rec.get("category")
        if keep is not None and cat not in keep:
            continue
        if cat in drop:
            continue
        n_in_scope += 1

        name = rec.get("name", "?")
        status = rec.get("status", "ok")
        findings = [f for f in rec.get("findings") or []
                    if f.get("analyzer") and not f.get("meta")]

        if status == SKIPPED:
            v = Verdict(name, cat, False, status, "excluded",
                        len(findings))
            skipped.append(v)
            verdicts.append(v)
            overall.excluded += 1
            by_category.setdefault(cat or "(uncategorised)",
                                   Counts()).excluded += 1
            continue
        if status in BAD_STATUSES:
            v = Verdict(name, cat, False, status, "excluded", len(findings))
            excluded.append(v)
            verdicts.append(v)
            overall.excluded += 1
            by_category.setdefault(cat or "(uncategorised)",
                                   Counts()).excluded += 1
            continue

        bucket = by_category.setdefault(cat or "(uncategorised)", Counts())
        for exp in rec.get("expectations") or []:
            outcome = classify_expectation(exp, findings, matcher)
            overall.add(outcome)
            bucket.add(outcome)
            verdicts.append(Verdict(
                f"{name}#{exp.get('id', '?')}",
                exp.get("category") or cat,
                exp.get("kind", "fail") == "fail",
                status, outcome, len(findings)))

    report = Report(
        matcher=matcher_name, overall=overall, by_category=by_category,
        verdicts=verdicts, excluded=excluded,
        scope={"categories": sorted(keep) if keep else None,
               "skip_categories": sorted(drop) if drop else None,
               "n_tests_scored": n_in_scope,
               "n_tests_available": len(records)})
    report.skipped = skipped
    return report
