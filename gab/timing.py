# SPDX-License-Identifier: MIT
# Copyright (c) 2026 David Malcolm
# SPDX-FileContributor: Claude Opus 5 (Anthropic), AI assistant
"""Wall-time distribution of a run, and what a shorter timeout would cost.

Separate from `scoring` on purpose: how long a test took is not part of
whether it was a true positive, and a timing summary is wanted for runs
nobody is scoring.

Wall time rather than CPU time throughout, because wall is what the
timeout is enforced on (`runner._spawn_and_wait` arms a `threading.Timer`).
Wall is the noisier metric -- measured run-to-run spread is 6.3% median
and 26% p95, against 2.9%/10.5% for CPU -- so read the shape of the
distribution, not the exact position of any one bar.
"""

from __future__ import annotations

import math
from typing import Dict, List, Optional, Sequence

#: Timeouts to price in the cost curve, in seconds.  Hand-picked rather
#: than generated: these are the round numbers someone would actually
#: consider setting, and a curve over arbitrary values invites reading
#: precision into a quantity that has 26% p95 noise.
CANDIDATES = (10, 20, 30, 45, 60, 90, 120, 180, 240, 300, 600)

#: Buckets span 2**LO_EXP to 2**HI_EXP seconds; anything outside is
#: clamped into the end buckets so the axis stays fixed and runs are
#: comparable by eye.
LO_EXP, HI_EXP = -5, 10


def _percentile(sorted_vals: Sequence[float], p: float) -> Optional[float]:
    if not sorted_vals:
        return None
    i = min(len(sorted_vals) - 1, int(len(sorted_vals) * p / 100.0))
    return sorted_vals[i]


def summarize(records: Sequence[dict],
              timeout: Optional[float] = None) -> Optional[dict]:
    """Bucket wall times and price each candidate timeout.

    `records` are the run's per-variant dicts; `timeout` is the one the
    run actually used, so the report can mark it.  Returns None when
    there is nothing to plot.
    """
    done, timed_out = [], []
    for r in records:
        wall = r.get("wall_time")
        if wall is None:
            continue
        if r.get("status") == "timeout":
            timed_out.append(float(wall))
        elif r.get("status") in ("ok", "ice", "compile-error", "bad-sarif"):
            done.append(float(wall))
    if not done and not timed_out:
        return None
    done.sort()

    bins: List[dict] = []
    counts: Dict[int, int] = {}
    for t in done:
        e = int(math.floor(math.log2(t))) if t > 0 else LO_EXP
        counts[max(LO_EXP, min(HI_EXP - 1, e))] = counts.get(
            max(LO_EXP, min(HI_EXP - 1, e)), 0) + 1
    for e in range(LO_EXP, HI_EXP):
        if counts.get(e):
            bins.append({"lo": 2.0 ** e, "hi": 2.0 ** (e + 1),
                         "count": counts[e]})

    n_to = len(timed_out)
    spent_on_timeouts = sum(timed_out)
    curve = []
    for T in CANDIDATES:
        if timeout is not None and T > timeout:
            # We cannot know how long a test that was killed at the old
            # timeout would have taken, so a longer T is unpriceable.
            continue
        newly = [t for t in done if t > T]
        lost = len(newly) + n_to
        # Raising a timeout cannot un-kill the already-killed, so the
        # saving is measured against this run: time the finishers would
        # no longer spend, plus time the existing timeouts would not.
        saved = (sum(newly) - len(newly) * T) + max(
            0.0, spent_on_timeouts - n_to * T)
        curve.append({"timeout": T, "newly_lost": len(newly),
                      "total_lost": lost, "cpu_saved": saved})

    return {
        "n_completed": len(done),
        "n_timeout": n_to,
        "timeout": timeout,
        "total_wall": sum(done) + spent_on_timeouts,
        "bins": bins,
        "percentiles": {name: _percentile(done, p) for name, p in
                        (("p50", 50), ("p90", 90), ("p99", 99),
                         ("p99.9", 99.9))},
        "max": done[-1] if done else None,
        "curve": curve,
    }
