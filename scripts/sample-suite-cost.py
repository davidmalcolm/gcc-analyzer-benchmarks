#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 David Malcolm
# SPDX-FileContributor: Claude Opus 5 (Anthropic), AI assistant
"""Estimate what a full run of a suite will cost, cheaply.

Takes a few test cases from *each* directory and extrapolates per
directory, which matters because cost is wildly uneven: SV-COMP's
first 200 tasks in directory order are 96% coreutils, and estimating
from them overstates the full run by about 4.5x.  Do not use
`gab run --limit N` for this -- it takes the first N.

Usage:
    python3 scripts/sample-suite-cost.py SUITE [PER_DIR] [TOOLCHAIN]
"""

import collections
import shutil
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gab.config import load_config, suite_options, suite_root
from gab.runner import VariantRunner
from gab.suite import get_suite
from gab.toolchain import Toolchain


def main(argv):
    suite_name = argv[1] if len(argv) > 1 else "sv-comp"
    per_dir = int(argv[2]) if len(argv) > 2 else 2
    tc_name = argv[3] if len(argv) > 3 else "system"

    cfg = load_config()
    tc = Toolchain.from_config(tc_name, cfg["toolchains"][tc_name])
    suite = get_suite(suite_name, suite_root(cfg, suite_name),
                      suite_options(cfg, suite_name, None),
                      label=suite_name)
    cases = suite.test_cases()

    by_dir = collections.defaultdict(list)
    for c in cases:
        by_dir[c.name.split("/")[0]].append(c)
    sample = [c for group in by_dir.values() for c in group[:per_dir]]
    print(f"{len(cases)} cases in {len(by_dir)} dirs; "
          f"sampling {len(sample)}", flush=True)

    out = Path("/tmp/gab-cost-sample")
    shutil.rmtree(out, ignore_errors=True)
    runner = VariantRunner(tc, suite, out, jobs=4, timeout=120,
                           memory_budget_mb=4096)
    started = time.monotonic()
    results = runner.run(sample)
    print(f"sample wall {time.monotonic() - started:.1f}s", flush=True)

    cost = collections.defaultdict(list)
    for r in results:
        cost[r.name.split("/")[0]].append(r.user_time + r.sys_time)

    total = 0.0
    ranked = []
    for d, times in cost.items():
        mean = sum(times) / len(times)
        est = mean * len(by_dir[d])
        total += est
        ranked.append((est, d, mean, len(by_dir[d])))
    print(f"estimated full-suite cpu: {total:.0f}s ({total / 60:.0f} min)")
    print("slowest directories:")
    for est, d, mean, n in sorted(ranked)[-8:][::-1]:
        print(f"   {d:<26} {n:>5} cases  mean {mean:6.2f}s -> {est:7.0f}s")
    print("statuses:",
          dict(collections.Counter(r.status for r in results)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
