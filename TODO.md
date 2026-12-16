<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (c) 2026 David Malcolm -->
<!-- SPDX-FileContributor: Claude Opus 5 (Anthropic), AI assistant -->

TODO
====

Status as of 2026-12-07.  Run, score and diff all work end to end
against BenchProctor, CASTLE, ITC, and SARD-89 on my laptop, and work well enough
on a compile-farm machine to do (very) basic validation of candidate
patches for GCC (some tests are skipped due to missing headers).

What exists: `gab suites`, `gab toolchains`, `gab run`, `gab score`,
`gab diff`, `gab show`.  Run directories hold raw SARIF, flattened
findings (including codeFlow path lines), per-test rusage, SARIF
`invocations` data, embedded ground truth, a suite content hash and full
toolchain identity.  `score` and `diff` both take `--json` and return
meaningful exit codes, for driving from a bisection script.

`gab score` is validated against BenchProctor's own `score_sarif.py`:
both give TP 127 / FP 0 / FN 143 / TN 270 and a category-averaged score
of +47.0% for system GCC over the 9 in-scope categories.


Open decisions
--------------

* **What counts as a detection.**  All five rules below are implemented
  and selectable with `gab score --match`; `path+1` is the current
  default, and `--compare-matchers` prints the whole table.  The default
  still wants your sign-off.  Measured on CASTLE under system GCC,
  ignoring CWE identity:

  | rule | TP | FP | precision | recall |
  |---|---|---|---|---|
  | file-level (any analyzer finding) | 44 | 6 | 0.880 | 0.293 |
  | primary line exact | 32 | 6 | 0.842 | 0.213 |
  | event path touches a truth line | 33 | 6 | 0.846 | 0.220 |
  | path OR primary +-1 | 34 | 6 | 0.850 | 0.227 |

  The 44 vs 34 gap is 11 files where `-fanalyzer` reported a *real but
  different* bug than the labelled one.  Count them as TP, FP, or exclude
  them?  They are good outcomes for GCC but not detections of the flaw
  under test.  Suggested default is `path OR primary +-1`, but this is
  yours to call.

* **Whether to report a CWE-matched variant at all.**  Current steer is
  that TP/FP/FN matter and CWE identity does not.  The data supports
  that: on BenchProctor every reported CWE already equals ground truth
  exactly, so a CWE-aware rule changes nothing there, and on CASTLE it
  mostly penalises adjacent-but-correct CWEs (253 vs 690, 761 vs 401).

* **An "on the side" record of ground truth we disagree with.**  Not
  built; design sketched below, decision open.

  We keep accumulating cases where a suite's label and the analyzer's
  output disagree and the analyzer is not obviously in the wrong.  They
  are currently scattered through this file as prose.  They are not all
  the same thing, and the five kinds want different responses:

  1. **The verdict label is simply wrong.**  CASTLE's six "not
     vulnerable" files with unchecked `socket()` fds.  Reportable
     upstream, and these do get fixed, so the disagreement is
     *temporary*.
  2. **The suite is right under its own property, and so are we.**
     See the worked example below.  Nobody will fix this; the
     disagreement is *permanent*.
  3. **The suite's *configuration* metadata is wrong** -- data model,
     language version, required headers.  SV-COMP's seven mislabelled
     ILP32 tasks.  Also reportable upstream, but *not* a dispute: see
     "scoring, not the run" below.  Belongs in the adapter as an
     override table, next to the existing `GCC14_DOWNGRADES` and
     `-std=gnu17` workarounds.
  4. **Convention mismatch** -- CASTLE marking the allocation site
     where GCC reports where the last reference dies.  A matcher
     problem, already handled by `path+1`.  Must *not* become a
     per-test annotation.
  5. **Real-but-different bug** -- the 11 CASTLE files above.  A
     global scoring policy question, not a per-test fact.

  Only kinds 1 and 2 belong in an overlay, and they should be
  distinguishable, precisely because one is expected to disappear and
  the other never will.

  Worked example of kind 2, from the PR127569 A/B run on aarch64
  (control vs experiment, 2026-12-08): "analyzer: complain about
  returning freed pointers" takes `return_freed_ptr` from 1/18 to
  18/18, and costs exactly 10 new FPs, all the same Juliet idiom --
  `CWE415_Double_Free__malloc_free_<type>_{42,61}_good`, 5 types x 2
  flow variants of one function:

      static char *goodB2GSource(char *data)
      {
        data = (char *)malloc(100UL);
        if (data == 0) ldv_exit_2(-1);
        free((void *)data);
        return data;          // "return of freed pointer"
      }

  The caller assigns the result and never touches it.  SV-COMP's
  `valid-memsafety` is valid-free AND valid-deref AND valid-memtrack,
  and a dangling value that is never dereferenced or re-freed violates
  none of the three -- so the suite's label is correct under its own
  property.  C11 6.2.4 (and DR 260) make the value indeterminate after
  `free`, so copying it is UB -- so GCC is correct too.  This is a
  disagreement about the property, not a mislabelled test.

  Design, if we build it:

  - **Disputes apply to the *scoring* of a run, not to the run.**  A
    dispute is a policy applied to fixed observations, exactly like a
    matcher (`--match`, `--compare-matchers`), not an observation in
    its own right.  The run does embed the suite's ground truth, and
    that stays: the run records what the suite said, pinned by
    `content_hash` -- data; the overlay is our commentary on it --
    opinion, and opinions get revised.  The decisive argument is the
    trend series, which needs to re-score *old* runs under a *revised*
    overlay; bake disputes in at run time and discovering that a
    dispute was wrong means re-running every GCC release to fix the
    plot.  Scoring-time makes it a re-score of run directories we
    already have, which is what the run/score split was built for.

    Corollary, and a useful test for what the overlay may contain:
    **if applying it would change the compile command, it is not a
    dispute.**  That is what separates kind 3 from kind 1 -- a wrong
    data model cannot be fixed at scoring time, so it is an adapter
    override, not an overlay entry.

  - **An overlay file per suite, never a patched fork.**  The thing to
    preserve above all is that `gab` can still produce *the suite's own
    number*; that is what makes `gab score` checkable against
    BenchProctor's scorer and against published CASTLE figures.  Same
    reasoning that already keeps `out_of_scope_categories()` out of
    `score` by default.  Commit the overlay to this repo rather than
    keeping it beside the suite checkout -- it needs review, it needs
    to be hashable for the provenance point below, and a run on a
    network-less test box must not depend on fetching it.  Same
    argument CITATIONS.md already makes for `gab/data/cwe.json`.

  - **The score output must pin the overlay.**  The run is immutable
    and the overlay is not, so a score is only reproducible if it
    records *which* overlay produced it: a version or content hash in
    the JSON, the way the run manifest carries `content_hash` and the
    toolchain identity.  This is the hook the published trend series
    needs -- each point says "scored under overlay X", so a figure
    that moved because the overlay changed is distinguishable from one
    that moved because GCC did.  Without it, scoring-time disputes are
    reproducible in principle and untraceable in practice.
  - **Annotate by default, apply only on request.**  `score` prints the
    suite's number with an `N disputed` banner; `gab trend
    --apply-disputes` re-scores each disputed expectation into the
    "the analyzer was right" cell, footnoting the first column where
    that changed a number, and always keeps the suite's own numbers
    one flag away (the JSON carries both series).  `score`'s own
    headline numbers stay annotate-only for now -- applying there
    has to answer the macro-average, CASTLE Score and diff
    exit-code interactions first.
  - **A caveat in the output whenever any dispute is active**, so we
    are reminded without having to go looking.  Reuse the existing
    mechanism rather than inventing one: `diff.py` already has
    `warn(scope, message)` with scopes `results` and `perf`, rendered
    by `gab diff` under `!! caveats on these results:` and carried
    into the JSON as `caveats`.  Disputes are a `results` caveat.
    `gab score` has no caveat channel today -- only the `!! N test(s)
    excluded from scoring` banner -- so it needs one, and the two
    should look alike, since both say "this number is not the naive
    reading of the suite".  "Active" should mean *consulted by this
    run*, not merely present in the overlay file: a dispute against a
    test the run skipped, or that upstream has since fixed, must not
    raise a caveat, or the caveat becomes background noise and stops
    being read.  Since disputes are scoring-time, "active" is a
    property of a *score*: `score` and `diff` raise the caveat, while
    `run` and `show` say nothing about disputes at all.
  - **Every dispute carries a rationale**, and an upstream link and
    status where applicable.  If a dispute cannot be written down that
    way, it is not one.
  - **`gab diff` must flag disputes added between the two runs.**
    "Score improved because GCC changed" and "score improved because we
    added ten disputes" must never look alike.
  - **Key on test name plus a content hash.**  BenchProctor
    deliberately renames files between releases, so a name-keyed
    overlay goes stale invisibly.  Warn when content moves under a
    dispute -- the same skew detection `diff.py` already does for
    revisions.

  On how much this matters: for the tool's main job -- acceptance-testing
  candidate GCC patches against trunk -- disputes are low-stakes, because
  what we read there is the *delta* between two runs, and a dispute
  applied to both sides cancels.  Today's ten would have shown up as
  "+17 TP, +10 FP, all one idiom" either way.  The stakes are in the
  other use we want: published historical trends across GCC releases,
  which are absolute numbers, standing alone, read by people who cannot
  see the overlay.  There the hazard is real -- a dispute added in 2027
  silently lifts every figure from 2019 onwards -- and the points above
  are what defuse it.  Worth being explicit that the trend series is
  the demanding consumer here, and designing for it rather than for the
  patch-acceptance case.

  Suggested first step: **annotate-only, no scoring change at all.**  A
  JSON file per suite plus a marker in the output gets most of the
  value -- we can see what we dispute and justify a published number --
  for very little machinery, and it subsumes the upstream-report
  tracking currently kept as prose under "Issues to raise with the
  suites", so `gab` could re-check those against each new suite
  release.  The scoring semantics (interaction with the macro-average,
  with CASTLE Score, with diff exit codes) is where the complexity
  lives and can be deferred.

  Open question: does a dispute attach to the **expectation**
  or to the **test case**?  The ten above are "this file's `pass`
  expectation is wrong for property X" -- expectation-level.  The
  CASTLE ones are closer to "this whole file is mislabelled".
  Expectation-level is strictly more expressive and matches the data
  model's current granularity, at the cost of being more verbose to
  write by hand.


Ongoing
-------

* Keep CITATIONS.md current as suites are added.  Juliet's entry now
  pins the v1.3.1 release and its sha256, which needs updating whenever
  we move to a new one; BenchProctor's entry likewise pins a release.

* Extend the test suite as features land.  329 tests exist (`./run-tests`),
  covering every command in every output format, every matching rule, and
  the compiler-failure paths.  They need neither a GCC nor a benchmark
  checkout: `tests/fixtures.py` generates a synthetic suite and a stub
  compiler that fakes ICEs, hangs and truncated SARIF on demand, and
  `tests/test_juliet.py` checks the Juliet adapter's enumeration against
  a synthetic mini-checkout.  Not yet covered: the suite adapters against
  real BenchProctor/CASTLE layouts, and `Runner` parallelism under load.


Near-term
---------

* Validate `gab score` against the manual numbers in
  https://gcc.gnu.org/bugzilla/show_bug.cgi?id=128852 whenever that bug
  gains a new comparison -- comment #8's manual gcc 16 -> 17 diff was
  reproduced exactly by `gab diff` (uninit_variable 29 -> 30, total
  127 -> 128, +47.0% -> +47.4%, gained test benchmark_test_01026), which
  is the best cross-check we have that the harness agrees with how you
  actually read these results.  Note the bug is behind Anubis
  bot-protection: fetching the HTML fails, but the REST endpoint
  `https://gcc.gnu.org/bugzilla/rest/bug/<id>/comment` works.

* **The CASTLE Score: the paper and the authors' code are two
  different metrics.**  `gab/castle_score.py` implements the paper
  (equations 1-2 of section 3.3).  The authors' own implementation,
  in CASTLE-Source/charts.ipynb, does something else, and it is the
  code that produced the published numbers:

  - Paper, per test: `5 - (|t(d)|-1) + B(cwe)` / `2` / `-|t(d)|`.
  - Code: classify each test, then
    `5*tp + 2*tn + (-1)*fp + 0*fn + bonus`, with the bonus accumulated
    in a separate loop.
  - Detection in the code is `finding.line in test.lines OR
    finding.cwe in {cwe} + parents + children` -- far more lenient
    than the paper's "v_i in t(d_i)", and the likely reason they
    report TP 41 for GCC where our CWE-equality rule gives 25.
  - Their bonus loop reads `if cwe in cwe_toplist and tps > 0`, where
    `tps` is the *running total*, not the current test's result.  So
    after the first true positive every later Top-25 test contributes
    a bonus whether or not it was detected.  Looks like a bug; it
    inflates scores.  Reported as https://github.com/CASTLE-Benchmark/CASTLE-Source/issues/2

  Decide whether to add an "as-implemented" mode alongside the
  paper-faithful one.  Only the former can reproduce published
  numbers; only the latter matches what the paper says.

* The Top-25 table is settled: use MITRE's real 2024 list, which is
  what equation (1)'s reference [30] specifies and what the authors'
  code contains.  The paper's Table 2 disagrees for nine of the
  dataset's CWEs and is not used by their code.  Switching to the real
  list moved our GCC 16 score from 320 to 306.

* How the authors ran GCC, from CASTLE-Source/wrappers/gcc-fanalyzer:
  `<compile> -Wall -Wextra -fanalyzer`, on Ubuntu 24.04 (GCC 13.3,
  default gnu17 -- which is why they met none of the C23 problems we
  did), parsing *text* output with a regex over every
  `file:line:col: type: message`, and taking the CWE from a
  `[CWE-nnn]` suffix.  So their "GCC Fanalyzer" row scores GCC's whole
  warning output: 37 `-Wunused-parameter` and 24 `-Wsign-compare`
  findings, none carrying a CWE, count against it.  Confirmed
  independently: counting all warnings leaves exactly 76 of 100 clean
  files quiet, which is their TN=76 to the test.

* Note the paper we worked from is the arXiv preprint; the published
  version and the project website report different GCC numbers.  The
  Top 25 standing table agrees between preprint and website.

* Add a `--fail-on` selector to `gab diff` so a bisection script can say
  which property it is bisecting for (any regression / new crash only /
  a specific test changing outcome).  Today the exit code is 1 for any
  regression or new crash, 2 for incomparable runs, which covers the
  common cases but not "bisect this one test".

* Scoring currently excludes tests whose compile failed, and `gab score`
  exits 1 when any were excluded.  Check that this is the behaviour you
  want from a bisection script before relying on it.

* Suites now declare `out_of_scope_categories()` (BenchProctor: the
  ten injection/crypto categories; CASTLE: none), recorded in each run
  manifest so run directories stay self-contained.  `gab failures`
  honours it by default.  `gab score` and `gab diff` deliberately do
  not -- a silently narrowed score would mislead, and comparability
  with published numbers depends on stating the scope -- so those
  still need explicit `--skip-category`.  Revisit if that proves
  tedious in practice.

* Run the 4 toolchains x 2 suites baseline matrix.  Never done; would
  establish whether `symbolic` moves any result against `pristine`, and
  shake out ICEs.  Only `pristine` vs `symbolic` is a clean *timing*
  comparison -- see the checking-level note below.

* Pull BenchProctor's 2026.11.22 release and check what moved.  Version
  pinning via `--suite-version` already exists.

* Confirm or refute the wall-time noise hypothesis.  Run-to-run spread on
  identical work is 6.3% median / 26% p95 for wall, 2.9% / 10.5% for CPU
  time, but only 0.44% / 1.3% for peak RSS.  Suspected cause is `-j8`
  contention; test by repeating at `-j1`.  If confirmed, document that
  timing-sensitive runs must be serial and that RSS is the trustworthy
  metric.

* `failures` command should show `compile-error` results


Medium-term
-----------

* **Juliet follow-ups.**  The v1.3.1 adapter (2026-12-14) emits two
  variants per case (`omitgood` for recall, `omitbad` for precision),
  skips w32 and C++ cases with reasons, and offers a stratified
  `sample_per_cwe` smoke subset (config entry `juliet-smoke`).
  Remaining:

  - Full run on the compile-farm box (64 cores; ~109k commands,
    ~5 CPU-h, minutes at -j64).  The laptop smoke run
    (1,248 commands) took 12s wall at -j8.
  - **Decide `out_of_scope_categories()`.**  The smoke run shows many
    zero-recall categories that are code-quality or insecure-practice
    CWEs no analyzer check targets (Unused Variable, Dead Code, Use of
    Incorrect Operator, crypto, ...).  Listing them stops their FNs
    drowning the signal, as BenchProctor's injection/crypto categories
    already do.
  - C++ variants when `-fanalyzer` gains C++ support (25,297 cases;
    needs `-std=c++14` for the dynamic-exception-spec cases -- see
    the notes in gcc-analyzer-integration-tests).
  - Enumeration takes ~10s (~800 MiB transiently); the adapter-caching
    TODO below applies here too.

* Other suites: the CASTLE paper has a handy catalog of suites (might
  be in the repo also)

* Resource-regression reporting: flag tests whose time or peak RSS moved
  substantially between runs.  Data is captured; nothing consumes it.

* Apply the trend machinery to `gab diff`: a diff IS a two-point trend,
  so the notes schema (from/to column pair, category annotations,
  drill-down reports) and the disputes annotations should work there too,
  rather than the trend command owning them exclusively.

* Database export for historical tracking (bunsen, or just SQLite).  The
  JSONL format was chosen partly for this.

* `gab export --sarif` to view a whole run in SARIF tooling.  The earlier
  "should the report format itself be meta-SARIF?" question was settled
  as no -- SARIF has nowhere natural to put peak RSS, TN or FN -- but an
  export path costs little.

* First-class support for slotting in a custom `cc1`, for bisecting which
  commit changed a result.  Possible today via `extra_args`/`env` in
  config, but undocumented and untested.

* Optimization level: GCC's -fanalyzer runs relatively late compared to
  other analysis tools, and is affected by the optimization level, and
  (I believe) by "-g" since this can affect line number information
  seen by the analyzer.  So we may want to test across unoptimized vs
  various optimizations levels and with/without -g as other dimensions
  of the data, and capture these.

* Bisection: I have a (large) collection of builds of cc1 at each revision
  for regression bisection, and a bisection tool that, given a script to
  identify a property of interest, identifies in which cc1 revision the
  property changes (e.g. historically we typically use this for crashes,
  or for false positives of warnings ).  I think I'll eventually want to
  be able to run "gab" within one of these scripts to determine which gcc
  patch affected a benchmark result/property.

* GCC revisions identified in the form r<major>-<count> seem to be based
  on `HEAD`, but this doesn't take into account local commits applied
  on top of `origin/HEAD`.  For example, with `origin/HEAD` at
  173072492587491dea9e2b0a9d02da9e4dff2c65 and 27 local commits on top
  where HEAD is 22ec631d752d7bf358233d65e3852288beade85c,
  `testsuites` reports `r17-6305-g22ec631d752d7b on HEAD`, when
  it should report something like:
  `r17-6278-g17307249258749 + 27 local commits`.  diff.py's _revision_skew
  would need to handle this also (perhaps convert these revisions from 'str'
  to a class?)


Longer-term
-----------

* **Scoring report quality, not just detection.**  The guiding principle
  is that a report must let a GCC user see what the analyzer was
  thinking, and no benchmark suite measures this.  Idea on the table:
  synthesise ground truth for message wording (regexes?) augmenting the
  existing ground truth.  Deliberately not started.

* Historical `-fanalyzer` versions.  SARIF plumbing differs by release:
  `-fdiagnostics-add-output=sarif` exists from GCC 15; GCC 13-14 only
  have `-fdiagnostics-format=`, which takes over stderr; GCC 10-12 have
  no SARIF at all (a custom JSON format, removed in GCC 16).  GCC 16 also
  changed which directory SARIF is written to (PR diagnostics/110522,
  commit 6fe28020cae5), so output location differs for 13-15.  A
  toolchain abstraction over "how do I get machine-readable output from
  this compiler" would be needed.  -- DONE: gab/toolchain.py now probes
  for and caches a per-toolchain "output mode" (sarif-file, sarif-stderr
  for 13-14 via -fdiagnostics-format=sarif-stderr, json-stderr for 10-12
  via -fdiagnostics-format=json), overridable with an "output_mode" key
  in the toolchain's config entry; the runner promotes captured stderr
  to the run's sarif/ path in the stderr modes, and gab/sarif.py parses
  the old JSON format (whose event path lives in "path" and whose CWE
  lives in "metadata", verified against real 10.5.0/12.3.0/13.2.0).
  Remaining: actually running the suites across the whole release
  history on the machine with the cc1 builds.

* Per-test kernel-level performance data (SystemTap / eBPF).  Deferred,
  and the case is weak as stated: `wait4` already gives per-process peak
  RSS stable to under 1%, unprivileged, and works on the cfarm box.  The
  noisy metric is wall time, which tracing would measure rather than fix.
  Worth doing only against a specific question `rusage` cannot answer --
  page-fault profiles, or allocation behaviour over time.

* C++ test cases.  Everything so far is C.   Note that GCC -fanalyzer
  doesn't support C++ yet, or, at least has heavy caveats.  I hope to
  support it in the forthcoming GCC 17 release.  We may need to recommend
  a minimum optimization level to users when using the C++ stdlib since
  without inlining the analyzer burns its analysis budget on trivial constructs.


Issues to raise with the suites
-------------------------------

* **CASTLE: tests whose flaw modern GCC rejects at the front end.**
  `CASTLE-822-1` (untrusted pointer deref) fails `-Wint-conversion` and
  `CASTLE-843-2` (type confusion) fails `-Wincompatible-pointer-types`;
  both became errors in GCC 14, so `-fanalyzer` never runs on them.  We
  work around it with `-Wno-error=` so the analyzer gets a chance.
  Several other files predate C23 (`nullptr` used as an identifier,
  implicit declarations), handled with `-std=gnu17`.

* **CASTLE: mislabelled "not vulnerable" files.**  All 6 apparent false
  positives are correct diagnostics -- mostly unchecked file descriptors
  from `socket()` -- in files labelled not-vulnerable-to-CWE-X.  Anyone
  quoting a CASTLE precision number for GCC should know this.

* **CASTLE: line-number conventions for leaks.**  Ground truth marks the
  allocation site or the faulty check; GCC reports where the last
  reference dies (a `return`, or the closing brace).  Not a bug in either
  party, but worth recording as a known scoring hazard.  Worked examples:
  `CASTLE-401-3`, `CASTLE-253-5/6`, `CASTLE-835-1` (loop header vs body).

* **CASTLE: needs `mysql/mysql.h`** (9 tests).  `mariadb-connector-c-devel`
  on Fedora.  Will need installing on the cfarm box too.

* BenchProctor rotates its contents between releases and deliberately
  changes filenames.  Handled via `--suite-version` and the run's
  `content_hash`, but any cross-release comparison needs care.


GCC findings worth following up
-------------------------------

* **`-Wanalyzer-fd-use-without-check` and `-Wanalyzer-write-to-string-literal`
  emit no CWE taxon** in GCC 16's SARIF; every other analyzer warning
  does.  Costs the analyzer credit under any CWE-aware scoring.

* **BenchProctor use-after-free: 8/30 detected**, against 30/30 for
  double-free, memory-leak and null-deref, and 29/30 for uninitialised
  value.  Stands out sharply from its neighbours; worth understanding
  what those 22 cases have in common.

* The copr build has `-fchecking=2` (trunk's `yes,extra` default), not
  release checking.  Its timings are not comparable with
  `/usr/bin/gcc`'s.  Not a bug, but a trap when reading results.
