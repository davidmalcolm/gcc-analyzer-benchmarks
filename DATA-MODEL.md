<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (c) 2026 David Malcolm -->
<!-- SPDX-FileContributor: Claude Opus 5 (Anthropic), AI assistant -->

Data model and terminology
==========================

**Status: implemented for BenchProctor, CASTLE and ITC.**  Juliet,
sv-benchmarks and FormAI are not written yet, but the model was
designed against them -- see the per-suite notes.

The purpose was to find a model that fits every suite we want to run
*before* baking one in, because the run-directory format depends on it
and changing that is a breaking change.


What came before
----------------

One concept, `TestCase`, which was simultaneously:

* one source file,
* one compiler invocation,
* one unit of ground truth ("is this file vulnerable?"), and
* one row in every report.

That worked for BenchProctor and CASTLE, where all four genuinely
coincide.  It did not survive contact with ITC: the first ITC adapter
could express only 72 of the suite's 100 test cases, and collapsed
1,804 ground-truth sites into one verdict per file.  It would not have
survived Juliet at all.

Where the code lives now:

| | |
|---|---|
| `gab/model.py` | the four concepts, plus `single_file_case()` for simple suites |
| `gab/suite.py` | `Suite.test_cases()` and `Suite.variants(case, langs)` |
| `gab/suites/sard.py` | SARD-shaped suites; ITC is a ten-line subclass |
| `gab/runner.py` | `VariantRunner`, requirement probing |
| `gab/scoring.py` | `score_variants()`, per-expectation classification |

Run directories are `schema: 2`; schema 1 is not readable.


The proposed model
------------------

Four concepts:

```
suite
 └── test case          the suite's own unit of grouping
      └── variant       one way of building that test case
           ├── command(s)       one spawned process each
           └── expectation(s)   what the analyzer ought to say
```

### test case

Whatever the suite calls a test case.  One `<testcase>` in Juliet's
manifest, one SARD test case in ITC, one `.c` file in CASTLE.  It owns
sources but makes no claim by itself.

### variant

**One way of building the test case**, with its own flags, its own
sources, its own dependencies and *its own expectations*.

The name was the hardest of the four.  "Build" is already overloaded
in this codebase -- `build_dir` is GCC's build tree, `build_type` is
debug-vs-release, and `build` is the configure triplet -- so a fourth
meaning would repeat the mistake that cost us "invocation".
"Scenario" is taken too: BenchProctor's Chains live in
`scenarios/scenario_0142/variant_a/`, where their *scenario* is our
test case.  That same path settles it, because their *variant* is
almost exactly this concept.  Juliet calls its own the "build
variant".

This is the concept the current model lacks.  Four independent needs
demand it, in roughly the order they will matter:

* **Juliet's good/bad split.**  Juliet is designed to be built twice:
  `-DOMITGOOD` keeps only the flawed code, `-DOMITBAD` keeps only the
  fixed code.  Same test case, opposite expectations.  This also gives
  Juliet a false-positive measure it otherwise lacks (see below).

* **Language versions.**  The same source built as C++98, C++11 or
  C++26 can give different answers, because the standard library
  implementation differs and so does what the analyzer can see.  With
  C++ support in `-fanalyzer` close, this matters soon.  It bites in C
  too, if less often: some test cases `#define true` and `false`,
  which is invalid in C23 and so breaks under GCC's current default.
  A variant names the language version, and a test case can declare
  which versions it supports -- the same thing GCC's own `g++.dg`
  expresses with `{ target c++11 }`.

* **ABI and target options.**  sv-benchmarks tasks specify
  `data_model: ILP32`, which means `-m32`.

* **Link-time analysis**, eventually.  A multi-file test case could be
  analysed per translation unit or as a whole program under LTO, and
  the two would find different things.  LTO support in `-fanalyzer` is
  distant, so it must not drive the design -- but the variant concept
  accommodates it when it arrives, which is the point of mentioning it.

Expectations belong to the variant, not the test case, because
`omitgood` and `omitbad` variants of one test case expect opposite
things.

**The suite adapter enumerates the variants of a test case.**  That is
where the knowledge lives: only the Juliet adapter knows about
`OMITGOOD`, and only a suite knows which language versions a given
test case supports.  So the interface is roughly

```python
suite.variants(test_case, langs) -> list[Variant]
```

where `langs` is what the user asked for on the command line:

```
gab run -s juliet --langs c++98,c++11,c++26
```

The adapter intersects the request with what the test case can
actually support -- a case might be "C, anything before C23", because
it `#define`s `true` -- and emits one variant per surviving
combination, crossed with any other axes it has (`omitgood`/`omitbad`).
A test case supporting none of the requested versions yields no
variants and is reported as skipped, for the same reason an unmet
dependency is.

Defaults matter here: running every C++ suite at three standard
versions triples its cost, so a suite declares one default version and
the rest are opt-in.

### command

**One process the runner spawns**, and so the unit it schedules, times
and measures for peak memory.

"Invocation" would be the obvious name, but it is already spoken for
in this codebase: GCC's SARIF output populates `runs[].invocations[]`
with the **cc1** process -- its `arguments` list begins
`/usr/libexec/.../cc1` -- and we parse that for analyzer timings.
That is a choice in how GCC's SARIF output was implemented rather than
something the SARIF spec requires, and arguably not the ideal
modelling, but it is not expected to change.  So within gab,
"invocation" already means the cc1 run, and the driver process needs
its own word.

```
command            one `gcc ...` process; what we spawn and measure
 └── invocation(s) what GCC runs internally, as its SARIF reports it
```

For an ordinary compile the two coincide: one `gcc`, one `cc1`.  For
`gcc a.c b.c c.c -fanalyzer -flto` there is **one command** and, in
GCC's SARIF, three `cc1` invocations plus an `lto1`.  Resource figures
from `wait4` cover the whole process tree and so attribute to the
command; splitting them per invocation would need GCC's own reporting,
and is only worth building if the aggregate turns out to hide
something.

### expectation

**One claim about what the analyzer ought to say.**  Modelled on a
SARIF result location, because for two suites the ground truth already
*is* SARIF:

| field | meaning |
|---|---|
| `kind` | `fail` = a flaw is here; `pass` = nothing is here |
| `cwe` | the weakness, where the suite says; may be a set |
| `locations` | zero or more acceptable (file, line) sites |

`kind` is SARIF's own vocabulary, and ITC's manifests already use it.

Scoring becomes per-expectation rather than per-file:

| | matched by a finding | not matched |
|---|---|---|
| `kind: fail` | true positive | false negative |
| `kind: pass` | false positive | true negative |

An expectation with **no location** is a claim about the whole variant:
"there is a memory-safety flaw somewhere in this program", or "this
program is clean".  That is what BenchProctor (no line data),
sv-benchmarks (property verdicts) and Juliet's `omitbad` variants need.

### Several locations means "any of these will do"

An expectation's `locations` are **alternatives**: a finding at any of
them satisfies it.  CASTLE's `lines: [16, 19]` is one flaw that could
reasonably be reported at either line, so it is one expectation with
two acceptable sites.

Independent defects are simply **separate expectations**.  ITC's one
CWE-1335 result with 15 locations in `bit_shift.c` is 15 defects, so
the adapter emits 15 expectations of one location each.

An earlier draft proposed an `anyOf`/`eachOf` flag on the expectation.
That was the wrong place for it: the distinction is not a property of
an expectation but a question of *how many expectations there are*,
and the suite adapter is where that knowledge already lives.  Dropping
the flag removes a concept and keeps the scoring rule uniform.


How the suites compare
----------------------

| suite | test cases | files per case | ground truth | located? | FP measure | status |
|---|---|---|---|---|---|---|
| BenchProctor C | 1,140 | 1 | CSV: category, true/false, CWE | no | paired clean files | supported |
| CASTLE-C250 | 250 | 1 | JSON: vulnerable, CWE, lines | yes, `anyOf` | paired clean files | supported |
| ITC (SARD 104) | 100 | 2-3 | **SARIF**, `kind` fail/pass | yes, `eachOf` | 590 `pass` sites | supported, with FIXMEs |
| Juliet 1.3 | 64,123 | 1-5 | XML: flaw lines + CWE | yes | `-DOMITBAD` variants | not started |
| sv-benchmarks | 52,256 | 1 | YAML: property + verdict | **no** | `expected_verdict: true` | not started |
| FormAI v2 | ~112k | 1 | JSON from **ESBMC** | yes (one line) | `NON-VULNERABLE` label | WIP adapter |
| Draper VDISC | 1.27M | n/a | HDF5 from **static analysis** | no | n/a | poor fit, see below |

### BenchProctor and CASTLE

The degenerate case: one test case, one variant, one command, one
expectation.  **Their scores must not change** when the model does;
that is the regression test for the whole refactor.

CASTLE's vulnerable tests become one `fail` expectation with `anyOf`
locations; its clean tests one `pass` expectation with no location.
BenchProctor is the same without the locations.

### ITC (SARD test suite 104)

Already SARIF, and already using `kind`:

| | results | locations |
|---|---|---|
| `kind` absent (SARIF default `fail`) | 172 | 1,214 |
| `kind: "pass"` | 51 | 590 |

1,804 expectations across 100 test cases, where today's model sees 72
test cases and throws the rest away.

The `state` property (`good` 23, `bad` 50, `mixed` 27) is **derivable**
from the kinds present, not primary.  That dissolves the current
adapter's "how to handle mixed?" FIXME: a `mixed` case is simply one
holding both polarities.

Each case has 2-3 `.c` files, typically `X.c` plus a driver
`X_main.c`, with headers in `src/include`.

### Juliet 1.3

The suite that most needs the `variant` concept.

* 64,123 test cases, 65,263 flaw markers, 54,484 `.c` files, 641 MB.
* 23,497 cases span 2-5 files (`_22a.c`, `_22b.c`, ...), where the
  flow crosses translation units.  Per-TU analysis will miss these by
  construction; this is the concrete motivation for LTO variants.
* Good and bad code live in the **same file**, separated by
  `#ifndef OMITBAD` / `#ifndef OMITGOOD` and `_bad()` / `_good()`
  naming.
* The manifest marks **flaw lines only** — there are no `pass`
  markers.

That last point would leave Juliet with no false-positive measure,
except that building with `-DOMITBAD` removes the flawed code
entirely, so *any* finding in such a variant is a false positive.  No
function-level reasoning needed.  This is the standard way Juliet is
used, and it falls straight out of the variant concept.

Two practical notes.  8,012 of the `.c` files are Windows-specific
(`w32` in the name) and cannot compile on Linux -- the clearest case
for skipped-with-reason.  And there are 46,749 `.cpp` files: out of
scope only until `-fanalyzer` gains C++ support, which is near, so the
model should not assume C.  Juliet nearly doubles in size on the day
C++ lands, which is itself an argument for settling the scale question
first.

### sv-benchmarks (SV-COMP)

18 GB, 52,256 task definitions.  A different shape of ground truth:

```yaml
input_files: 'array-realloc-1.i'
properties:
  - property_file: ../properties/valid-memsafety.prp
    expected_verdict: false
    subproperty: valid-free
options:
  language_version: c99
  data_model: ILP32
```

The claim is **about the whole program and carries no line number**:
"this program violates valid-memsafety, specifically valid-free".  One
task can assert several properties with different verdicts.

This fits only if an expectation may have no location and may name a
*set* of acceptable CWEs — `valid-memsafety` maps to the analyzer's
memory-safety warnings collectively, not to one CWE.  That is the main
thing sv-benchmarks adds to the model.

Also note `data_model: ILP32` implies `-m32`, a per-variant compile
option, and inputs are often preprocessed `.i` files.

### FormAI v2

~112k AI-generated C programs, single-file, 5.5 GB.  Ground truth is
**ESBMC output**: `category` (VULNERABLE / NON-VULNERABLE / PARSING
ERROR / UNKNOWN (time out)), plus `vulnerable_line`,
`violated_property` and `error_type`.

Two things the model must handle:

* **Unknown verdicts.**  "UNKNOWN (time out)" is not "clean".  The
  current adapter skips such cases; the model should be able to say
  *unknown* explicitly, so that they are excluded from scoring and
  counted visibly rather than silently dropped.
* **Ground truth that is tool output.**  Agreement with ESBMC is not
  the same as correctness.  Any score against FormAI measures
  agreement between two tools, and reports should say so.

The existing adapter takes 15.2s in `tests()` versus ~0.02s for every
other suite, which is what motivated the caching TODO.

### Draper VDISC — a poor fit, and worth recording why

1.27M **function bodies** mined from open source, in three HDF5 files
(~1 GB), labelled by static analysis for five coarse CWE buckets.

Three separate problems:

1. **Not compilable.**  These are bare functions, not translation
   units: no includes, no type definitions, no callers.  `-fanalyzer`
   needs something it can compile.
2. **Labels are static-analyser output**, so the comparison measures
   agreement with another tool rather than ground truth — and the
   authors' own labelling tool had its own false-positive rate.
3. **HDF5 needs a third-party reader** (`h5py`), against the project's
   no-dependencies rule.  Converting offline would be possible, but
   problems 1 and 2 are the real blockers.

Recommendation: do not implement.  Recorded here so the question does
not have to be re-opened.


Cross-cutting concepts
----------------------

### Dependencies

Several suites need things the machine may not have, and the current
behaviour — a `compile-error` result — conflates "the analyzer failed"
with "this machine cannot run this test".

Observed kinds:

| kind | example |
|---|---|
| headers / libraries | BenchProctor needs libcurl, sqlite3, openssl; CASTLE needs mysql; FormAI wants portaudio, SDL2, ncurses, fftw, pcap, qrencode |
| platform | 8,012 Juliet tests are Windows-only |
| ABI / target | sv-benchmarks `data_model: ILP32` needs `-m32` |
| language | sv-benchmarks pins `c99`; `-fanalyzer` has no real C++ support yet |

A dependency most naturally attaches to the **variant** (it is a
property of how you compile), though suites usually declare it per
test case, and it should be expressible per suite as a default.

They are almost always **optional**: a missing libcurl costs you 32 of
BenchProctor's 1,140 tests, not the run.

The practical question is how a dependency is *stated*.  Package names
are not portable -- FormAI's documented list is Debian
(`libmysqlclient-dev`, `freeglut3-dev`), and Fedora spells most of
them differently.  So the dependency should be a **probe** that gab
can evaluate, with package names as an optional hint for the error
message:

```
dependency:
  probe:    header "curl/curl.h"      # compiled, cached per toolchain
  packages: {dnf: libcurl-devel, apt: libcurl4-openssl-dev}
```

A probe is checked once per toolchain and cached, not per test case.
Package hints let `gab suites` print something actionable --
"32 tests need curl/curl.h; dnf install libcurl-devel" -- without gab
pretending to know every distro.

The important behaviour is that an unmet dependency makes a variant
**skipped with a reason**: a state distinct from both failure and
pass, excluded from scoring, and reported as a count.  A run whose
numbers rest on 500 skipped tests must say so unmissably, or scores
differ between machines for invisible reasons.

### Ground-truth provenance

Labels differ in where they come from, and that changes what a score
against them means:

| provenance | suites |
|---|---|
| hand-written and human-reviewed | CASTLE, ITC, Juliet, BenchProctor |
| generated by another tool | FormAI (ESBMC), Draper (static analysis) |
| human-written property verdicts | sv-benchmarks |

For the tool-derived suites a score measures *agreement between two
tools*, not correctness, and reports should say so rather than let a
precision figure imply more than it can.

CASTLE deserves a note in the other direction.  It is small enough
(250 cases) to have been gone over individually, and appears to have
had several rounds of human inspection before publication.  Where we
did find mislabelled cases, they were reported upstream and fixed, so
the apparent false positives we measured earlier were a transient
property of the version we had pinned rather than a weakness of the
suite.  Treat CASTLE's ground truth as good; re-pull before quoting
precision figures from it.

A suite should declare its provenance so reports can carry it.

### Fast and slow suites

Two quite different uses:

* a quick check against a working copy on the laptop, where the whole
  point is a short loop, and
* a full run on the compile-farm box before posting a patch.

So a suite carries a **speed class**.  Per test case is conceivable
later, but a per-suite flag covers the real use and costs nothing.
Today's suites are all "fast" -- BenchProctor is 1,140 tests in 6s --
while Juliet and sv-benchmarks are plainly not.  `gab run -s fast`
should be a thing, and a slow suite should be hard to start by
accident.

A curated smoke subset of a slow suite is the other half of this: a
few hundred Juliet cases chosen for coverage would be far more useful
for the laptop loop than a random `--limit`.

### Scale

Juliet at 64,123 test cases x 2 variants x ~1.3 files is roughly
**170,000 invocations**, against 1,140 for our largest suite today.
sv-benchmarks is of the same order.

At ~0.1s each that is tens of minutes at `-j8` and minutes on the
64-core box, which is fine.  What is not fine is the run directory:
one SARIF file plus one log per command means ~340,000 files.

Individual SARIF files are genuinely useful when debugging a single
result, so the answer is not to stop keeping them -- it is to stop
keeping them as loose files.  Bundle per test case, or write a single
archive with an index, and provide a way to pull one back out:

    gab extract RUNDIR TESTCASE     # write its SARIF to stdout/a file

That keeps the debugging case a one-liner while making the storage
case tractable.  The decision belongs with the schema change rather
than after it.


Open questions
--------------

Settled this round, recorded so they are not re-opened:

* `anyOf`/`eachOf` is gone; several locations are alternatives, and
  independent defects are separate expectations.
* The driver process is a **command**, because "invocation" already
  means cc1 in gab's SARIF handling.
* Unmatched findings are reported, not scored: every suite supplies
  its own false-positive measure (`pass` sites in ITC, `omitbad`
  variants in Juliet, paired clean files in CASTLE and BenchProctor).
* Old run directories get no compatibility shim.  Schema 1 reading is
  kept only long enough to prove BenchProctor and CASTLE numbers do
  not move across the refactor, then deleted.
* Draper VDISC will not be implemented.
* The four concepts are **test case / variant / command /
  expectation**.  "Build" and "scenario" were both rejected for
  colliding with existing vocabulary -- see the `variant` section.
* The **suite adapter enumerates a test case's variants**, given the
  language versions requested on the command line.
* Speed classes are a **per-suite flag** for now, not per test case.

Still open:

2. **Scale first, or model first?**  Juliet implies ~170k commands and
   ~340k files, and doubles again when C++ lands.  Settling the
   run-directory format now avoids a second breaking change; settling
   the model first on the small suites is lower risk.  These can be
   done in one go if the format is designed for bundling from the
   start.

3. **Does an expectation need a CWE *set*?**  sv-benchmarks'
   `valid-memsafety` corresponds to a group of analyzer warnings
   rather than one CWE.  A set is the honest representation; a single
   representative CWE plus the hierarchy from `gab.cwe` might cover
   it.

4. **Curated smoke subsets.**  Speed classes are per-suite, settled.
   Still open: should a slow suite also offer a named fast subset
   (a few hundred Juliet cases chosen for coverage), and is that part
   of the adapter or a config choice?

5. **How far should language-version variants go by default?**  Running
   every C++ suite at three standard versions triples its cost.
   Probably one default version per suite, with the others opt-in.

6. **Should `skipped` be visible in the score, or only in the run
   summary?**  Leaning: both -- scoring excludes them, but every
   report prints the count, and `gab diff` treats a change in the
   skip set as a compatibility warning, since it moves the
   denominator.
