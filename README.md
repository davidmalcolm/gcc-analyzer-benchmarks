<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (c) 2026 David Malcolm -->

GCC Analyzer Benchmarks
=======================

A harness for automatically running and scoring GCC's `-fanalyzer`
against various C static analyzer benchmark suites, for validating
patches to the [GCC static analyzer](https://gcc.gnu.org/wiki/StaticAnalyzer)

```
$ ./bin/gab suites
config: /home/dmalcolm/coding/gcc-analyzer-benchmarks/config.json

  benchproctor-c      1140 cases   1140 variants   1140 expectations (570 fail, 570 pass)   19 categories  [fast]  v2026.11.19.1+g23a5f7bd
                     /home/dmalcolm/coding/benchmark-suites/BenchProctor
  castle-c250          250 cases    250 variants    250 expectations (150 fail, 100 pass)   25 categories  [fast]  v1.2+gafce0a3
                     /home/dmalcolm/coding/benchmark-suites/CASTLE-Benchmark
  itc                  100 cases    100 variants   1804 expectations (1214 fail, 590 pass)    9 categories  [fast]  v2022-03-29T11:22:37-04:00
                     /home/dmalcolm/coding/benchmark-suites/2016-09-12-itc-benchmarks-unzipped
  juliet             64099 cases  102901 variants  77823 expectations (39021 fail, 38802 pass)  113 categories  [slow]  v2022-08-11T10:54:13-04:00
                     /home/dmalcolm/coding/benchmark-suites/2022-08-11-juliet-c-cplusplus-v1-3-1-with-extra-support
  sard-89             1164 cases   1164 variants   1164 expectations (873 fail, 291 pass)    0 categories  [fast]  v2022-03-29T16:37:01-04:00
                     /home/dmalcolm/coding/benchmark-suites/2014-06-08-a-taxonomy-of-buffer-overflows-unzipped
  sv-comp            20625 cases  20625 variants  20653 expectations (10361 fail, 10292 pass)    5 categories  [slow]  vgit-033f2a20c93
                     /home/dmalcolm/coding/benchmark-suites/sv-benchmarks
```

See CITATIONS.md for more details of which 3rd-party suites this can run.

This harness is MIT-licensed.  The 3rd-party benchmarks it runs may
be under different licenses.  See CITATIONS.md for how to credit them.

Single-file self-contained test cases for now. (TODO: actually, some have a few minimal dependencies; document this)

Much of the implementation was written by Claude Opus 5 (Anthropic) in
interactive sessions, from my design and under my review; see AUTHORS.
Files produced that way carry an `SPDX-FileContributor` tag, and
commits made with AI assistance carry an `Assisted-by:` trailer.


Requirements
------------

* runs automatically

* doesn't take "too long" to run (it's currently taking me ~3 hours
of testing to validate a set of patches, so I don't want to add too
much to that).

* runnable on my laptop on working-copy builds of GCC

* runnable on my bootstrap builds (which I do on an aarch64 machine in
the compile farm)

* runnable on locked-down machines that don't have network access

* parallelizable (my test box has 64 cores iirc)

* "ground truth" information for all test cases, so that
we can automatically classify results as true/false positives/negatives,
can generate precision, recall, and accuracy.   Some suites also have their
own scores: CASTLE score, BenchProctor score etc, and also we'll want to
report these.

* detects failures of the tool e.g. ICEs, and flags these visibly

* output of datafiles capturing per test-case reports, in a common format
for ease of reporting/management (JSON? meta-SARIF??), and slurping into a
database (bunsen? see https://sourceware.org/bunsen/)

* "diff"ing tool so that we can compare a patched GCC against a baseline GCC
and see changes, including all test cases that got better and all that got
worse.  Make it easy to investigate such a change; I'll probably want to poke
at in the debugger/file a bug report/etc.

* capture resource usage: peak memory, time taken, so that we can report on
major regressions/improvements.

* no (or few) dependencies: just Python 3.9+

* reuse existing suites (if we're writing our own cases by hand, these can
simply live in GCC's DejaGnu-based testsuite).   Will want to be able to
cache the downloading of these suites.

* FLOSS license; can have AI contributions

* runnable on install of gcc, and also on a not-installed build-directory
build of xgcc/cc1 (for ease of debugging GCC).  Would be nice to be able to
slot in a custom cc1 (for bisecting which commit introduced a change).

* easily subsettable: just run a subset of tests (for ease of debugging GCC)

* SARIF-based, but to get at historical data, would be nice to be able to
also test the versions of the GCC analyzer from before SARIF output was added


Invocation
----------

```
$ ./bin/gab --help
usage: gab [-h] [--version] [-c PATH] [--color {auto,always,never}] [-f {text,json,html}]
           [--json] [--html]
           {suites,toolchains,run,score,diff,failures,show} ...

Benchmark GCC's static analyzer (-fanalyzer).

positional arguments:
  {suites,toolchains,run,score,diff,failures,show}
    suites              list configured suites
    toolchains          list configured compilers
    run                 run a suite under a compiler
    score               score a run directory
    diff                compare two run directories
    failures            list the false positives and false negatives in a run
    show                dump a run directory as JSON

options:
  -h, --help            show this help message and exit
  --version             show program's version number and exit
  -c, --config PATH     config file (default: ./config.json or $GAB_CONFIG)
  --color {auto,always,never}
                        colourise output (default: auto -- on only when writing to a
                        terminal, never under NO_COLOR)
  -f, --format {text,json,html}
                        output format (default: text)
  --json                shorthand for --format json
  --html                shorthand for --format html
```
