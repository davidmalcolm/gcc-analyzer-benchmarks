<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (c) 2026 David Malcolm -->
<!-- SPDX-FileContributor: Claude Opus 5 (Anthropic), AI assistant -->

Citations
=========

How to credit the benchmark suites this harness runs.  None of them are
vendored into this repository -- `config.json` points at your own
checkouts -- so their licences and citation requirements are theirs, not
ours.  This harness itself is MIT; see LICENSE.

If you publish numbers produced by `gab`, cite the suite, and say which
*version* of it you ran: both suites below change between releases.
Every run directory records the suite version and a `content_hash` over
the exact test data, which is what makes a published number reproducible.


Bundled third-party data
------------------------

### MITRE CWE catalogue

`gab/data/cwe.json` holds CWE names and ChildOf relations, generated
from MITRE's published catalogue by `scripts/generate_cwe_data.py`.
It is committed rather than fetched so that `gab` needs no network at
runtime -- which matters on test machines that have none -- and so
that a run's CWE vocabulary changes only in a visible commit.

    Common Weakness Enumeration (CWE), The MITRE Corporation.
    https://cwe.mitre.org/

CWE is free to use for research, development and commercial purposes
under the CWE Terms of Use.  Those terms require that any copy
reproduce MITRE's copyright designation and the licence itself, so the
full text is committed alongside the data as
`gab/data/CWE-TERMS-OF-USE.txt`.  The generated file points at it from
its `_license` and `_terms_of_use` fields, so the obligation travels
with the data rather than living only in this file.

    Copyright (c) 2006-2026, The MITRE Corporation.
    CWE, CWSS, CWRAF and the CWE logo are trademarks of
    The MITRE Corporation.

Regenerate when MITRE publishes a new version:

    python3 scripts/generate_cwe_data.py


Currently supported
-------------------

### CASTLE-C250

MIT licensed (Copyright (c) 2025 Richard A. Dubniczky).
https://github.com/CASTLE-Benchmark/CASTLE-Benchmark

Patched version here:
https://github.com/davidmalcolm/CASTLE-Benchmark/tree/fixes-for-gcc-analyzer

Dataset version 1.2, dated 2025-03-13: 250 tests, 150 vulnerable,
25 CWEs.

The paper also defines the **CASTLE Score**, implemented in
`gab/castle_score.py` from section 3.3 of the preprint
(https://arxiv.org/abs/2503.09433), since the repository ships the
dataset but no scorer.  Note that it is a reimplementation from the
paper, not a port of reference code, and that our numbers for GCC do
not currently reproduce the paper's -- see TODO.md for the open
questions about how their evaluation counted findings.

```bibtex
@inproceedings{castle2025dubniczky,
author = {Dubniczky, Richard A. and Horv\'{a}t, Krisztofer Zoltan and Bisztray, Tam\'{a}s and Ferrag, Mohamed Amine and Cordeiro, Lucas C. and Tihanyi, Norbert},
title = {CASTLE: Benchmarking Dataset for Static Code Analyzers and LLMs Towards CWE Detection},
year = {2025},
isbn = {978-3-031-98207-1},
publisher = {Springer-Verlag},
address = {Berlin, Heidelberg},
url = {https://doi.org/10.1007/978-3-031-98208-8_15},
doi = {10.1007/978-3-031-98208-8_15},
booktitle = {Theoretical Aspects of Software Engineering: 19th International Symposium, TASE 2025, Limassol, Cyprus, July 14--16, 2025, Proceedings},
pages = {253--272},
numpages = {20},
keywords = {Security, Static Code Analysis, Security Analysis, Generative AI, Large Language Models},
location = {Limassol, Cyprus}
}
```

GCC analyzer improvements driven by this suite are tracked in
https://gcc.gnu.org/bugzilla/show_bug.cgi?id=128964

### BenchProctor

Apache-2.0 licensed; the C test sources carry
`SPDX-License-Identifier: Apache-2.0`.
https://github.com/TheAuditorTool/BenchProctor

**There is no paper.**  Cite the repository and the release, which
matters more here than for most suites: BenchProctor draws a changing
subset from a larger private pool, and deliberately renames test files
between releases so that tools cannot recognise them.  Two releases are
not the same benchmark.

```bibtex
@misc{benchproctor,
  title        = {BenchProctor: a SAST benchmark suite},
  author       = {{TheAuditorTool}},
  howpublished = {\url{https://github.com/TheAuditorTool/BenchProctor}},
  note         = {Release 2026.11.19.1},
  year         = {2026}
}
```

GCC analyzer improvements driven by this suite are tracked in
https://gcc.gnu.org/bugzilla/show_bug.cgi?id=128852 -- note that
Bugzilla's HTML is behind bot protection, but the REST endpoint
`https://gcc.gnu.org/bugzilla/rest/bug/128852/comment` is readable.

### ITC-Benchmarks (SARD testsuite 104)

BSD licensed.

https://samate.nist.gov/SARD/test-suites/104

Download from https://samate.nist.gov/SARD/downloads/test-suites/2016-09-12-itc-benchmarks.zip

sha256sum: 7940a898b8a0159239e1687e5af0a3db220a2b6fdc8811a87d01e4b6a62f6514

Point the config at a directory containing an unzipped copy e.g. via:
```shell
unzip 2016-09-12-itc-benchmarks.zip -d 2016-09-12-itc-benchmarks-unzipped
```

```bibtex
@inproceedings{inproceedings,
author = {Shiraishi, Shinichi and MOHAN, Veena and Marimuthu, Hemalatha},
year = {2015},
month = {11},
pages = {},
title = {Test Suites for Benchmarks of Static Analysis Tools},
doi = {10.1109/ISSREW.2015.7392027}
}
```

SARD obtained these from https://github.com/regehr/itc-benchmarks
and seem to have added .sarif files giving ground-truth labelling beyond
what that git repo had.

GCC analyzer improvements driven by this suite are tracked in
https://gcc.gnu.org/bugzilla/show_bug.cgi?id=129005

### A Taxonomy of Buffer Overflows (SARD testsuite 89)

"A Taxonomy of Buffer Overflows for Evaluating
Static and Dynamic Software Testing Tools"
Kendra Kratkiewicz, Richard Lippmann

https://samate.nist.gov/SARD/test-suites/89

https://www.ll.mit.edu/r-d/publications/taxonomy-buffer-overflows-evaluating-static-and-dynamic-software-testing-tools

### SV-COMP

https://gitlab.com/sosy-lab/benchmarking/sv-benchmarks
From SV-COMP: https://sv-comp.sosy-lab.org/
This embeds part of the Juliet testsuite, but also many other tests.
The harness only runs part of the sv-benchmarks C suite;
see `gab/suites/svcomp.py` for more information.


### Juliet C/C++ Test Suite (v1.3.1)

Public domain, developed by the NSA's Center for Assured Software.
64,099 C/C++ test cases (38,802 C, 25,297 C++) across ~120 CWE
families -- far larger than anything else the harness runs, and the
reason the run/score split exists.  The C++ cases are enumerated but
skipped until `-fanalyzer` gains C++ support; 5,906 C cases are
Windows-only (`w32`) and skip with a reason.

We run the "with extra support" re-release, which reshapes the
distribution into one directory per test case, each with its sources,
its own Makefile, and SARD ground truth; the whole suite is aggregated
in a top-level `sarifs.json`.  Every case is "mixed" (good and bad
flows in the same sources) and every result is a flaw, so the
false-positive measure comes from building each case twice:
`-DOMITGOOD` keeps the flawed flow (scored for recall against the
manifest's flaw lines), `-DOMITBAD` keeps the fixed code (any finding
is a false positive).  See `gab/suites/juliet.py`.

Download from https://samate.nist.gov/SARD/downloads/test-suites/2022-08-11-juliet-c-cplusplus-v1-3-1-with-extra-support.zip

sha256sum: 331b288f17ea95076d76e7bcc1d0e307f9e78241b16e744340213c8e2986919a

Point the config at a directory containing an unzipped copy e.g. via:
```shell
unzip 2022-08-11-juliet-c-cplusplus-v1-3-1-with-extra-support.zip \
  -d 2022-08-11-juliet-c-cplusplus-v1-3-1-with-extra-support
```

```bibtex
@article{boland2012juliet,
  author  = {Boland, Tim and Black, Paul E.},
  title   = {Juliet 1.1 {C/C++} and {Java} Test Suite},
  journal = {Computer},
  volume  = {45},
  number  = {10},
  pages   = {88--90},
  year    = {2012},
  doi     = {10.1109/MC.2012.345}
}
```

NIST's own listing gives the first author as "Frederick Boland Jr." and
titles it "The Juliet 1.1 C/C++ and Java Test Suite"; IEEE uses "Tim
Boland" and omits the leading article.  Same paper.
https://www.nist.gov/publications/juliet-11-cc-and-java-test-suite

Juliet is hosted by SARD, the Software Assurance Reference Dataset
maintained by NIST SAMATE (https://samate.nist.gov/SARD/), which also
hosts ITC and SARD-89 above; cite the specific test-case set rather
than SARD as a whole.
Overview: https://csiac.dtic.mil/articles/sard-thousands-of-reference-programs-for-software-assurance/

GCC analyzer improvements driven by Juliet are tracked in
https://gcc.gnu.org/bugzilla/show_bug.cgi?id=129552


The tools we check ourselves against
------------------------------------

`gab score` is validated against BenchProctor's own `scripts/score_sarif.py`
(Apache-2.0, in their repository): both report TP 127 / FP 0 / FN 143 /
TN 270 and a category-averaged +47.0% for system GCC over the nine
in-scope categories.  Keeping that agreement is the best evidence we
have that the harness measures what the suite's authors intended.


Ideas for other suites
----------------------

* https://github.com/FormAI-Dataset
  "FormAI Dataset is a large collection of AI-generated compilable and
  independent C programs with vulnerability classification."


Rejected suites
---------------

### Draper VDISC

* https://arxiv.org/abs/1807.04320
  "Automated Vulnerability Detection in Source Code Using Deep Representation Learning"
    https://osf.io/d45bw/overview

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
