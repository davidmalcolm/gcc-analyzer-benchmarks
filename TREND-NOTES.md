<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (c) 2026 David Malcolm -->
<!-- SPDX-FileContributor: Claude Code (Anthropic), AI assistant -->

Trend notes: annotation conventions for agents
=============================================

Instructions for subagents (or humans) writing the annotations that
`gab trend --notes FILE` renders into the trend page.  Everything
here describes what the code in `gab/trend.py` (loading, matching)
and `gab/htmlout.py` / `gab/markdown.py` (rendering) actually does;
when the code and this file disagree, the code wins and this file
gets fixed.

The point of a note is that a reader who clicks a moved block in the
trend page lands on its story: what moved, why, and where the
evidence is.


The files
---------

A trend's notes live in scratch, beside the runs they annotate:

    runs/<trend>/notes/
      entries-<agent>.json    one JSON list per agent, merged into
                              notes.json (do not write notes.json
                              yourself; the merge is mechanical)
      reports/<agent>.md      the full report each entry can point at
      notes.json              the merged file, passed via --notes

Scratch first: these are interpretations that will churn.  Durable
ones get promoted to committed annotations later; do not commit the
scratch tree.

Everything is read-only except `notes/`: run directories and suite
checkouts are never modified, and bugs are filed by the maintainer,
never by an agent.  Frame findings as "bug-report candidate" with
the evidence; do not file, post, or link the report from anywhere
public.


The entry schema
----------------

    {"suite": "<exact suite name>",
     "category": "<exact category name, or null for suite-level>",
     "from": "<column label>", "to": "<column label>",
     "kind": "regression" | "improvement" | "artifact" | "explained",
     "note": "1-3 sentences, the footnote text",
     "url": "<upstream link or null>",
     "report": "reports/<file>.md"}

Rules, all enforced at load or match time:

* `suite` and `category` must match the scoring output *exactly*
  (`gab score --json <rundir>`, keys of `by_category`).  A key that
  matches nothing raises a visible warning on the page, so a typo is
  embarrassing, not silent.
* `from`/`to` must name an **adjacent** column pair in the series;
  the delta columns are adjacent-only, so a note cannot span a gap.
  Use the column *labels* (e.g. `system`, `copr`), not descriptions.
* `kind` meanings: `regression` (got worse), `improvement` (got
  better), `artifact` (measurement or matcher quirk, not the
  compiler), `explained` (movement fully attributed, e.g. to a
  release-note claim).
* Omit `category` (or use null) for suite-level entries; they
  attach to the Overall block.
* Be generous with entries: one per moved category plus a
  suite-level summary is the right shape.  `report` is relative to
  the notes file's directory; a missing report file degrades to a
  visible notice, the note still renders.


Citation conventions
--------------------

* **Commits**: cite as a markdown link in the git-desc style,
  computed against a GCC checkout you are given:
  `[r17-186-g5b0937f037e3b3](https://gcc.gnu.org/git/?p=gcc.git;a=commit;h=<full-sha>)`
  where the label comes from
  `git describe --all --abbrev=14 --match 'basepoints/gcc-[0-9]*' <sha>`
  (the same convention as gab's toolchain identity and GCC's own
  contrib/git-descr.sh).  Raw bare shas are not linkified by the
  renderer; only you can know the revision number.
* **Bug reports**: write `PR analyzer/12345` inline; the renderer
  linkifies PR references automatically.
* **Release notes**: put the page in `url`, e.g.
  `https://gcc.gnu.org/gcc-13/changes.html#analyzer`; the footnote
  shows `[GCC 13 changes]`, not a generic `[source]`.
  Cross-reference the claims: a movement NOT covered by a release
  note is an *untracked* candidate -- say so.


Note text and report formatting
-------------------------------

Notes go through the inline rules, reports through the full minimal
renderer (`gab/markdown.py`); both operate on pre-escaped text, so
markup can never inject HTML.  Supported:

* `**bold**`, `*italic*`, `` `code` ``, fenced ``` blocks,
  `-` bullets, `1.` numbering, `#`-`####` headings, `[text](url)`
  links, bare URLs, `PR xxx/NNN` (auto-linked), and
  `-Wanalyzer-...` warning references (auto-linked to GCC's
  online docs; backticks are fine and keep their code styling
  inside the link — write warnings either way).
* **Polarity spans** (CriticMarkup highlight-plus-comment):
  `{==Six TPs gained==}{>>good<<}` and `{==TP 185 to 183==}{>>bad<<}`
  colour the phrase in the page's good/bad classes.  The text must
  read correctly without the colour; the verdict comment is
  restricted to `good`/`bad`, anything else renders literally.
  Wrap the gain and loss phrases, not the whole note.
* Phrase movements so they read and can be colourized:
  `TP 185 to 183` (numbers make the polarity), `FP 18 to 19`
  (inverted: FP up is bad), `12 new TPs`, `Six TPs gained`,
  `4 sites lost`.  Resource consumption too:
  `Suite CPU time dropped 68.0s to 43.3s (0.64x)` -- anchored
  on the noun + verb (`CPU time`/`RSS` + `dropped`/`rose`) so
  unrelated uses of "dropped" are not colourized.

What not to write: markup outside the subset (tables, blockquotes)
degrades to plain paragraphs; nested lists are not supported; and
the report should stand alone when read as plain text.


Verification before you finish
------------------------------

Render your own work and look at it:

    ./bin/gab trend <run-dirs...> --notes <scratch>/notes/notes.json
    ./bin/gab trend --format html <run-dirs...> \
        --notes <scratch>/notes/notes.json > /tmp/trend.html

The text run must show your notes with no `!!` warnings (stale
keys); the HTML must be well-formed XML and every footnote must
carry its marker, its links, and its collapsible report.
