#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 David Malcolm
# SPDX-FileContributor: Claude Opus 5 (Anthropic), AI assistant
"""Find SV-COMP tasks whose declared data model contradicts their source.

A task's `data_model: ILP32` means the program is to be built with
32-bit ints, longs and pointers.  A few of SV-COMP's tasks declare
that while their source is plainly an x86-64 kernel dump, full of
constants like 0xffff880000000000UL -- the x86-64 kernel direct-map
base -- cast to pointers.  Built as ILP32 those constants cannot be
represented, and the program analysed is not the program meant.

Usage:
    python3 scripts/svcomp-check-data-model.py [SV_BENCHMARKS_DIR]

Prints each suspect task with an example offending line, in a form
suitable for an upstream bug report.
"""

import pathlib
import re
import sys
from collections import Counter

#: A hex constant needing more than 32 bits, or a decimal one too big
#: to be a plausible 32-bit value, with an integer suffix.
WIDE = re.compile(r"0x[0-9a-fA-F]{9,}(?:[uU]?[lL]{1,2})?\b"
                  r"|\b\d{11,}[uU]?[lL]{1,2}\b")

#: A wide constant alone proves nothing: 0x7FF0000000000000 is an
#: IEEE754 exponent mask and 9223372036854775807LL is LLONG_MAX, both
#: perfectly legal under ILP32 via long long.  What contradicts the
#: declared model is a wide constant used *in pointer arithmetic* --
#: typically CIL's rendering of container_of, where a negative member
#: offset appears as 0xffffffffffffff30UL.  That only makes sense if
#: pointers are 64 bits wide.
AS_POINTER = re.compile(r"\(\s*(?:void|struct\s+\w+|char|unsigned\s+char)"
                        r"\s*(?:const\s*)?\*\s*\)")


def input_source(yml: pathlib.Path):
    text = yml.read_text(errors="replace")
    if "ILP32" not in text:
        return None, text
    m = re.search(r"input_files:\s*'?([^'\n,]+)'?", text)
    if not m:
        return None, text
    src = yml.parent / m.group(1).strip().strip("'\"")
    return (src if src.is_file() else None), text


def main(argv):
    root = pathlib.Path(argv[1] if len(argv) > 1
                        else "~/coding/benchmark-suites/sv-benchmarks"
                        ).expanduser() / "c"
    if not root.is_dir():
        print(f"no such directory: {root}", file=sys.stderr)
        return 2

    total = 0
    suspects = []
    for yml in sorted(root.rglob("*.yml")):
        src, _ = input_source(yml)
        if src is None:
            continue
        total += 1
        body = src.read_text(errors="replace")
        pointer_lines = [l.strip() for l in body.splitlines()
                         if WIDE.search(l) and AS_POINTER.search(l)]
        if not pointer_lines:
            continue
        hits = [c for l in pointer_lines for c in WIDE.findall(l)]
        suspects.append((yml.relative_to(root), src.relative_to(root),
                         Counter(hits), pointer_lines[0]))

    print(f"ILP32-declared tasks scanned: {total}")
    print(f"using a constant too wide for a 32-bit pointer in "
          f"pointer arithmetic: {len(suspects)}\n")
    for yml, src, counts, example in suspects:
        print(f"{yml}")
        print(f"  input_files: {src.name}")
        top = ", ".join(f"{c} (x{n})" for c, n in counts.most_common(3))
        print(f"  wide constants: {top}")
        print(f"  e.g. {example[:100]}")
        print()
    if suspects:
        print("Expected data model: LP64.  These are x86-64 kernel "
              "sources;\n0xffff880000000000 is the x86-64 kernel "
              "direct-map base.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
