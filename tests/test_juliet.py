# SPDX-License-Identifier: MIT
# Copyright (c) 2026 David Malcolm
# SPDX-FileContributor: Claude Code (Anthropic), AI assistant
"""The Juliet adapter, against a synthetic mini-Juliet checkout.

The real distribution is one directory per test case, each holding its
sources and an aggregated sarifs.json at the top level (see
gab/suites/juliet.py for the layout).  These tests build a handful of
cases in that shape and check the adapter's enumeration: the
omitgood/omitbad variant split, expectation polarity and locations,
the skip paths, and the smoke-subset sampling.
"""

import json
import tempfile
import unittest
from pathlib import Path

from gab.suites.juliet import Juliet


def make_case(root, ident, family, files, results, lang="c",
              description=None, uri_prefix=True):
    """Write one test case's sources and return its sarifs.json entry.

    `files` maps relative source paths (below src/) to file content.
    `results` is the manifest's results array.  URI_PREFIX switches
    between the sarifs.json convention (URIs prefixed with the
    identifier) and the per-case manifest.sarif convention (relative
    to the case directory); the adapter must resolve both the same
    way.
    """
    for rel, text in files.items():
        p = root / ident / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    # Every case ships a support header; the adapter must put its
    # directory on the include path without compiling anything there.
    support = root / ident / "src/testcasesupport/std_testcase.h"
    support.parent.mkdir(parents=True, exist_ok=True)
    support.write_text("#ifndef _STD_TESTCASE_H\n#define _STD_TESTCASE_H\n#endif\n")

    def uri(rel):
        return f"{ident}/{rel}" if uri_prefix else rel

    if description is None:
        description = f"CWE: 190 Integer Overflow\nBadSource: ...\n"
    return {
        "identifier": ident,
        "sarif": {"version": "2.1.0", "runs": [{
            "properties": {"language": lang, "description": description},
            "artifacts": [
                {"location": {"uri": uri(rel)},
                 "sourceLanguage": lang}
                for rel in files
            ] + [{"location": {"uri": uri("src/testcasesupport/std_testcase.h")},
                   "sourceLanguage": "c"}],
            "taxonomies": [{"taxa": [
                {"id": "190", "name": "Integer Overflow"}]}],
            "results": results,
        }]},
    }


def flaw(line, rule="CWE-190", extra_loc=None, uri="src/testcases/CWE190/f.c"):
    """A fail result; EXTRA_LOC adds a second location (an alternative)."""
    locs = [{
        "physicalLocation": {
            "artifactLocation": {"uri": uri},
            "region": {"startLine": line},
        },
    }]
    if extra_loc is not None:
        locs.append({
            "physicalLocation": {
                "artifactLocation": {"uri": uri},
                "region": {"startLine": extra_loc},
            },
        })
    return {"ruleId": rule, "message": {"text": "Integer Overflow."},
            "locations": locs,
            "taxa": [{"id": "190", "index": 0}]}


class TempJuliet(unittest.TestCase):
    """Shared scaffolding: a checkout with a sarifs.json."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.entries = []
        self._write()

    def _write(self):
        with open(self.root / "sarifs.json", "w") as f:
            json.dump({"creationDate": "2022-08-11T10:54:13-04:00",
                       "testCases": self.entries}, f)

    def add(self, entry):
        self.entries.append(entry)
        self._write()

    def suite(self, **options):
        s = Juliet(self.root, options or None)
        return s


class TestEnumeration(TempJuliet):
    def test_single_file_case_has_both_variants(self):
        self.add(make_case(
            self.root, "100-v1.0.0", "CWE190",
            {"src/testcases/CWE190/f.c": "int main(void) { return 0; }\n"},
            [flaw(7)]))
        cases = self.suite().test_cases()
        self.assertEqual(len(cases), 1)
        c = cases[0]
        self.assertEqual(c.name, "f")
        self.assertEqual(c.category, "Integer Overflow")
        self.assertEqual([v.name for v in c.variants], ["omitgood", "omitbad"])

        og, ob = c.variants
        # omitgood: fail expectation at the flaw line, -DOMITGOOD
        self.assertEqual(len(og.expectations), 1)
        exp = og.expectations[0]
        self.assertEqual(exp.kind, "fail")
        self.assertEqual(exp.cwe, 190)
        self.assertEqual([l.line for l in exp.locations], [7])
        src = Path(exp.locations[0].file)
        self.assertTrue(src.is_file(), src)
        args = og.commands[0].compile_args
        self.assertIn("-DOMITGOOD", args)
        self.assertIn("-std=gnu17", args)
        self.assertTrue(any("testcasesupport" in a for a in args),
                        f"no -I testcasesupport in {args}")
        # omitbad: one whole-variant pass expectation, -DOMITBAD
        self.assertEqual(len(ob.expectations), 1)
        self.assertEqual(ob.expectations[0].kind, "pass")
        self.assertEqual(ob.expectations[0].locations, ())
        self.assertIn("-DOMITBAD", ob.commands[0].compile_args)

    def test_multi_location_result_is_one_anyof_expectation(self):
        """The CWE-617 shape: source and sink of one flaw, either site OK."""
        self.add(make_case(
            self.root, "100-v1.0.0", "CWE190",
            {"src/testcases/CWE190/f.c": "int main(void) { return 0; }\n"},
            [flaw(31, extra_loc=33)]))
        og = self.suite().test_cases()[0].variants[0]
        self.assertEqual(len(og.expectations), 1)
        self.assertEqual([l.line for l in og.expectations[0].locations],
                         [31, 33])

    def test_multi_tu_case_groups_a_and_b_files(self):
        self.add(make_case(
            self.root, "100-v1.0.0", "CWE190",
            {"src/testcases/CWE190/f_66a.c": "int a(void);\n",
             "src/testcases/CWE190/f_66b.c": "int b(void);\n"},
            [flaw(30, uri="src/testcases/CWE190/f_66b.c")]))
        c = self.suite().test_cases()[0]
        # One test case, named for the shared stem, one command per file
        # in each variant.
        self.assertEqual(c.name, "f_66")
        for v in c.variants:
            self.assertEqual(sorted(Path(cmd.sources[0]).name
                                    for cmd in v.commands),
                             ["f_66a.c", "f_66b.c"])

    def test_unprefixed_uris_resolve_the_same(self):
        """The per-case manifest.sarif convention: URIs relative to the
        case directory, not prefixed with the identifier."""
        self.add(make_case(
            self.root, "100-v1.0.0", "CWE190",
            {"src/testcases/CWE190/f.c": "int main(void) { return 0; }\n"},
            [flaw(7)], uri_prefix=False))
        og = self.suite().test_cases()[0].variants[0]
        src = Path(og.expectations[0].locations[0].file)
        self.assertTrue(src.is_file(), src)

    def test_w32_case_skips_both_variants(self):
        self.add(make_case(
            self.root, "100-v1.0.0", "CWE190",
            {"src/testcases/CWE190/f_w32_01.c": "int main(void) {}\n"},
            [flaw(7)]))
        c = self.suite().test_cases()[0]
        for v in c.variants:
            self.assertEqual(v.skip_reason, "Windows-only test case (w32)")

    def test_cplusplus_case_skips(self):
        self.add(make_case(
            self.root, "100-v1.0.0", "CWE190",
            {"src/testcases/CWE190/f.cpp": "int main() { return 0; }\n"},
            [flaw(7)], lang="cplusplus"))
        c = self.suite().test_cases()[0]
        self.assertEqual(len(c.variants), 1)
        v = c.variants[0]
        self.assertEqual(v.language, "c++")
        self.assertEqual(v.skip_reason, "-fanalyzer has no C++ support yet")

    def test_support_code_is_never_a_command(self):
        """io.c lives under testcasesupport and must not be compiled."""
        ident = "100-v1.0.0"
        entry = make_case(
            self.root, ident, "CWE190",
            {"src/testcases/CWE190/f.c": "int main(void) { return 0; }\n"},
            [flaw(7)])
        io = self.root / ident / "src/testcasesupport/io.c"
        io.write_text("void printLine(void) {}\n")
        entry["sarif"]["runs"][0]["artifacts"].append(
            {"location": {"uri": f"{ident}/src/testcasesupport/io.c"},
             "sourceLanguage": "c"})
        self.add(entry)
        c = self.suite().test_cases()[0]
        for v in c.variants:
            self.assertEqual(len(v.commands), 1)
            self.assertEqual(Path(v.commands[0].sources[0]).name, "f.c")


class TestMetadata(TempJuliet):
    def test_version_and_cwe_names(self):
        self.add(make_case(
            self.root, "100-v1.0.0", "CWE190",
            {"src/testcases/CWE190/f.c": "int main(void) { return 0; }\n"},
            [flaw(7)]))
        s = self.suite()
        s.test_cases()      # frees the manifest
        self.assertEqual(s.version(), "2022-08-11T10:54:13-04:00")
        self.assertEqual(s.cwe_names()[190], "Integer Overflow")


class TestCategoryFallback(TempJuliet):
    """86 of the 64k cases have no "CWE: NNN Name" description line.

    SARD regenerated their descriptions as plain prose, which used to
    drop them into "(uncategorised)".  The adapter falls back to the
    family part of the test case's name.
    """

    def test_description_without_cwe_line_falls_back_to_filename(self):
        self.add(make_case(
            self.root, "100-v1.0.0", "CWE561",
            {"src/testcases/CWE561_Dead_Code/"
             "CWE561_Dead_Code__unused_function_01.c":
                "int main(void) { return 0; }\n"},
            [flaw(7, rule="CWE-561",
                  uri="src/testcases/CWE561_Dead_Code/"
                      "CWE561_Dead_Code__unused_function_01.c")],
            description="Unused function declaration"))
        c = self.suite().test_cases()[0]
        self.assertEqual(c.category, "Dead Code")

    def test_cwe_562_fallback_category_is_in_scope(self):
        """The CWE-562 silence is an io.c-visibility issue, not scope:
        the fallback category must not be hidden by out_of_scope."""
        self.add(make_case(
            self.root, "100-v1.0.0", "CWE562",
            {"src/testcases/CWE562_Return_of_Stack_Variable_Address/"
             "CWE562_Return_of_Stack_Variable_Address__return_buf_01.c":
                "int main(void) { return 0; }\n"},
            [flaw(7, rule="CWE-562",
                  uri="src/testcases/CWE562_Return_of_Stack_Variable_Address/"
                      "CWE562_Return_of_Stack_Variable_Address__"
                      "return_buf_01.c")],
            description="Return of local buffer address to local buffer"))
        s = self.suite()
        c = s.test_cases()[0]
        self.assertEqual(c.category, "Return of Stack Variable Address")
        self.assertNotIn(c.category, s.out_of_scope_categories())

    def test_description_with_cwe_line_still_wins(self):
        """The fallback must not override a present description line,
        even when the filename would yield a different name."""
        self.add(make_case(
            self.root, "100-v1.0.0", "CWE190",
            {"src/testcases/CWE190/CWE190_Integer_Overflow__x_01.c":
                "int main(void) { return 0; }\n"},
            [flaw(7)],
            description="CWE: 190 Integer Overflow"))
        self.assertEqual(self.suite().test_cases()[0].category,
                         "Integer Overflow")

    def test_neither_convention_matches_leaves_none(self):
        """A plain name with no CWE family shape stays uncategorised."""
        self.add(make_case(
            self.root, "100-v1.0.0", "CWE190",
            {"src/testcases/CWE190/f.c": "int main(void) { return 0; }\n"},
            [flaw(7)], description="Some prose description"))
        self.assertIsNone(self.suite().test_cases()[0].category)


class TestOutOfScope(TempJuliet):
    """The categories gab declares -fanalyzer does not attempt.

    From the triage of runs/20261214-144228-system-juliet-smoke
    (2026-12-14): every listed category was silent there -- 0 TP, 0 FP
    -- for reasons about what the analyzer is, not what it missed.
    """

    def test_list_is_non_empty_without_duplicates(self):
        oos = self.suite().out_of_scope_categories()
        self.assertGreater(len(oos), 0)
        self.assertEqual(len(oos), len(set(oos)))

    def test_detectable_categories_are_not_listed(self):
        """Silent-looking in the smoke run, but the analyzer does
        detect them; they must stay visible as false negatives."""
        detectable = {
            # misclassified as silent-looking in triage, but detected:
            "Use After Free",
            "Memory Leak",
            "Missing Reference to Active File Descriptor or Handle",
            "Missing Release of File Descriptor or Handle "
            "After Effective Lifetime",
            # detected, with findings, in the smoke run:
            "NULL Pointer Dereference",
            "Stack Based Buffer Overflow",
            "Heap Based Buffer Overflow",
            "Divide by Zero",
            "Double Free",
            "Use of Uninitialized Variable",
            "Unchecked Return Value To NULL Pointer",
        }
        oos = set(self.suite().out_of_scope_categories())
        self.assertEqual(oos & detectable, set(),
                         "detectable categories hidden as out of scope")

    def test_borderline_categories_are_deliberately_in_scope(self):
        """The list is conservative; these stay visible as FNs for the
        user to keep an eye on."""
        borderlines = {
            "Integer Overflow",
            "Integer Underflow",
            "Assignment of Fixed Address to Pointer",
            "Improper Initialization",
            # Future taint-consumer checks: silent today only because
            # taint is seeded from fread alone (PR analyzer/129555).
            "Uncontrolled Format String",
            "OS Command Injection",
        }
        oos = set(self.suite().out_of_scope_categories())
        self.assertEqual(oos & borderlines, set(),
                         "borderline categories hidden as out of scope")

    def test_silent_policy_categories_are_listed(self):
        oos = set(self.suite().out_of_scope_categories())
        for cat in ("Unused Variable", "Poor Code Quality",
                    "Reliance on Data Memory Layout",
                    "Information Exposure Through Environment Variables",
                    "Time-of-Check Time-Of-Use Race Condition",
                    "Use of Inherently Dangerous Function"):
            self.assertIn(cat, oos)


class TestSampling(TempJuliet):
    def _add_family(self, category_desc):
        # 8 flow variants x 2 cases each
        for i, flow in enumerate((1, 2, 3, 4, 5, 6, 7, 8)):
            for j, kind in enumerate(("x", "y")):
                ident = f"{1000 + i * 2 + j}-v1.0.0"
                name = f"CWE190_Integer__{kind}_{flow:02d}"
                self.add(make_case(
                    self.root, ident, "CWE190",
                    {f"src/testcases/CWE190/{name}.c":
                        "int main(void) { return 0; }\n"},
                    [flaw(7)], description=category_desc))

    def test_sample_is_deterministic_and_sized(self):
        self._add_family("CWE: 190 Integer Overflow")
        # a second family, cpp only
        self.add(make_case(
            self.root, "999-v1.0.0", "CWE190",
            {"src/testcases/CWE190/g.cpp": "int main() { return 0; }\n"},
            [flaw(7)], lang="cplusplus",
            description="CWE: 190 Integer Overflow"))
        s1 = self.suite(sample_per_cwe=4)
        s2 = self.suite(sample_per_cwe=4)
        n1 = [c.name for c in s1.test_cases()]
        n2 = [c.name for c in s2.test_cases()]
        self.assertEqual(n1, n2)
        # 4 C cases from the family, plus the 1 cpp case
        self.assertEqual(len(n1), 5)
        # spread across flow variants, not an alphabetical clump
        flows = {n.rsplit("_", 1)[-1] for n in n1 if not n.endswith("g")}
        self.assertGreater(len(flows), 1)

    def test_sample_zero_or_absent_means_everything(self):
        self._add_family("CWE: 190 Integer Overflow")
        self.assertEqual(len(self.suite().test_cases()), 16)


if __name__ == "__main__":
    unittest.main()
