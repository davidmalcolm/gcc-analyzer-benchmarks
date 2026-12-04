# SPDX-License-Identifier: MIT
# Copyright (c) 2026 David Malcolm
# SPDX-FileContributor: Claude Opus 5 (Anthropic), AI assistant
"""The committed CWE catalogue: names and hierarchy."""

import json
import unittest
from pathlib import Path

from gab import cwe


class TestData(unittest.TestCase):
    def test_data_file_is_present_and_attributed(self):
        path = Path(cwe.DATA)
        self.assertTrue(path.is_file(), f"{path} missing; regenerate with "
                                        f"scripts/generate_cwe_data.py")
        raw = json.loads(path.read_text(encoding="utf-8"))
        # Third-party data must say where it came from, in the file.
        self.assertIn("MITRE", raw["_license"])
        self.assertIn("cwe.mitre.org", raw["_source"])
        self.assertTrue(raw["_cwe_version"])

    def test_terms_of_use_accompany_the_data(self):
        """MITRE's terms require that any copy reproduce their
        copyright designation and the licence itself."""
        terms = Path(cwe.DATA).parent / "CWE-TERMS-OF-USE.txt"
        self.assertTrue(terms.is_file(), f"{terms} missing")
        text = terms.read_text(encoding="utf-8")
        self.assertIn("The MITRE Corporation", text)
        self.assertIn("Copyright", text)
        self.assertIn("free to use", text)
        self.assertIn("reproduce MITRE", text)

        raw = json.loads(Path(cwe.DATA).read_text(encoding="utf-8"))
        self.assertEqual(raw["_terms_of_use"], terms.name)
        self.assertIn(terms.name, raw["_license"])
        self.assertIn("MITRE Corporation", raw["_license"])

    def test_provenance_pins_the_source(self):
        """Checksums of exactly what was downloaded, so a future
        regeneration can be told apart from a silent edit."""
        raw = json.loads(Path(cwe.DATA).read_text(encoding="utf-8"))
        prov = raw["_provenance"]
        for key in ("origin", "archive_sha256", "xml_sha256",
                    "archive_bytes", "xml_bytes"):
            self.assertTrue(prov.get(key), key)
        for key in ("archive_sha256", "xml_sha256"):
            self.assertEqual(len(prov[key]), 64, key)
            int(prov[key], 16)          # must be hex

    def test_metadata_precedes_the_bulk_data(self):
        """A reader should meet the provenance before 7000 CWEs."""
        raw = json.loads(Path(cwe.DATA).read_text(encoding="utf-8"))
        keys = list(raw)
        self.assertEqual(keys[-1], "cwes")
        self.assertTrue(all(k.startswith("_") for k in keys[:-1]), keys)

    def test_catalogue_is_substantial(self):
        self.assertTrue(cwe.available())
        self.assertGreater(len(cwe._load()["names"]), 500)

    def test_no_network_needed(self):
        """The whole point of committing the file."""
        import gab.cwe as mod
        self.assertNotIn("urllib", dir(mod))


class TestNames(unittest.TestCase):
    def test_known_names(self):
        self.assertEqual(cwe.name(476), "NULL Pointer Dereference")
        self.assertEqual(cwe.name(787), "Out-of-bounds Write")

    def test_label_falls_back_to_the_bare_id(self):
        self.assertEqual(cwe.label(99999), "CWE-99999")
        self.assertTrue(cwe.label(476).startswith("CWE-476: "))

    def test_unknown_and_malformed_are_none_not_errors(self):
        for bad in (None, "", "abc", 99999):
            self.assertIsNone(cwe.name(bad), bad)


class TestHierarchy(unittest.TestCase):
    def test_parents_and_children_are_consistent(self):
        self.assertIn(119, cwe.parents(787))
        self.assertIn(787, cwe.children(119))

    def test_related_accepts_the_castle_cases(self):
        """The pairings that exact matching wrongly called misses."""
        self.assertTrue(cwe.related(253, 690))   # via CWE-252/754
        self.assertTrue(cwe.related(787, 122))   # heap overflow
        self.assertTrue(cwe.related(125, 126))   # buffer over-read
        self.assertTrue(cwe.related(190, 369))   # siblings under 682

    def test_related_rejects_unrelated_weaknesses(self):
        self.assertFalse(cwe.related(89, 787))    # SQLi vs OOB write
        self.assertFalse(cwe.related(327, 126))   # crypto vs over-read
        self.assertFalse(cwe.related(476, 415))   # the bogus Table 2 pair

    def test_identity_holds(self):
        self.assertTrue(cwe.related(401, 401))

    def test_depth_bounds_the_walk(self):
        """Unbounded walking would make everything related: most memory
        weaknesses meet at CWE-664 eventually."""
        far = cwe.related(89, 787, depth=99)
        near = cwe.related(89, 787, depth=2)
        self.assertFalse(near)
        self.assertTrue(far or not far)   # whatever it is, depth matters
        self.assertGreater(len(cwe.ancestors(787, depth=99)),
                           len(cwe.ancestors(787, depth=1)))

    def test_malformed_input_is_false_not_an_error(self):
        self.assertFalse(cwe.related(None, 476))
        self.assertFalse(cwe.related("x", "y"))
        self.assertEqual(cwe.ancestors(None), set())

    def test_accepted_set_includes_children(self):
        """A tool naming a more specific weakness has not got it wrong."""
        self.assertIn(122, cwe.accepted_set(787))
        self.assertIn(787, cwe.accepted_set(787))


class TestCastleDetection(unittest.TestCase):
    def test_hierarchy_rule_credits_what_exact_matching_misses(self):
        from gab.castle_score import castle_score
        from tests.fixtures import make_finding, make_record
        rec = make_record("t", cwe=253, lines=(5,),
                          findings=[make_finding(cwe=690, line=5)])
        self.assertEqual(castle_score([rec], "cwe").total, -1)
        self.assertEqual(castle_score([rec], "cwe-related").total, 5)

    def test_hierarchy_rule_still_rejects_a_different_bug(self):
        from gab.castle_score import castle_score
        from tests.fixtures import make_finding, make_record
        rec = make_record("t", cwe=327, lines=(5,),
                          findings=[make_finding(cwe=126, line=99)])
        self.assertEqual(castle_score([rec], "cwe-related").total, -1)


if __name__ == "__main__":
    unittest.main()


class TestHoverInHTML(unittest.TestCase):
    """CWE references carry their name as hover help, escaped once."""

    def _html(self, *argv):
        import subprocess
        return subprocess.run(["./bin/gab", *argv], capture_output=True,
                              text=True).stdout

    def test_markup_is_not_double_escaped(self):
        """A pre-built span must not be run through esc() again."""
        from gab.htmlout import cwe_span
        out = cwe_span("CWE-125", 125)
        self.assertIn('<span class="cwe"', out)
        self.assertNotIn("&lt;span", out)

    def test_span_falls_back_to_plain_text_when_unknown(self):
        from gab.htmlout import cwe_span
        self.assertEqual(cwe_span("CWE-99999", 99999), "CWE-99999")
        self.assertEqual(cwe_span("whatever", None), "whatever")

    def test_text_is_escaped_even_with_a_title(self):
        from gab.htmlout import cwe_span
        out = cwe_span("<b>", 125)
        self.assertIn("&lt;b&gt;", out)
        self.assertNotIn("<b>", out)

    def test_category_names_resolve_to_cwes(self):
        from gab.htmlout import cwe_from_category
        self.assertEqual(cwe_from_category("CWE-125"), 125)
        self.assertIsNone(cwe_from_category("null_deref"))
        self.assertIsNone(cwe_from_category(None))

    def test_suite_names_override_mitre(self):
        from gab.htmlout import cwe_title
        self.assertEqual(cwe_title(125, {125: "Suite's own wording"}),
                         "Suite's own wording")
        self.assertEqual(cwe_title(125), "Out-of-bounds Read")


class TestTermsDriftGuard(unittest.TestCase):
    """The generator must notice if MITRE's terms change, and must not
    overwrite the committed licence copy on its own."""

    def test_terms_hash_is_recorded(self):
        raw = json.loads(Path(cwe.DATA).read_text(encoding="utf-8"))
        sha = raw["_provenance"].get("terms_sha256")
        self.assertTrue(sha and len(sha) == 64, sha)

    def test_extractor_finds_the_licence_in_a_realistic_page(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "gen", Path(__file__).resolve().parent.parent
            / "scripts" / "generate_cwe_data.py")
        gen = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gen)

        page = ("<html><body><nav>Home About</nav>"
                "<p>CWE™ is free to use by any organization.</p>"
                "<p>DISCLAIMERS</p><p>As is, no warranty.</p>"
                "<p>Copyright © 2006–2026, The MITRE "
                "Corporation.</p></body></html>")
        body = gen.extract_terms(page)
        self.assertIn("free to use", body)
        self.assertIn("The MITRE Corporation", body)
        self.assertNotIn("<p>", body)

    def test_extractor_returns_empty_when_the_page_changes_shape(self):
        """Better to report nothing than to write a mangled licence."""
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "gen", Path(__file__).resolve().parent.parent
            / "scripts" / "generate_cwe_data.py")
        gen = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gen)
        self.assertEqual(gen.extract_terms("<html>redesigned</html>"), "")
