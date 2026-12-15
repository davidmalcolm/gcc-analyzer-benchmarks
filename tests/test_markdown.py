# SPDX-License-Identifier: MIT
# Copyright (c) 2026 David Malcolm
# SPDX-FileContributor: Claude Code (Anthropic), AI assistant
"""The minimal markdown-subset renderer used to inline reports."""

import unittest

from gab import markdown


class TestBlocks(unittest.TestCase):
    def test_paragraphs(self):
        out = markdown.render("one two\nthree\n\nfour")
        self.assertEqual(out, "<p>one two three</p><p>four</p>")

    def test_headings_map_to_small_levels(self):
        out = markdown.render("# Title\n## Sub\n### Deeper\n#### Deepest")
        self.assertEqual(
            out, "<h4>Title</h4><h5>Sub</h5><h6>Deeper</h6>"
                 "<h6>Deepest</h6>")

    def test_fenced_code_block_escapes(self):
        out = markdown.render("```\nif (a < b && c)\n    x = &y;\n```")
        self.assertEqual(
            out, '<pre class="repro">if (a &lt; b &amp;&amp; c)\n'
                 "    x = &amp;y;</pre>")

    def test_bullets(self):
        out = markdown.render("- one\n- two\n* three")
        self.assertEqual(out, "<ul><li>one</li><li>two</li>"
                              "<li>three</li></ul>")

    def test_numbered_list(self):
        out = markdown.render("1. one\n2. two")
        self.assertEqual(out, "<ol><li>one</li><li>two</li></ol>")


class TestInline(unittest.TestCase):
    def test_bold_italic_code(self):
        out = markdown.render("**bold** and *thin* and `mono`")
        self.assertEqual(
            out, "<p><strong>bold</strong> and <em>thin</em> and "
                 "<code>mono</code></p>")

    def test_code_span_beats_bold(self):
        out = markdown.render("use `**literal**` here")
        self.assertEqual(out, "<p>use <code>**literal**</code> here</p>")

    def test_link(self):
        out = markdown.render("see [the notes](https://x.example/a?b=1)")
        self.assertEqual(
            out, '<p>see <a href="https://x.example/a?b=1">the notes'
                 "</a></p>")

    def test_bare_url(self):
        out = markdown.render("see https://x.example/a")
        self.assertEqual(
            out, '<p>see <a href="https://x.example/a">'
                 "https://x.example/a</a></p>")

    def test_bare_url_does_not_relink_link_href(self):
        out = markdown.render("[t](https://x.example/a)")
        self.assertEqual(out.count('href="https://x.example/a"'), 1)

    def test_escaping_happens_first(self):
        out = markdown.render("<script>alert(1)</script> & **ok**")
        self.assertEqual(
            out, "<p>&lt;script&gt;alert(1)&lt;/script&gt; &amp; "
                 "<strong>ok</strong></p>")

    def test_url_with_ampersand_stays_xml_safe(self):
        out = markdown.render("go https://x.example/a?b=1&c=2 now")
        self.assertIn('href="https://x.example/a?b=1&amp;c=2"', out)


class TestDegradation(unittest.TestCase):
    def test_unknown_construct_is_just_a_paragraph(self):
        # A table row: outside the subset, must not corrupt anything.
        out = markdown.render("| a | b |")
        self.assertEqual(out, "<p>| a | b |</p>")

    def test_unterminated_fence_takes_the_rest(self):
        out = markdown.render("```\ncode without end")
        self.assertEqual(out, '<pre class="repro">code without end</pre>')


class TestPolaritySpans(unittest.TestCase):
    def test_good_and_bad_render_as_status_classes(self):
        out = markdown.render(
            "{==Six TPs gained==}{>>good<<} but "
            "{==TP 185 to 183==}{>>bad<<}")
        self.assertEqual(
            out, "<p><span class=\"good\">Six TPs gained</span> but "
                 "<span class=\"bad\">TP 185 to 183</span></p>")

    def test_unrecognized_verdict_stays_literal(self):
        out = markdown.render("{==x==}{>>meh<<}")
        self.assertNotIn("<span", out)
        self.assertIn("{==x==}", out)

    def test_highlight_without_comment_stays_literal(self):
        out = markdown.render("{==plain highlight==}")
        self.assertNotIn("<span", out)

    def test_polarity_inside_code_span_is_untouched(self):
        # Escaped like all code-span content, so the page stays XML:
        # the browser shows {>>good<<} literally.
        out = markdown.render("use `{==literal==}{>>good<<}` here")
        self.assertIn("<code>{==literal==}{&gt;&gt;good&lt;&lt;}"
                      "</code>", out)


if __name__ == "__main__":
    unittest.main()


class TestAnalyzerWarningLinks(unittest.TestCase):
    def test_backticked_warning_keeps_code_styling_inside_link(self):
        out = markdown.render("fixed by `-Wanalyzer-div-by-zero`")
        self.assertEqual(
            out, '<p>fixed by <a href="https://gcc.gnu.org/onlinedocs/'
                 "gcc/Static-Analyzer-Options.html"
                 '#index-Wanalyzer-div-by-zero">'
                 "<code>-Wanalyzer-div-by-zero</code></a></p>")

    def test_bare_warning_is_linked(self):
        out = markdown.render("bare -Wanalyzer-malloc-leak refs")
        self.assertIn('">-Wanalyzer-malloc-leak</a>', out)

    def test_longer_option_names_are_not_matched(self):
        out = markdown.render("-Wno-analyzer-foo x-Wanalyzer-bar")
        self.assertNotIn("<a href", out)

    def test_trailing_punctuation_stays_outside(self):
        out = markdown.render("`-Wanalyzer-fd-leak`, then.")
        self.assertIn("</code></a>,", out)
