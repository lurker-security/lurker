import unittest

from jinja2 import UndefinedError
from markupsafe import Markup
from lurker_lab.suites.reports.rendering import render, render_views, report_template


class RenderingTests(unittest.TestCase):
    def test_autoescaping_and_repeatable_utf8_bytes(self):
        template = b'<p>{{ view }} {{ observation }}</p>\n'
        context = {"observation": '<script>alert("x")</script> caf\u00e9'}
        first = render_views(template, context)
        self.assertEqual(first, render_views(template, context))
        self.assertNotIn(b"<script>", first["index.html"])
        self.assertIn(b"&lt;script&gt;", first["index.html"])
        self.assertIn("caf\u00e9".encode(), first["detail.html"])
        self.assertIn(b"summary", first["index.html"])
        self.assertIn(b"detail", first["detail.html"])

    def test_unknown_views_and_missing_fields_fail(self):
        with self.assertRaises(ValueError):
            render(b"{{ view }}", {}, "other")
        with self.assertRaises(UndefinedError):
            render(b"{{ missing }}", {}, "summary")

    def test_distribution_contains_the_canonical_offline_template(self):
        template = report_template()
        self.assertIn(b"Content-Security-Policy", template)
        self.assertIn(b"{% autoescape true", template)
        self.assertNotIn(b"<script", template)

    def test_trusted_html_and_executable_context_objects_are_rejected(self):
        for value in (Markup("<script>bad()</script>"), lambda: "execution", object()):
            with self.subTest(value=repr(value)), self.assertRaises(ValueError):
                render(b"{{ nested.value }}", {"nested": {"value": value}}, "summary")


if __name__ == "__main__":
    unittest.main()
