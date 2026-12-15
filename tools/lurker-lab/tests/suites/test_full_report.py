from html.parser import HTMLParser
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.common.records import atomic_json
from lurker_lab.suites.reports.full_report import full_report, publish_full_report
from lurker_lab.suites.reports.report_scope import report_scope


class ReportLinks(HTMLParser):
    def __init__(self):
        super().__init__()
        self.anchors = []
        self.links = set()
        self.rows = {}

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if "id" in attributes:
            self.anchors.append(attributes["id"])
        if tag == "a":
            self.links.add(attributes["href"])
        if "data-scope" in attributes:
            self.rows[attributes["id"]] = attributes["data-outcome"]


class PortableReportTests(unittest.TestCase):
    def test_missing_input_cannot_publish_a_false_empty_report(self):
        with tempfile.TemporaryDirectory() as directory:
            site = Path(directory) / "unknown"
            with self.assertRaisesRegex(ValueError, "missing site"):
                publish_full_report([site])
            self.assertFalse(site.exists())
            (site / "rounds/previous/reports").mkdir(parents=True)
            with self.assertRaisesRegex(ValueError, "missing round plan"):
                publish_full_report([site])
            self.assertFalse((site / "full-report/index.html").exists())

    def test_fresh_site_has_every_case_every_control_and_only_internal_links(self):
        with tempfile.TemporaryDirectory() as directory, patch("subprocess.Popen", side_effect=AssertionError):
            page = publish_full_report([], Path(directory) / "empty")
            content = page.read_text(encoding="utf-8")
        document = ReportLinks()
        document.feed(content)
        self.assertEqual(len(document.anchors), len(set(document.anchors)))
        self.assertFalse(document.links - {"#" + anchor for anchor in document.anchors})
        self.assertEqual(len(document.rows), len(report_scope()))
        self.assertEqual(set(document.rows.values()), {"NOT RUN"})
        self.assertIn("check-full-storage", document.anchors)
        self.assertIn("check-T19", document.anchors)
        self.assertNotIn("<script", content)

    def test_output_is_independent_of_root_order_and_failed_refresh_keeps_last_page(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            left, right = root / "a", root / "b"
            path = left / "supplemental/T01/coordinator/example.json"
            atomic_json(path, {"status": "FAIL", "report_note": "<script> & ø"})
            atomic_json(right / "supplemental/power-loss/freebsd/probe.json", {"status": "PARTIAL"})
            with patch("lurker_lab.suites.reports.full_report.report_scope", return_value={}):
                page = publish_full_report([left, right], root / "combined")
                data = page.read_bytes()
                self.assertEqual(data, full_report([right, left]))
                self.assertIn(b"&lt;script&gt; &amp;", data)
                self.assertNotIn(bytes(directory, "utf-8"), data)
                atomic_json(path, {"status": "bogus"})
                with self.assertRaises(ValueError):
                    publish_full_report([left, right], root / "combined")
                self.assertEqual(page.read_bytes(), data)
                with self.assertRaisesRegex(ValueError, "overlaps"):
                    publish_full_report([left], left / "pilots" / "test")
