import unittest

from lurker_lab.suites.desktop_font import HEADER, LABELS, readable_labels


def tsv(*, confidence="95.25", height="14", labels=LABELS, left="20"):
    header = "\t".join(HEADER) + "\n"
    return (header + "".join("\t".join(("5", "1", "1", "1", "1", str(index + 1), left,
                                        str(index * 30), "100", height, confidence, text)) + "\n"
                             for index, text in enumerate(labels))).encode()


class DesktopFontTests(unittest.TestCase):
    def test_all_four_labels_have_confident_readable_sized_glyphs(self):
        result = readable_labels(tsv(), 1340, 860)
        self.assertTrue(result["readable"])
        self.assertEqual(result["labels"], dict.fromkeys(LABELS, True))

    def test_missing_label_cannot_pass_because_other_text_is_readable(self):
        self.assertFalse(readable_labels(tsv(labels=("Location", "Size", "Passphrase", "Cancel")), 1340, 860)["readable"])

    def test_low_confidence_and_tiny_text_do_not_satisfy_readability(self):
        for options in ({"confidence": "69.9"}, {"height": "9"}):
            with self.subTest(options=options):
                self.assertFalse(readable_labels(tsv(**options), 1340, 860)["readable"])

    def test_invalid_or_outside_frame_observations_cannot_pass(self):
        for data in (b"", b"not a TSV", b"\xff", tsv(confidence="nan"), tsv(left="1340"),
                     tsv(height="-1"), tsv() + b"5\ttruncated\n", b"x" * (1024 * 1024 + 1)):
            with self.subTest(length=len(data)):
                self.assertFalse(readable_labels(data, 1340, 860)["readable"])

    def test_case_and_label_punctuation_do_not_change_the_fixed_words(self):
        result = readable_labels(tsv(labels=("LOCATION:", "size", "Passphrase.", "Confirm")), 1340, 860)
        self.assertTrue(result["readable"])

    def test_evidence_does_not_publish_unrelated_window_text(self):
        result = readable_labels(tsv(labels=(*LABELS, "private-source-name")), 1340, 860)
        self.assertTrue(result["readable"])
        self.assertNotIn("private-source-name", str(result))
