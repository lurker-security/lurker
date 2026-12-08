"""Compare bounded local OCR observations with the fixed desktop labels."""

import csv
import io
import math
import re


LABELS = ("Location", "Size", "Passphrase", "Confirm")
HEADER = "level page_num block_num par_num line_num word_num left top width height conf text".split()


def readable_labels(data, width, height):
    matched = dict.fromkeys(LABELS, False)
    result = {"readable": False, "labels": matched, "minimum_confidence": 70, "minimum_glyph_height": 10}
    if not isinstance(data, bytes) or len(data) > 1024 * 1024:
        return result
    try:
        rows = csv.DictReader(io.StringIO(data.decode("utf-8", errors="strict")), delimiter="\t")
        if rows.fieldnames != HEADER:
            return result
        for row in rows:
            if None in row or any(value is None for value in row.values()):
                return result
            level = int(row["level"])
            if level != 5:
                continue
            left, top, word_width, word_height = (int(row[name]) for name in ("left", "top", "width", "height"))
            confidence = float(row["conf"])
            if (not math.isfinite(confidence) or not 0 <= confidence <= 100 or left < 0 or top < 0
                    or word_width <= 0 or word_height <= 0 or left + word_width > width or top + word_height > height):
                return result
            word = row["text"].strip().strip(":.,").casefold()
            if re.fullmatch("[a-z]+", word) and confidence >= 70 and word_height >= 10:
                for label in LABELS:
                    if word == label.casefold():
                        matched[label] = True
    except (UnicodeError, ValueError, csv.Error):
        return result
    result["readable"] = all(matched.values())
    return result
