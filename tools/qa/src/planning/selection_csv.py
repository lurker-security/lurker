"""Read exact host and variant selections on the coordinator."""

import csv

from lurker_lab.common.inventory import HOST_IDS
from ..schema import case_key
from .groups import OPERATIONS


HEADER = ("case", "variant", *HOST_IDS, "description")


def read_selection(path):
    selected = []
    seen = set()
    with path.open(encoding="utf-8-sig", newline="") as stream:
        rows = csv.reader(stream, strict=True)
        try:
            header = next(rows, [])
            if sorted(header) != sorted(HEADER):
                raise ValueError("The selection CSV needs case, variant, description and one column per host.")
            for values in rows:
                if not values:
                    continue
                if len(values) != len(header):
                    raise ValueError(f"Wrong column count in selection CSV line {rows.line_num}.")
                row = dict(zip(header, values))
                variant = row["case"] + "/" + row["variant"]
                if row["case"] in OPERATIONS or variant in seen:
                    raise ValueError(f"Automatic operation or duplicate variant in selection CSV line {rows.line_num}.")
                seen.add(variant)
                for host in HOST_IDS:
                    mark = row[host].strip().lower()
                    if mark == "x":
                        key = host + "/" + variant
                        case_key(key)
                        selected.append(key)
                    elif mark not in {"", "-", "disabled", "excluded"}:
                        raise ValueError(f"Invalid mark for {host} in selection CSV line {rows.line_num}.")
        except csv.Error as error:
            raise ValueError(f"Invalid selection CSV line {rows.line_num}.") from error
    if not selected:
        raise ValueError("Select at least one host and case with X in the selection CSV.")
    return sorted(selected)
