"""Resolve campaign and matrix selections against the real installed-product planner."""

import re
import tomllib
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from lurker_lab.common.inventory import HOST_IDS, Site
from lurker_lab.common.records import json_bytes, load_json
from lurker_lab.suites.planning.exclusions import load_exclusions
from lurker_lab.suites.planning.groups import GROUPS, OPERATIONS, SELECTIONS, case_group
from lurker_lab.suites.planning.qa_catalog import assigned_catalog
from lurker_lab.suites.reports.report_scope import report_labels

DEFAULT_CAMPAIGNS = Path(__file__).resolve().parents[2] / "conf/campaigns.toml"


def campaigns(path: Path) -> dict:
    source = path.with_name("campaigns.toml")
    definitions = tomllib.loads((source if source.exists() else DEFAULT_CAMPAIGNS).read_text())
    if "default" not in definitions:
        raise ValueError("Define the default campaign in campaigns.toml.")
    for name, value in definitions.items():
        if (
            not re.fullmatch("[a-z][a-z0-9-]{0,39}", name)
            or not isinstance(value, dict)
            or value.keys() != {"label", "groups"}
        ):
            raise ValueError(f"Invalid campaign definition for {name}.")
        groups, label = value["groups"], value["label"]
        if (
            not isinstance(groups, list)
            or not groups
            or any(not isinstance(group, str) or group not in SELECTIONS for group in groups)
            or len(groups) != len(set(groups))
            or ("cli" in groups and len(groups) > 1)
            or not isinstance(label, str)
            or not label.strip()
            or not label.isprintable()
            or len(label) > 60
        ):
            raise ValueError(f"Invalid label or unsupported groups in campaign {name}.")
    return definitions


@dataclass(frozen=True)
class Assignment:
    group: str
    exclusion: str
    digest: str


@lru_cache(maxsize=4)
def assignments(rules: bytes) -> dict[str, dict[str, Assignment]]:
    """One row per variant. Group membership and exclusions belong to cells."""
    catalog, plan = assigned_catalog(HOST_IDS, {}, load_json(rules))
    result = {}
    for row in plan:
        if row["id"] in OPERATIONS:
            continue
        target, variant = row["key"].split("/", 1)
        recipe = catalog["recipes"][row["recipe_sha256"]]
        result.setdefault(variant, {})[target] = Assignment(
            case_group(row["key"]), recipe["parameters"].get("not_applicable", ""), row["recipe_sha256"]
        )
    return result


def partitions(site: Site, names: list[str]) -> list[list[str]]:
    """Each native report has exactly one column for each selected package target."""
    batches: list[list[str]] = []
    counts = {}
    for name in names:
        target = site.hosts[name].id
        index = counts.get(target, 0)
        if index == len(batches):
            batches.append([])
        batches[index].append(name)
        counts[target] = index + 1
    return batches


class Catalog:
    def __init__(self, site: Site):
        self.site = site
        self.campaigns = campaigns(site.path)
        self.cells = assignments(json_bytes(load_exclusions(site)))
        self.labels = report_labels()["procedures"]

    def groups(self, campaign: str) -> list[str]:
        if not isinstance(campaign, str) or campaign not in self.campaigns:
            raise ValueError("Unknown campaign.")
        groups = self.campaigns[campaign]["groups"]
        return list(GROUPS) if groups == ["cli"] else groups

    def matrix(self, campaign: str) -> list[dict]:
        groups = self.groups(campaign)
        rows = []
        for variant, mapping in self.cells.items():
            cells = {}
            for name, host in self.site.hosts.items():
                cell = mapping.get(host.id)
                if cell and cell.group in groups:
                    cells[name] = {"group": cell.group, "excluded": cell.exclusion}
            if cells:
                code = variant.partition("/")[0]
                rows.append({"variant": variant, "code": code, "label": self.labels[code], "cells": cells})
        return rows

    def select(self, campaign: str, names: list[str], matrix: dict | None = None) -> dict[str, list[str]]:
        """Expand procedure IDs or exact variant keys. Never silently widen an empty selection."""
        groups = self.groups(campaign)
        if (
            not isinstance(names, list)
            or not names
            or any(not isinstance(name, str) or name not in self.site.hosts for name in names)
            or len(names) != len(set(names))
        ):
            raise ValueError("Select one or more distinct configured hosts.")
        if matrix is not None and (not isinstance(matrix, dict) or matrix.keys() != set(names)):
            raise ValueError("Provide a case selection for every selected host and no other hosts.")
        selected = {}
        for name in names:
            target = self.site.hosts[name].id
            eligible = {
                key
                for key, mapping in self.cells.items()
                if (cell := mapping.get(target)) and cell.group in groups and not cell.exclusion
            }
            if matrix is None:
                keys = eligible
            else:
                choices = matrix[name]
                if (
                    not isinstance(choices, list)
                    or not choices
                    or any(not isinstance(item, str) for item in choices)
                    or len(choices) != len(set(choices))
                ):
                    raise ValueError(f"Choose distinct cases on {name}.")
                keys = set()
                for item in choices:
                    matches = (
                        {item} if item in eligible else {v for v in eligible if v.partition("/")[0] == item}
                    )
                    if not matches:
                        raise ValueError(f"Case {item} is not eligible on {name} in this campaign.")
                    keys.update(matches)
            if not keys:
                raise ValueError(f"No eligible cases on {name} in this campaign.")
            selected[name] = sorted(keys)
        return selected

    def plan(self, campaign: str, selections: dict[str, list[str]], *, complete: bool) -> dict:
        """Only the entire CLI on the eleven distinct targets qualifies as a full round."""
        targets = [self.site.hosts[name].id for name in selections]
        if len(set(targets)) != len(targets):
            raise ValueError("Separate duplicate native targets into distinct rounds.")
        groups = self.campaigns[campaign]["groups"]
        if complete:
            if groups == ["cli"] and set(targets) == set(HOST_IDS):
                return {"suites": ("cli",)}
            return {"pilot": "all", "suites": tuple(groups)}
        cases = sorted(
            f"{self.site.hosts[name].id}/{variant}"
            for name, variants in selections.items()
            for variant in variants
        )
        return {"pilot": "all", "cases": cases}
