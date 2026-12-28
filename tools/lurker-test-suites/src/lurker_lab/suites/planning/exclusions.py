"""Freeze site exclusions in the product plan. Only the coordinator reads TOML."""

import re
import tomllib

from lurker_lab.common.inventory import HOST_IDS, clean_text, recipient_rule
from .groups import OPERATIONS, case_group


def load_exclusions(site):
    return read_exclusions(site.path.with_name("test-exclusions.toml"), site.gnupg_add_recipients)


def read_exclusions(path, legacy=None):
    if not path.exists():
        return legacy
    if legacy is not None:
        raise ValueError("Move the GnuPG site rule to test-exclusions.toml and remove the duplicate setting.")
    config = tomllib.loads(path.read_text(encoding="utf-8"))
    if config.keys() != {"exclusions"} or not isinstance(config["exclusions"], list):
        raise ValueError("Use [[exclusions]] tables in test-exclusions.toml.")
    return config["exclusions"]


def exclusions_by_case(rules):
    """Index selectors without probing the installed programs."""
    if isinstance(rules, dict):
        # Older archives and sites had a single GnuPG setting.
        old = recipient_rule(rules)
        rules = [{"hosts": old["exclude"], "cases": [old["case"]],
                  "variant": old["variant"], "reason": old["reason"]}]
    if not isinstance(rules, list):
        raise ValueError("Expected a list of test exclusions.")
    index = {}
    for number, rule in enumerate(rules):
        if not isinstance(rule, dict) or not {"hosts", "cases", "reason"} <= rule.keys():
            raise ValueError("An exclusion needs hosts, cases and a reason.")
        fields = rule.keys() - {"hosts", "cases", "reason"}
        if not fields or not fields <= {"variant", "filesystem", "backend"}:
            raise ValueError("Select an exclusion by variant, filesystem or backend.")
        for field in fields:
            if not re.fullmatch("[a-z0-9][a-z0-9-]*", clean_text(rule[field], field)):
                raise ValueError(f"Invalid exclusion {field}.")
        for name in ("hosts", "cases"):
            values = rule[name]
            if (not isinstance(values, list) or not values or not all(isinstance(v, str) for v in values)
                    or len(set(values)) != len(values)):
                raise ValueError(f"Expected distinct exclusion {name}.")
        if not clean_text(rule["reason"], "reason").strip():
            raise ValueError("An exclusion needs a reason.")
        for host in rule["hosts"]:
            if host not in HOST_IDS:
                raise ValueError(f"Unknown exclusion host {host}.")
            for case in rule["cases"]:
                if case in OPERATIONS or not re.fullmatch("[A-Z][0-9]{2}", case):
                    raise ValueError(f"Invalid exclusion case {case}.")
                index.setdefault((host, case), {})[number] = rule
    return index


def match_exclusion(key, index):
    host, case, backend, filesystem, *_, variant = key.split("/")
    matches = [(number, rule["reason"]) for number, rule in index.get((host, case), {}).items()
               if rule.get("backend", backend) == backend
               and rule.get("filesystem", filesystem) == filesystem
               and rule.get("variant", variant) == variant]
    if not matches:
        return None
    if len(matches) > 1 or not case_group(key).startswith("cli-"):
        raise ValueError(f"Invalid or overlapping exclusions for {key}.")
    return matches[0]
