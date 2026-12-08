"""Fixed development selections shared by the planner and native worker."""

import hashlib

from lurker_lab.common.records import json_bytes
from .assertions import validate_expected
from .catalog import pilot_catalog
from .file_catalog import (age_recipient_recipe, cms_mixed_recipe, cms_recipient_recipe,
                           cms_shared_recipe, gpg_mixed_recipe, gpg_passphrase_recipe,
                           gpg_recipient_recipe)
from .file_dependencies_recipe import file_dependencies_recipe
from .file_output_recipe import file_output_recipe
from .file_truncated_recipe import file_truncated_recipe
from .schema import case_key, fields, slug


DEVELOPMENT_SUITES = ("smoke", "file")
CATALOG_SUITES = {"pilot": "smoke", "file-pilot": "file"}


def development_catalog(hosts, lockfile_sha256, registered, *, suite="smoke"):
    if suite not in DEVELOPMENT_SUITES:
        raise ValueError("unknown development suite")
    catalog, rows = pilot_catalog(hosts, lockfile_sha256, registered)
    if suite == "smoke":
        return catalog, rows
    catalog["kind"] = "file-pilot"
    for host in sorted({row["host"] for row in rows}):
        additions = [factory(host) for factory in (
            age_recipient_recipe, gpg_passphrase_recipe, gpg_recipient_recipe,
            gpg_mixed_recipe, cms_shared_recipe, cms_recipient_recipe, cms_mixed_recipe)]
        additions.extend(factory(host, backend)
                         for factory in (file_output_recipe, file_truncated_recipe)
                         for backend in ("age", "gnupg", "openssl"))
        additions.extend(file_dependencies_recipe(host, backend) for backend in ("gnupg", "openssl"))
        for recipe in additions:
            if recipe["operation"] not in registered:
                raise ValueError("development operation is not implemented: " + recipe["operation"])
            case_key(recipe["key"])
            for item in recipe["assertions"]:
                fields(item, "id comparison expected")
                slug(item["id"])
                validate_expected(item["comparison"], item["expected"])
            recipe_sha256 = hashlib.sha256(json_bytes(recipe)).hexdigest()
            catalog["recipes"][recipe_sha256] = recipe
            rows.append({name: recipe[name] for name in ("key", "id", "host", "suite", "requires")} |
                        {"recipe_sha256": recipe_sha256, "assertions": [item["id"] for item in recipe["assertions"]]})
    return catalog, sorted(rows, key=lambda row: row["key"])
