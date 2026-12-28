"""Read the operator-facing checklist for a single completed attempt."""

from textwrap import fill

from lurker_env.common.console import clean
from lurker_env.common.records import bounded_regular_file, load_json
from lurker_env.environment.doctor import describe


def unmet_checks(path, host):
    try:
        report = load_json(bounded_regular_file(path, 32 * 1024 * 1024))
    except FileNotFoundError:
        # No report is produced when a coordinator fails to start.
        return []
    hosts = report.get("hosts") if isinstance(report, dict) else None
    if not isinstance(hosts, dict) or set(hosts) != {host}:
        raise ValueError("Job report does not match the selected host")
    result = hosts[host]
    # Reconnected or capacity-blocked workers may only have a native receipt.
    if not isinstance(result, dict) or not isinstance(result.get("receipt", {}), dict):
        raise ValueError("Malformed job report")
    checks = result.get("checks") or result.get("receipt", {}).get("capabilities", [])
    if not isinstance(checks, list) or any(not isinstance(c, dict) or "status" not in c for c in checks):
        raise ValueError("Malformed checklist")
    issues = []
    for row in checks:
        if row["status"] == "ready":
            continue
        found = row["found"] if "found" in row else describe(row.get("observed", {}))
        issues.append(
            {
                "section": clean(row.get("section", "Environment"))[:120],
                "name": clean(row.get("name") or row.get("id", "Check"))[:240],
                "status": clean(row["status"])[:40],
                "required": clean(row.get("required", ""))[:500],
                "found": clean(found)[:500],
                "action": clean(row.get("action", ""))[:1500],
            }
        )
    return sorted(issues, key=lambda issue: issue["status"] == "unchecked")


def describe_issues(issues):
    """Render the same findings in the CLI and the text-only terminal dialog."""
    observed = [issue for issue in issues if issue["status"] != "unchecked"]
    lines = [f"Checks needing attention ({len(observed)})"] if observed else []
    for issue in observed:
        lines.append(f"{issue['section']} · {issue['name']}  [{issue['status']}]")
        if issue["required"]:
            lines.append("  Required   " + issue["required"])
        if issue["found"] and issue["found"] != issue["status"]:
            lines.append("  Found      " + issue["found"])
        if issue["action"]:
            lines.append("  " + issue["action"])
    groups = {}
    for issue in issues:
        if issue["status"] == "unchecked":
            key = (issue["section"], issue["required"], issue["action"])
            groups.setdefault(key, []).append(issue["name"])
    if groups:
        if lines:
            lines.append("")
        lines.append(f"Unchecked ({len(issues) - len(observed)})")
        for (section, required, action), names in groups.items():
            lines.append(f"{section} · {required}" if required else section)
            lines.append(
                fill(
                    ", ".join(names),
                    width=74,
                    initial_indent="  ",
                    subsequent_indent="  ",
                    break_on_hyphens=False,
                    break_long_words=False,
                )
            )
            if action:
                lines.append("  " + action)
    return "\n".join(lines)
