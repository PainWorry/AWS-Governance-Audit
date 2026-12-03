"""Turn findings.json into one Markdown report with a Security section and a Cost section.

Usage (from the repository root):
    python -m report.summarize out/<run_id>/findings.json
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from checks.common import SEVERITIES

ACTION = {"Critical": "Fix immediately", "High": "Fix this week", "Medium": "Plan a fix", "Low": "Backlog"}


def _cell(value) -> str:
    return str(value if value is not None else "").replace("|", "\\|").replace("\n", " ")


def _usd(value) -> str:
    return "n/a" if value is None else f"${value:,.2f}"


def _security(findings: list[dict]) -> list[dict]:
    rank = {s: i for i, s in enumerate(SEVERITIES)}
    items = [f for f in findings if f["pillar"] == "security"]
    return sorted(items, key=lambda f: (rank.get(f["severity"], 99), f["check"], f["resource"]))


def _cost(findings: list[dict]) -> list[dict]:
    items = [f for f in findings if f["pillar"] == "cost"]
    return sorted(items, key=lambda f: (-(f["monthly_usd"] or 0), f["check"], f["resource"]))


def top_actions(findings: list[dict], limit: int = 5) -> list[str]:
    actions = []
    for f in _security(findings):
        if f["severity"] in ("Critical", "High"):
            actions.append(f"**{f['severity']}**: {f['detail']} {f['recommendation']}")
    for f in _cost(findings):
        if f["monthly_usd"]:
            actions.append(f"**{_usd(f['monthly_usd'])}/month**: {f['detail']} {f['recommendation']}")
    for f in _security(findings):
        if f["severity"] not in ("Critical", "High"):
            actions.append(f"**{f['severity']}**: {f['detail']} {f['recommendation']}")
    return actions[:limit]


def render(data: dict) -> str:
    meta, findings = data["meta"], data["findings"]
    security, cost = _security(findings), _cost(findings)
    counts = {s: sum(1 for f in security if f["severity"] == s) for s in SEVERITIES}
    total = sum(f["monthly_usd"] or 0 for f in cost)
    errors = meta.get("errors") or []
    suffix = " (results incomplete, see below)" if errors else ""

    lines = [
        "# AWS Governance Audit report",
        "",
        f"Run `{meta['run_id']}` | accounts: {', '.join(meta['accounts'])} | "
        f"regions: {', '.join(meta['regions'])} | lanes: {', '.join(meta['lanes'])}",
        "",
        "Read-only scan. Nothing was changed. A person reviews each finding and decides.",
        "",
        "## Summary",
        "",
        "| Critical | High | Medium | Low | Cost findings | Estimated waste |",
        "|---:|---:|---:|---:|---:|---:|",
        f"| {counts['Critical']} | {counts['High']} | {counts['Medium']} | {counts['Low']} "
        f"| {len(cost)} | {_usd(total)}/month |",
        "",
    ]
    if errors:
        lines += [
            f"> **Incomplete scan:** {len(errors)} check(s) or resource(s) could not be read. "
            "Zero findings for them does not mean they are clean. See \"Checks that could not run\".",
            "",
        ]
    lines += [
        "## Top actions",
        "",
    ]
    actions = top_actions(findings)
    lines += [f"{i}. {a}" for i, a in enumerate(actions, 1)] or [f"Nothing to act on{suffix}."]

    lines += ["", "## Security", ""]
    if security:
        lines += ["| Severity | Action | Check | Region | Resource | Finding |", "|---|---|---|---|---|---|"]
        lines += [
            f"| {f['severity']} | {ACTION.get(f['severity'], '')} | {_cell(f['check'])} | {_cell(f['region'])} "
            f"| {_cell(f['resource'])} | {_cell(f['detail'])} |"
            for f in security
        ]
    else:
        lines.append(f"No security findings{suffix}.")

    lines += ["", "## Cost", ""]
    if cost:
        lines += ["| Est. $/month | Check | Region | Resource | Finding | Recommendation |", "|---:|---|---|---|---|---|"]
        lines += [
            f"| {_usd(f['monthly_usd'])} | {_cell(f['check'])} | {_cell(f['region'])} | {_cell(f['resource'])} "
            f"| {_cell(f['detail'])} | {_cell(f['recommendation'])} |"
            for f in cost
        ]
        lines += ["", "Estimates use approximate list prices (`checks/cost/pricing.py`), not your bill."]
    else:
        lines.append(f"No cost findings{suffix}.")

    if errors:
        lines += ["", "## Checks that could not run", "",
                  "| Account | Region | Check | Resource | Error |", "|---|---|---|---|---|"]
        lines += [f"| {e['account']} | {e['region']} | {e['check']} | {_cell(e.get('resource', ''))} | {e['error']} |"
                  for e in errors]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> Path:
    p = argparse.ArgumentParser(description="Write REPORT.md from findings.json.")
    p.add_argument("findings", help="path to findings.json")
    p.add_argument("--out", help="output path (default: REPORT.md next to findings.json)")
    args = p.parse_args(argv)
    src = Path(args.findings)
    dest = Path(args.out) if args.out else src.with_name("REPORT.md")
    dest.write_text(render(json.loads(src.read_text(encoding="utf-8"))), encoding="utf-8")
    print(f"report -> {dest}")
    return dest


if __name__ == "__main__":
    main()
