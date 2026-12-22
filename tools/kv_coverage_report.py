#!/usr/bin/env python3
"""Generate a Markdown coverage summary of KestrelVault rules by tactic, platform, connector and MITRE technique."""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

import yaml


def load_rules_from_usecases(root: Path) -> list[dict[str, Any]]:
    usecases_dir = root / "usecases"
    files = sorted(usecases_dir.rglob("usecase.yaml")) if usecases_dir.exists() else []
    if not files:
        raise ValueError(f"No usecase.yaml files found under {usecases_dir}")
    rules: list[dict[str, Any]] = []
    for path in files:
        try:
            doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError) as exc:
            raise ValueError(f"Failed to parse {path}: {exc}") from exc
        if not isinstance(doc, dict) or not doc.get("id"):
            raise ValueError(f"Invalid rule mapping in {path}: missing 'id'")
        rules.append(doc)
    return sorted(rules, key=lambda r: str(r["id"]))


def load_rules_from_catalog(catalog_path: Path) -> list[dict[str, Any]]:
    try:
        data = json.loads(catalog_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"Failed to parse catalog {catalog_path}: {exc}") from exc
    rules = data.get("rules") if isinstance(data, dict) else None
    if not isinstance(rules, list) or not rules:
        raise ValueError(f"Invalid catalog format in {catalog_path}: missing non-empty 'rules' list")
    return rules


def _sorted_counts(counter: Counter[str]) -> list[tuple[str, int]]:
    return sorted(counter.items(), key=lambda item: (-item[1], item[0]))


def summarize_coverage(rules: list[dict[str, Any]]) -> dict[str, Any]:
    tactics: Counter[str] = Counter()
    platforms: Counter[str] = Counter()
    rule_kinds: Counter[str] = Counter()
    tiers: Counter[str] = Counter()
    connectors: Counter[str] = Counter()
    techniques: Counter[str] = Counter()
    tagged_rules = 0

    for rule in rules:
        for tactic in rule.get("tactics") or []:
            tactics[str(tactic)] += 1
        if rule.get("platform"):
            platforms[str(rule["platform"])] += 1
        if rule.get("rule_kind"):
            rule_kinds[str(rule["rule_kind"])] += 1
        tiers[str(rule.get("deployment_tier") or "standard")] += 1
        for connector in rule.get("required_data_connectors") or []:
            connectors[str(connector)] += 1
        rule_techs = rule.get("techniques") or []
        if rule_techs:
            tagged_rules += 1
            for tech in rule_techs:
                techniques[str(tech)] += 1

    return {
        "total": len(rules),
        "tagged_with_techniques": tagged_rules,
        "tactics": _sorted_counts(tactics),
        "platforms": _sorted_counts(platforms),
        "rule_kinds": _sorted_counts(rule_kinds),
        "deployment_tiers": _sorted_counts(tiers),
        "connectors": _sorted_counts(connectors),
        "techniques": sorted(techniques.items(), key=lambda item: (item[0],)),
    }


def _markdown_table(headers: tuple[str, str], rows: list[tuple[str, int]], code_keys: bool = False) -> list[str]:
    lines = [
        f"| {headers[0]} | {headers[1]} |",
        "| :--- | :---: |",
    ]
    for key, count in rows:
        label = f"`{key}`" if code_keys else key
        lines.append(f"| {label} | {count} |")
    return lines


def render_markdown(summary: dict[str, Any]) -> str:
    lines: list[str] = [
        "# KestrelVault Coverage Report",
        "",
        f"- **Total rules:** {summary['total']}",
        f"- **Rules with MITRE ATT&CK techniques:** {summary['tagged_with_techniques']}",
        f"- **Unique MITRE ATT&CK techniques:** {len(summary['techniques'])}",
        "",
        "## Rules by Tactic",
        "",
        *_markdown_table(("Tactic", "Rules"), summary["tactics"]),
        "",
        "## Rules by Platform",
        "",
        *_markdown_table(("Platform", "Rules"), summary["platforms"], code_keys=True),
        "",
        "## Rules by Rule Kind",
        "",
        *_markdown_table(("Rule Kind", "Rules"), summary["rule_kinds"], code_keys=True),
        "",
        "## Rules by Deployment Tier",
        "",
        *_markdown_table(("Deployment Tier", "Rules"), summary["deployment_tiers"], code_keys=True),
        "",
        "## Rules by Required Data Connector",
        "",
        *_markdown_table(("Data Connector", "Rules"), summary["connectors"]),
        "",
        "## Rules by MITRE ATT&CK Technique",
        "",
    ]
    if summary["techniques"]:
        lines.extend(_markdown_table(("Technique", "Rules"), summary["techniques"], code_keys=True))
    else:
        lines.append("No rules declare `techniques` yet.")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate a Markdown coverage report of KestrelVault rules by tactic, platform, connector and MITRE technique."
    )
    parser.add_argument("--repo-root", default=".", help="Repository root containing usecases/ (default: .)")
    parser.add_argument("--catalog", default=None, help="Optional path to docs/catalog.json instead of scanning usecases/.")
    parser.add_argument("--out", default=None, help="Optional output file path (for example docs/COVERAGE.md); defaults to stdout.")
    args = parser.parse_args()
    root = Path(args.repo_root).resolve()
    try:
        if args.catalog:
            catalog_path = Path(args.catalog)
            if not catalog_path.is_absolute():
                catalog_path = root / catalog_path
            rules = load_rules_from_catalog(catalog_path)
        else:
            rules = load_rules_from_usecases(root)
        markdown = render_markdown(summarize_coverage(rules))
    except ValueError as exc:
        print(f"[FAIL] {exc}", file=sys.stderr)
        return 1

    if args.out:
        out_path = Path(args.out)
        if not out_path.is_absolute():
            out_path = root / out_path
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(markdown, encoding="utf-8", newline="\n")
        print(f"Wrote coverage report ({len(rules)} rules) to {out_path}")
    else:
        sys.stdout.write(markdown)
    return 0


if __name__ == "__main__":
    sys.exit(main())
