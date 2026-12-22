#!/usr/bin/env python3
"""Generate the KestrelVault catalog, analyst playbooks, MITRE layer and docs landing page."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

import yaml

TACTIC_SLUGS = {
    "InitialAccess": "initial-access",
    "CredentialAccess": "credential-access",
    "Persistence": "persistence",
    "DefenseEvasion": "defense-evasion",
    "LateralMovement": "lateral-movement",
    "Exfiltration": "exfiltration-impact",
}


def render_playbook(rule: dict[str, Any]) -> str:
    triage = "\n".join(f"{idx}. {step}" for idx, step in enumerate(rule["response"]["triage_steps"], start=1))
    contain = "\n".join(f"{idx}. {step}" for idx, step in enumerate(rule["response"]["containment_steps"], start=1))
    watchlists = ", ".join(f"\x60{w}\x60" for w in rule["tuning"].get("watchlists", [])) or "None"
    connectors = ", ".join(rule.get("required_data_connectors", [])) or "None"
    tables = ", ".join(f"\x60{t}\x60" for t in rule.get("tables", [])) or "None"
    entities = []
    for mapping in rule.get("entity_mappings", []):
        for field in mapping.get("field_mappings", []):
            entities.append(f"{mapping['entity_type']}:{field['identifier']} -> \x60{field['column_name']}\x60")
    entity_text = ", ".join(entities) or "None"
    techniques = rule.get("techniques") or []
    technique_line = f"- **Techniques:** {', '.join(techniques)}\n" if techniques else ""
    tier = rule.get("deployment_tier")
    tier_suffix = f" | **Tier:** \x60{tier}\x60" if tier else ""
    return (
        f"# [{rule['id']}] {rule['name']}\n\n"
        f"- **Platform:** \x60{rule['platform']}\x60 | **Kind:** \x60{rule['rule_kind']}\x60 | **Severity:** \x60{rule['severity']}\x60\n"
        f"- **Tactics:** {', '.join(rule['tactics'])}\n"
        f"{technique_line}"
        f"- **Status:** \x60{rule['status']}\x60 (\x60v{rule['version']}\x60){tier_suffix}\n\n"
        "## Description\n"
        f"{rule['description']}\n\n"
        "## Required Telemetry\n"
        f"- **Connectors:** {connectors}\n"
        f"- **Tables:** {tables}\n"
        f"- **Entity mappings:** {entity_text}\n\n"
        "## Detection Query (KQL)\n"
        f"\x60\x60\x60kql\n{rule['query'].strip()}\n\x60\x60\x60\n\n"
        "## Tuning & Exclusions\n"
        f"- **Watchlists:** {watchlists}\n"
        f"- **Guidance:** {rule['tuning']['exclusion_guidance']}\n\n"
        "## Analyst Triage Steps\n"
        f"{triage}\n\n"
        "## Containment Steps\n"
        f"{contain}\n"
    )


def load_rules(root: Path) -> list[dict[str, Any]]:
    rules = []
    for yf in sorted((root / "usecases").rglob("usecase.yaml")):
        rule = yaml.safe_load(yf.read_text(encoding="utf-8"))
        if isinstance(rule, dict):
            rule["_source"] = yf.relative_to(root).as_posix()
            rules.append(rule)
    return sorted(rules, key=lambda r: str(r.get("id", "")))


def render_docs(root: Path) -> dict[Path, str]:
    docs_dir = root / "docs"
    rules = load_rules(root)
    rendered: dict[Path, str] = {}
    lines = [
        "# KestrelVault Detection Catalog",
        "",
        f"Total Rules: **{len(rules)}**",
        "",
        "| ID | Name | Platform | Kind | Severity | Tactics | Playbook |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    tactic_counts = {key: 0 for key in TACTIC_SLUGS}
    platform_counts: dict[str, int] = {}
    kind_counts: dict[str, int] = {}
    tier_counts: dict[str, int] = {}
    technique_rules: dict[str, list[str]] = {}
    catalog_manifest: list[dict[str, Any]] = []
    for rule in rules:
        pb_name = f"{rule['id'].lower()}.md"
        rendered[docs_dir / "playbooks" / pb_name] = render_playbook(rule)
        lines.append(
            f"| \x60{rule['id']}\x60 | {rule['name']} | \x60{rule['platform']}\x60 | \x60{rule['rule_kind']}\x60 "
            f"| {rule['severity']} | {', '.join(rule['tactics'])} | [Playbook](playbooks/{pb_name}) |"
        )
        for tactic in rule.get("tactics", []):
            if tactic in tactic_counts:
                tactic_counts[tactic] += 1
        techniques = list(rule.get("techniques") or [])
        for tech in techniques:
            technique_rules.setdefault(tech, []).append(rule["id"])
        platform_counts[rule["platform"]] = platform_counts.get(rule["platform"], 0) + 1
        kind_counts[rule["rule_kind"]] = kind_counts.get(rule["rule_kind"], 0) + 1
        tier = str(rule.get("deployment_tier") or "standard")
        tier_counts[tier] = tier_counts.get(tier, 0) + 1
        catalog_manifest.append(
            {
                "id": rule["id"],
                "guid": rule["guid"],
                "name": rule["name"],
                "version": rule["version"],
                "status": rule["status"],
                "platform": rule["platform"],
                "rule_kind": rule["rule_kind"],
                "deployment_tier": tier,
                "severity": rule["severity"],
                "tactics": rule["tactics"],
                "techniques": techniques,
                "tables": rule.get("tables", []),
                "required_data_connectors": rule.get("required_data_connectors", []),
                "watchlists": rule["tuning"].get("watchlists", []),
                "path": rule.get("_source", ""),
                "playbook": f"docs/playbooks/{pb_name}",
            }
        )

    rendered[docs_dir / "CATALOG.md"] = "\n".join(lines) + "\n"
    navigator_techniques = [
        {
            "techniqueID": tech_id,
            "score": len(rids),
            "comment": f"Covered by {len(rids)} rule(s): {', '.join(sorted(rids))}",
            "enabled": True,
        }
        for tech_id, rids in sorted(technique_rules.items())
    ]
    max_score = max((item["score"] for item in navigator_techniques), default=1)
    layer: dict[str, Any] = {
        "name": "KestrelVault Coverage",
        "versions": {"attack": "15", "navigator": "5.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": f"Auto-generated coverage layer for {len(rules)} KestrelVault detections.",
        "gradient": {
            "colors": ["#ffe766", "#ff9f1c", "#2ec4b6"],
            "minValue": 0,
            "maxValue": max_score,
        },
        "metadata": [{"name": key, "value": str(value)} for key, value in tactic_counts.items()],
        "techniques": navigator_techniques,
    }
    rendered[docs_dir / "mitre_navigator_layer.json"] = json.dumps(layer, indent=2) + "\n"
    technique_counts = {tech_id: len(rids) for tech_id, rids in sorted(technique_rules.items())}
    rendered[docs_dir / "catalog.json"] = json.dumps(
        {
            "name": "KestrelVault Detection Catalog",
            "schemaVersion": 2,
            "total": len(rules),
            "tactics": tactic_counts,
            "techniques": technique_counts,
            "platforms": platform_counts,
            "ruleKinds": kind_counts,
            "deploymentTiers": tier_counts,
            "rules": catalog_manifest,
        },
        indent=2,
    ) + "\n"
    index_lines = [
        "# KestrelVault Documentation",
        "",
        (
            f"KestrelVault is a {len(rules)}-rule Detection-as-Code catalog for Microsoft Sentinel and Microsoft Defender XDR, "
            f"mapped to {len(technique_rules)} MITRE ATT&CK v15 techniques and validated against JSON Schema v2, "
            "the KQLAnalyzer REST API, and local behavioral KQL evaluation."
        ),
        "",
        "## Coverage",
        "",
        "| Tactic | Rules |",
        "| :--- | :---: |",
    ]
    for tactic, count in tactic_counts.items():
        index_lines.append(f"| {tactic} | {count} |")
    index_lines += [
        "",
        "## Deployment Tiers",
        "",
        "| Tier | Rules |",
        "| :--- | :---: |",
    ]
    for tier_name in ("core", "standard", "tuning_required"):
        if tier_name in tier_counts:
            index_lines.append(f"| `{tier_name}` | {tier_counts[tier_name]} |")
    index_lines += [
        "",
        f"**Total rules:** {len(rules)} | **MITRE ATT&CK v15 techniques:** {len(technique_rules)}",
        "",
        "## Start Here",
        "",
        "- [Project page](https://www.shenouda.nl/kestrelvault/) - public overview on shenouda.nl.",
        "- [Full Detection Catalog](CATALOG.md) - every rule with a per-rule analyst playbook.",
        "- [Architecture](architecture.md) - source tree, compilers, validation pipeline and quality model.",
        "- [Rule Authoring Guide](rule-authoring.md) - schema v2 fields, deployment tiers, NRT constraints and the fixture workflow.",
        "- [Deployment Guide](deployment.md) - Sentinel, Defender XDR, watchlists, SOAR playbooks and workbook.",
        "- [Interoperability](interoperability.md) - KQLAnalyzer, FalconForge-style pipelines and Graph Security payloads.",
        "- [Watchlists](watchlists.md) - CSV templates and one-command Bicep provisioning.",
        "- [Testing and Fixtures](testing.md) - 510 paired fixtures (492/492 single-table behavioral KQL tests), test runner and repair queue.",
        "- [SOC Health and Tuning](SOC_HEALTH_AND_TUNING.md) - deployable workbook and tuning workflow.",
        "- [Purple Team Validation](PURPLE_TEAM_VALIDATION.md) - non-destructive lab checks for selected rules.",
        "- [MITRE Navigator Layer](mitre_navigator_layer.json) - ATT&CK Navigator v4.5 coverage heatmap across all 510 rules.",
        "- **Coverage Report** - run `python3 tools/kv_coverage_report.py` (or `--out docs/COVERAGE.md`) for counts by tactic, platform, deployment tier, required data connector and MITRE technique.",
        "",
    ]
    rendered[docs_dir / "index.md"] = "\n".join(index_lines)
    return rendered


def build_docs(root: Path, check: bool = False) -> int:
    docs_dir = root / "docs"
    rendered = render_docs(root)
    if check:
        changed: list[str] = []
        for path, content in rendered.items():
            current = path.read_text(encoding="utf-8") if path.exists() else None
            if current != content:
                changed.append(path.relative_to(root).as_posix())
        expected_playbooks = {path.name for path in rendered if path.parent == docs_dir / "playbooks"}
        playbook_dir = docs_dir / "playbooks"
        if playbook_dir.exists():
            for existing in playbook_dir.glob("*.md"):
                if existing.name not in expected_playbooks:
                    changed.append(existing.relative_to(root).as_posix())
        if changed:
            print("Documentation is out of date:")
            for item in sorted(changed):
                print(f"  - {item}")
            return 1
        print("Documentation is up to date.")
        return 0

    playbook_dir = docs_dir / "playbooks"
    playbook_dir.mkdir(parents=True, exist_ok=True)
    expected_playbooks = {path.name for path in rendered if path.parent == playbook_dir}
    for existing in playbook_dir.glob("*.md"):
        if existing.name not in expected_playbooks:
            existing.unlink()
    for path, content in rendered.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8", newline="\n")
    playbook_count = len([p for p in rendered if p.parent == playbook_dir])
    print(f"Generated docs/CATALOG.md, {playbook_count} playbooks, and MITRE Navigator layer.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Build KestrelVault documentation.")
    parser.add_argument("--repo-root", default=".")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    return build_docs(Path(args.repo_root).resolve(), args.check)


if __name__ == "__main__":
    sys.exit(main())
