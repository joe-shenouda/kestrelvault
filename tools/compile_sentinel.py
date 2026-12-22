#!/usr/bin/env python3
"""Compile KestrelVault use cases into a Sentinel ARM bundle and a portable YAML bundle."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

import yaml

SENTINEL_PLATFORMS = ("sentinel", "m365_with_sentinel")


def build_arm(rule: dict[str, Any]) -> dict[str, Any]:
    kind = "NRT" if rule["rule_kind"] == "NRT" else "Scheduled"
    props: dict[str, Any] = {
        "displayName": f"[{rule['id']}] {rule['name']}",
        "description": rule["description"],
        "severity": rule["severity"],
        "enabled": rule["status"] == "production",
        "query": rule["query"],
        "tactics": rule["tactics"],
        "entityMappings": [
            {
                "entityType": e["entity_type"],
                "fieldMappings": [
                    {"identifier": f["identifier"], "columnName": f["column_name"]}
                    for f in e["field_mappings"]
                ],
            }
            for e in rule["entity_mappings"]
        ],
    }
    raw_techniques = rule.get("techniques") or []
    if raw_techniques:
        parent_techniques: list[str] = []
        sub_techniques: list[str] = []
        for tech in raw_techniques:
            parent = str(tech).split(".", 1)[0]
            if parent not in parent_techniques:
                parent_techniques.append(parent)
            if "." in str(tech) and str(tech) not in sub_techniques:
                sub_techniques.append(str(tech))
        props["techniques"] = parent_techniques
        if sub_techniques:
            props["subTechniques"] = sub_techniques
    custom_details = rule.get("custom_details")
    if isinstance(custom_details, dict) and custom_details:
        props["customDetails"] = dict(custom_details)
    if kind == "Scheduled":
        s = rule["schedule"]
        props.update(
            {
                "queryFrequency": s["query_frequency"],
                "queryPeriod": s["query_period"],
                "triggerOperator": s["trigger_operator"],
                "triggerThreshold": s["trigger_threshold"],
            }
        )
    return {
        "type": "Microsoft.OperationalInsights/workspaces/providers/alertRules",
        "apiVersion": "2023-11-01",
        "name": f"[concat(parameters('workspaceName'), '/Microsoft.SecurityInsights/{rule['guid']}')]",
        "kind": kind,
        "properties": props,
    }


def _load_rules(root: Path) -> list[dict[str, Any]]:
    rules: list[dict[str, Any]] = []
    for yf in sorted((root / "usecases").rglob("usecase.yaml")):
        rule = yaml.safe_load(yf.read_text(encoding="utf-8"))
        if isinstance(rule, dict):
            rules.append(rule)
    return sorted(rules, key=lambda r: str(r.get("id", "")))


def compile_sentinel(root: Path, out_dir: Path | None = None) -> int:
    out = out_dir or (root / "deploy" / "compiled" / "sentinel_arm")
    out.mkdir(parents=True, exist_ok=True)
    resources: list[dict[str, Any]] = []
    yaml_rules: list[dict[str, Any]] = []
    for rule in _load_rules(root):
        if rule.get("platform") not in SENTINEL_PLATFORMS:
            continue
        arm = build_arm(rule)
        resources.append(arm)
        yaml_rules.append(
            {
                "id": rule["id"],
                "guid": rule["guid"],
                "kind": arm["kind"],
                "properties": arm["properties"],
            }
        )
    bundle = {
        "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
        "contentVersion": "1.0.0.0",
        "parameters": {
            "workspaceName": {
                "type": "string",
                "metadata": {"description": "Existing Log Analytics workspace name for the Sentinel rules."},
            }
        },
        "resources": resources,
    }
    (out / "kestrelvault_sentinel_bundle.json").write_text(
        json.dumps(bundle, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    yaml_out = root / "deploy" / "compiled" / "sentinel_yaml"
    yaml_out.mkdir(parents=True, exist_ok=True)
    portable = {
        "apiVersion": "kestrelvault.dev/v1",
        "kind": "SentinelAnalyticsRuleBundle",
        "ruleCount": len(yaml_rules),
        "rules": yaml_rules,
    }
    (yaml_out / "kestrelvault_sentinel_bundle.yaml").write_text(
        yaml.safe_dump(portable, sort_keys=False, allow_unicode=True, width=1000),
        encoding="utf-8",
        newline="\n",
    )
    print(f"Compiled {len(resources)} Sentinel rules.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Compile KestrelVault rules for Microsoft Sentinel.")
    parser.add_argument("--repo-root", default=".")
    args = parser.parse_args()
    try:
        return compile_sentinel(Path(args.repo_root).resolve())
    except Exception as exc:  # noqa: BLE001 - surfaced as compiler failure
        print(f"Sentinel compilation failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
