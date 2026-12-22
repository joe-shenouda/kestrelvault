#!/usr/bin/env python3
"""Compile KestrelVault use cases into a Sentinel ARM bundle and a portable YAML bundle."""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

import yaml

SENTINEL_PLATFORMS = ("sentinel", "m365_with_sentinel")
VALID_TIERS = ("core", "standard", "tuning_required")
ISO_DURATION_RE = re.compile(
    r"^P(?:(?P<days>\d+)D)?(?:T(?:(?P<hours>\d+)H)?(?:(?P<minutes>\d+)M)?(?:(?P<seconds>\d+)S)?)?$",
    re.IGNORECASE,
)


def _duration_minutes(raw: str) -> float:
    match = ISO_DURATION_RE.match(str(raw or "").strip())
    if not match or not any(match.groupdict().values()):
        return 0.0
    days = int(match.group("days") or 0)
    hours = int(match.group("hours") or 0)
    minutes = int(match.group("minutes") or 0)
    seconds = int(match.group("seconds") or 0)
    return days * 1440 + hours * 60 + minutes + (seconds / 60.0)


def build_arm(rule: dict[str, Any], force_disabled: bool = False) -> dict[str, Any]:
    kind = "NRT" if rule["rule_kind"] == "NRT" else "Scheduled"
    props: dict[str, Any] = {
        "displayName": f"[{rule['id']}] {rule['name']}",
        "description": rule["description"],
        "severity": rule["severity"],
        "enabled": False if force_disabled else (rule["status"] == "production"),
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
        "incidentConfiguration": {
            "createIncident": True,
            "groupingConfiguration": {
                "enabled": True,
                "reopenClosedIncident": False,
                "lookbackDuration": "PT5H",
                "matchingMethod": "AllEntities",
            },
        },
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
        freq_min = _duration_minutes(s["query_frequency"])
        period_min = _duration_minutes(s["query_period"])
        has_overlap = period_min > freq_min > 0
        suppression_duration = s["query_period"] if (has_overlap and period_min >= 60) else ("PT1H" if has_overlap else "PT5H")
        props.update(
            {
                "queryFrequency": s["query_frequency"],
                "queryPeriod": s["query_period"],
                "triggerOperator": s["trigger_operator"],
                "triggerThreshold": s["trigger_threshold"],
                "suppressionEnabled": has_overlap,
                "suppressionDuration": suppression_duration,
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


def _parse_tiers(raw_tiers: list[str] | None) -> set[str] | None:
    if not raw_tiers:
        return None
    selected: set[str] = set()
    for item in raw_tiers:
        for part in str(item).split(","):
            tier = part.strip().lower()
            if not tier:
                continue
            if tier not in VALID_TIERS:
                raise ValueError(f"Unknown tier '{tier}'. Valid tiers: {', '.join(VALID_TIERS)}")
            selected.add(tier)
    return selected or None


def compile_sentinel(
    root: Path,
    out_dir: Path | None = None,
    tiers: set[str] | None = None,
    force_disabled: bool = False,
) -> int:
    out = out_dir or (root / "deploy" / "compiled" / "sentinel_arm")
    out.mkdir(parents=True, exist_ok=True)
    resources: list[dict[str, Any]] = []
    yaml_rules: list[dict[str, Any]] = []
    for rule in _load_rules(root):
        if rule.get("platform") not in SENTINEL_PLATFORMS:
            continue
        rule_tier = str(rule.get("deployment_tier") or "standard")
        if tiers is not None and rule_tier not in tiers:
            continue
        arm = build_arm(rule, force_disabled=force_disabled)
        resources.append(arm)
        yaml_rules.append(
            {
                "id": rule["id"],
                "guid": rule["guid"],
                "tier": rule_tier,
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
    parser.add_argument(
        "--tier",
        action="append",
        default=None,
        help="Optional deployment tier filter (core, standard, tuning_required; repeatable or comma-separated).",
    )
    parser.add_argument(
        "--disabled",
        action="store_true",
        help="Compile all rules with enabled=false for safe audit/dry-run rollout.",
    )
    args = parser.parse_args()
    try:
        tiers = _parse_tiers(args.tier)
        return compile_sentinel(Path(args.repo_root).resolve(), tiers=tiers, force_disabled=args.disabled)
    except Exception as exc:  # noqa: BLE001 - surfaced as compiler failure
        print(f"Sentinel compilation failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
