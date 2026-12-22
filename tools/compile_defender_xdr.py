#!/usr/bin/env python3
"""Compile KestrelVault use cases into Microsoft Defender XDR Graph Security payloads."""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

import yaml

DEFENDER_PLATFORMS = ("m365", "m365_with_sentinel")
VALID_TIERS = ("core", "standard", "tuning_required")
ISO_DURATION_RE = re.compile(
    r"^P(?:(?P<days>\d+)D)?(?:T(?:(?P<hours>\d+)H)?(?:(?P<minutes>\d+)M)?(?:(?P<seconds>\d+)S)?)?$",
    re.IGNORECASE,
)


def resolve_xdr_period(rule: dict[str, Any]) -> str:
    """Map rule kind and ISO-8601 query_frequency to a valid Defender XDR schedule period."""
    if rule.get("rule_kind") == "NRT":
        return "0"
    schedule = rule.get("schedule")
    if not isinstance(schedule, dict):
        return "1H"
    raw = str(schedule.get("query_frequency") or "").strip()
    match = ISO_DURATION_RE.match(raw)
    if not match or not any(match.groupdict().values()):
        return "1H"
    days = int(match.group("days") or 0)
    hours = int(match.group("hours") or 0)
    minutes = int(match.group("minutes") or 0)
    seconds = int(match.group("seconds") or 0)
    total_minutes = days * 1440 + hours * 60 + minutes + (seconds / 60.0)
    if total_minutes <= 60:
        return "1H"
    if total_minutes <= 180:
        return "3H"
    if total_minutes <= 720:
        return "12H"
    return "24H"


def build_impacted_assets(rule: dict[str, Any]) -> list[dict[str, str]]:
    """Derive Microsoft Graph Security impactedAssets from rule entity_mappings."""
    assets: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for mapping in rule.get("entity_mappings") or []:
        if not isinstance(mapping, dict):
            continue
        etype = str(mapping.get("entity_type") or "")
        for field in mapping.get("field_mappings") or []:
            if not isinstance(field, dict):
                continue
            col = str(field.get("column_name") or "").lower()
            ident = str(field.get("identifier") or "").lower()
            asset: tuple[str, str] | None = None
            if etype == "Host":
                asset = (
                    "#microsoft.graph.security.impactedDeviceAsset",
                    "deviceId" if ("deviceid" in col or ident == "deviceid") else "deviceName",
                )
            elif etype == "Account":
                if "userprincipalname" in col or ident == "upn":
                    asset = ("#microsoft.graph.security.impactedUserAsset", "userPrincipalName")
                elif "objectid" in col or ident == "aaduserid":
                    asset = ("#microsoft.graph.security.impactedUserAsset", "aadUserId")
                elif "sid" in col or ident == "sid":
                    asset = ("#microsoft.graph.security.impactedUserAsset", "accountSid")
                else:
                    asset = ("#microsoft.graph.security.impactedUserAsset", "accountName")
            elif etype == "Mailbox":
                asset = ("#microsoft.graph.security.impactedMailboxAsset", "mailboxPrimaryAddress")
            if asset and asset not in seen:
                seen.add(asset)
                assets.append({"@odata.type": asset[0], "identifier": asset[1]})
    return assets


def to_xdr_payload(rule: dict[str, Any], force_disabled: bool = False) -> dict[str, Any]:
    alert_template: dict[str, Any] = {
        "title": f"[{rule['id']}] {rule['name']}",
        "description": rule["description"],
        "severity": rule["severity"].lower(),
        "category": rule["tactics"][0],
        "recommendedActions": " | ".join(rule["response"]["containment_steps"]),
    }
    techniques = rule.get("techniques") or []
    if techniques:
        alert_template["mitreTechniques"] = list(techniques)
    impacted_assets = build_impacted_assets(rule)
    if impacted_assets:
        alert_template["impactedAssets"] = impacted_assets
    return {
        "displayName": f"[{rule['id']}] {rule['name']}",
        "isEnabled": False if force_disabled else (rule["status"] == "production"),
        "queryCondition": {"queryText": rule["query"]},
        "schedule": {"period": resolve_xdr_period(rule)},
        "detectionAction": {"alertTemplate": alert_template},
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


def compile_defender(
    root: Path,
    out_dir: Path | None = None,
    tiers: set[str] | None = None,
    force_disabled: bool = False,
) -> int:
    out = out_dir or (root / "deploy" / "compiled" / "defender_xdr_json")
    out.mkdir(parents=True, exist_ok=True)
    for stale in out.glob("*.json"):
        stale.unlink()
    count = 0
    for rule in _load_rules(root):
        if rule.get("platform") not in DEFENDER_PLATFORMS:
            continue
        rule_tier = str(rule.get("deployment_tier") or "standard")
        if tiers is not None and rule_tier not in tiers:
            continue
        payload = to_xdr_payload(rule, force_disabled=force_disabled)
        (out / f"{rule['id'].lower()}.json").write_text(
            json.dumps(payload, indent=2) + "\n", encoding="utf-8", newline="\n"
        )
        count += 1
    print(f"Compiled {count} Defender XDR rules.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Compile KestrelVault rules for Microsoft Defender XDR.")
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
        help="Compile all rules with isEnabled=false for safe audit/dry-run rollout.",
    )
    args = parser.parse_args()
    try:
        tiers = _parse_tiers(args.tier)
        return compile_defender(Path(args.repo_root).resolve(), tiers=tiers, force_disabled=args.disabled)
    except Exception as exc:  # noqa: BLE001 - surfaced as compiler failure
        print(f"Defender XDR compilation failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
