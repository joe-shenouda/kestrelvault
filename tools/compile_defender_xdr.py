#!/usr/bin/env python3
"""Compile KestrelVault use cases into Microsoft Defender XDR Graph Security payloads."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

import yaml

DEFENDER_PLATFORMS = ("m365", "m365_with_sentinel")


def to_xdr_payload(rule: dict[str, Any]) -> dict[str, Any]:
    return {
        "displayName": f"[{rule['id']}] {rule['name']}",
        "isEnabled": rule["status"] == "production",
        "queryCondition": {"queryText": rule["query"]},
        "schedule": {"period": "0" if rule["rule_kind"] == "NRT" else "1H"},
        "detectionAction": {
            "alertTemplate": {
                "title": f"[{rule['id']}] {rule['name']}",
                "description": rule["description"],
                "severity": rule["severity"].lower(),
                "category": rule["tactics"][0],
                "recommendedActions": " | ".join(rule["response"]["containment_steps"]),
            }
        },
    }


def _load_rules(root: Path) -> list[dict[str, Any]]:
    rules: list[dict[str, Any]] = []
    for yf in sorted((root / "usecases").rglob("usecase.yaml")):
        rule = yaml.safe_load(yf.read_text(encoding="utf-8"))
        if isinstance(rule, dict):
            rules.append(rule)
    return sorted(rules, key=lambda r: str(r.get("id", "")))


def compile_defender(root: Path, out_dir: Path | None = None) -> int:
    out = out_dir or (root / "deploy" / "compiled" / "defender_xdr_json")
    out.mkdir(parents=True, exist_ok=True)
    for stale in out.glob("*.json"):
        stale.unlink()
    count = 0
    for rule in _load_rules(root):
        if rule.get("platform") not in DEFENDER_PLATFORMS:
            continue
        payload = to_xdr_payload(rule)
        (out / f"{rule['id'].lower()}.json").write_text(
            json.dumps(payload, indent=2) + "\n", encoding="utf-8", newline="\n"
        )
        count += 1
    print(f"Compiled {count} Defender XDR rules.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Compile KestrelVault rules for Microsoft Defender XDR.")
    parser.add_argument("--repo-root", default=".")
    args = parser.parse_args()
    try:
        return compile_defender(Path(args.repo_root).resolve())
    except Exception as exc:  # noqa: BLE001 - surfaced as compiler failure
        print(f"Defender XDR compilation failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
