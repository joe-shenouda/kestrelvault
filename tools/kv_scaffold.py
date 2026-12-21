#!/usr/bin/env python3
"""Create a new schema-v2 KestrelVault use case skeleton."""
from __future__ import annotations

import argparse
import re
import sys
import uuid
from pathlib import Path

import yaml

NS = uuid.UUID("7b9e6c12-4d30-4f19-a8b1-990011223344")
ID_RE = re.compile(r"^KV-[A-Z0-9]+-[0-9]{3}$")
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_]*$")
DOMAIN_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
PLATFORMS = ["sentinel", "m365", "m365_with_sentinel"]
KINDS = ["Scheduled", "NRT", "CustomDetection"]
SEVERITIES = ["Informational", "Low", "Medium", "High"]
TACTICS = ["InitialAccess", "CredentialAccess", "Persistence", "DefenseEvasion", "LateralMovement", "Exfiltration"]


def default_template(platform: str, kind: str):
    if platform == "m365" or kind == "NRT":
        query = "DeviceProcessEvents | project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine"
        mappings = [
            {"entity_type": "Host", "field_mappings": [{"identifier": "HostName", "column_name": "DeviceName"}]},
            {"entity_type": "Account", "field_mappings": [{"identifier": "Name", "column_name": "AccountName"}]},
        ]
        return query, mappings, ["DeviceProcessEvents"], ["Microsoft Defender XDR"]
    query = "SigninLogs | where TimeGenerated > ago(1h) | project TimeGenerated, UserPrincipalName, IPAddress"
    mappings = [
        {"entity_type": "Account", "field_mappings": [{"identifier": "FullName", "column_name": "UserPrincipalName"}]},
        {"entity_type": "IP", "field_mappings": [{"identifier": "Address", "column_name": "IPAddress"}]},
    ]
    return query, mappings, ["SigninLogs"], ["Microsoft Entra ID"]


def main() -> int:
    p = argparse.ArgumentParser(description="Scaffold a KestrelVault use case.")
    p.add_argument("--id", required=True)
    p.add_argument("--domain", required=True)
    p.add_argument("--slug", required=True)
    p.add_argument("--name", required=True)
    p.add_argument("--platform", default="sentinel", choices=PLATFORMS)
    p.add_argument("--kind", default="Scheduled", choices=KINDS)
    p.add_argument("--severity", default="High", choices=SEVERITIES)
    p.add_argument("--tactics", nargs="+", default=["CredentialAccess"], choices=TACTICS)
    p.add_argument("--status", default="production", choices=["production", "experimental", "deprecated"])
    p.add_argument("--repo-root", default=".", help="Repository root (default: current directory).")
    p.add_argument("--force", action="store_true", help="Overwrite an existing usecase.yaml.")
    a = p.parse_args()

    if not ID_RE.match(a.id):
        p.error("--id must match ^KV-[A-Z0-9]+-[0-9]{3}$")
    if not DOMAIN_RE.match(a.domain):
        p.error("--domain must match ^[a-z0-9][a-z0-9_-]*$")
    if not SLUG_RE.match(a.slug):
        p.error("--slug must match ^[a-z0-9][a-z0-9_]*$")
    if not (10 <= len(a.name) <= 120):
        p.error("--name must be 10-120 characters")
    if len(set(a.tactics)) > 3:
        p.error("at most three tactics are allowed")

    root = Path(a.repo_root).resolve()
    folder = root / "usecases" / a.domain / f"{a.id.lower()}_{a.slug}"
    target = folder / "usecase.yaml"
    if target.exists() and not a.force:
        print(f"Refusing to overwrite existing {target} (use --force)", file=sys.stderr)
        return 1
    folder.mkdir(parents=True, exist_ok=True)

    query, mappings, tables, connectors = default_template(a.platform, a.kind)
    description = f"Detection rule for {a.name}."
    if len(description) < 30:
        description = f"{description} Tune exclusions before production rollout."
    doc = {
        "id": a.id,
        "guid": str(uuid.uuid5(NS, a.id)),
        "name": a.name,
        "version": "1.0.0",
        "status": a.status,
        "description": description,
        "platform": a.platform,
        "rule_kind": a.kind,
        "severity": a.severity,
        "tactics": a.tactics,
        "required_data_connectors": connectors,
        "tables": tables,
    }
    if a.kind == "Scheduled":
        doc["schedule"] = {
            "query_frequency": "PT15M",
            "query_period": "PT1H",
            "trigger_operator": "GreaterThan",
            "trigger_threshold": 0,
        }
    doc["query"] = query
    doc["entity_mappings"] = mappings
    doc["tuning"] = {
        "watchlists": [],
        "exclusion_guidance": "Exclude verified service principals via watchlist.",
    }
    doc["response"] = {
        "triage_steps": ["Verify account and source network."],
        "containment_steps": ["Revoke active sessions."],
    }
    target.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8", newline="\n")
    print(f"Created {target}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
