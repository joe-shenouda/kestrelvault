#!/usr/bin/env python3
"""Bulk materialize schema-v2 KestrelVault use case scaffolds from CSV manifests."""
from __future__ import annotations

import argparse
import csv
import sys
import uuid
from pathlib import Path

import yaml

NS = uuid.UUID("7b9e6c12-4d30-4f19-a8b1-990011223344")
TACTIC_MAP = {
    "initial_access": "InitialAccess",
    "credential_access": "CredentialAccess",
    "persistence": "Persistence",
    "defense_evasion": "DefenseEvasion",
    "lateral_movement": "LateralMovement",
    "exfiltration_impact": "Exfiltration",
}


def default_rule_query(platform: str, kind: str):
    if platform == "m365" or kind == "NRT":
        q = "DeviceProcessEvents | project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine"
        em = [
            {"entity_type": "Host", "field_mappings": [{"identifier": "HostName", "column_name": "DeviceName"}]},
            {"entity_type": "Account", "field_mappings": [{"identifier": "Name", "column_name": "AccountName"}]},
        ]
        return q, em, ["DeviceProcessEvents"], ["Microsoft Defender XDR"]
    q = "SigninLogs | where TimeGenerated > ago(1h) | project TimeGenerated, UserPrincipalName, IPAddress"
    em = [
        {"entity_type": "Account", "field_mappings": [{"identifier": "FullName", "column_name": "UserPrincipalName"}]},
        {"entity_type": "IP", "field_mappings": [{"identifier": "Address", "column_name": "IPAddress"}]},
    ]
    return q, em, ["SigninLogs"], ["Microsoft Entra ID"]


def materialize(csv_path: Path, skip_existing: bool, platform_filter: str | None) -> int:
    created = 0
    with csv_path.open("r", encoding="utf-8", newline="") as fh:
        for row in csv.DictReader(fh):
            if platform_filter and row["platform"] != platform_filter:
                continue
            rid = row["id"].strip()
            domain = row["domain"].strip()
            slug = row["slug"].strip()
            name = row["name"].strip()
            platform = row["platform"].strip()
            kind = row["kind"].strip()
            folder = Path("usecases") / domain / f"{rid.lower()}_{slug}"
            target = folder / "usecase.yaml"
            if skip_existing and target.exists():
                continue
            folder.mkdir(parents=True, exist_ok=True)
            query, entity_mappings, tables, connectors = default_rule_query(platform, kind)
            doc = {
                "id": rid,
                "guid": str(uuid.uuid5(NS, rid)),
                "name": name,
                "version": "1.0.0",
                "status": "production",
                "description": f"Production KestrelVault detection rule for {name}.",
                "platform": platform,
                "rule_kind": kind,
                "severity": "High",
                "tactics": [TACTIC_MAP.get(domain, "CredentialAccess")],
                "required_data_connectors": connectors,
                "tables": tables,
                "query": query,
                "entity_mappings": entity_mappings,
                "tuning": {"watchlists": [], "exclusion_guidance": "Maintain approved principals via watchlists."},
                "response": {
                    "triage_steps": ["Validate triggering actor, host, and source network context."],
                    "containment_steps": ["Isolate impacted asset or revoke compromised sessions."],
                },
            }
            if kind == "Scheduled":
                doc["schedule"] = {
                    "query_frequency": "PT15M",
                    "query_period": "PT1H",
                    "trigger_operator": "GreaterThan",
                    "trigger_threshold": 0,
                }
            target.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
            created += 1
    return created


def main() -> int:
    p = argparse.ArgumentParser(description="Bulk materialize KestrelVault CSV manifests.")
    p.add_argument("manifests", nargs="+")
    p.add_argument("--skip-existing", action="store_true")
    p.add_argument("--platform", choices=["sentinel", "m365", "m365_with_sentinel"], default=None)
    a = p.parse_args()
    total = sum(materialize(Path(m), a.skip_existing, a.platform) for m in a.manifests)
    print(f"Materialized {total} usecase.yaml files.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
