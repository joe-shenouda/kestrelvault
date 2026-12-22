# [KV-LM-017] Netsh Portproxy Rule Added for Internal Forwarding

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1572, T1546.007
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Netsh Portproxy Rule Added for Internal Forwarding. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName =~ "netsh.exe"
| where ProcessCommandLine has_any ("portproxy", "v4tov4", "v6tov4", "interface portproxy")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching netsh portproxy rule added for internal forwarding and record every approved exception in change control.

## Analyst Triage Steps
1. Compare the netsh portproxy rule added for internal forwarding change with approved mailbox, Teams, or workflow administration for the mapped user.
2. Inspect the affected mailbox rules, delegation, connectors, and sharing settings to identify what was added or changed.

## Containment Steps
1. Revert the unauthorized mailbox, transport, or workflow configuration and preserve the audit record.
2. Revoke sessions and reset credentials for the mailbox owner if the change was unauthorized, then monitor for re-creation.
