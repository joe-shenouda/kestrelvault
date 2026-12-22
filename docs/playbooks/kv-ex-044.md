# [KV-EX-044] Unauthorized Manage-BDE or Encryption Tool Invoked

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1486
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Unauthorized Manage-BDE or Encryption Tool Invoked. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("manage-bde.exe", "manage-bde.wsf", "bdeunlock.exe")
| where ProcessCommandLine has_any ("-off", "-disable", "-delete", "-protectors", "-status", "-lock", "-unlock")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved disk decommissioning and recovery operations must run from signed management scripts with a ticket.

## Analyst Triage Steps
1. Assess the scope of the unauthorized manage-bde or encryption tool invoked event by identifying affected data, destinations, accounts, and recovery points.
2. Correlate the mapped entities with storage, mail, endpoint, and network telemetry to confirm whether data left the organization or recovery was impaired.

## Containment Steps
1. Contain the source and destination of unauthorized manage-bde or encryption tool invoked, disable compromised accounts, and block external transfer endpoints.
2. Preserve evidence, validate backup and recovery integrity, and escalate to the incident response and data-protection process.
