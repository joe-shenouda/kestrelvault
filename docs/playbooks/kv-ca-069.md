# [KV-CA-069] Unsigned Driver Loaded Prior to Credential Process Access

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1014
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Unsigned Driver Loaded Prior to Credential Process Access. The rule analyzes DeviceImageLoadEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceImageLoadEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceImageLoadEvents
| where FileName endswith ".sys"
| where FolderPath has_any ("\\Temp\\", "\\Users\\Public\\", "\\AppData\\", "\\Downloads\\", "\\ProgramData\\")
| project Timestamp, DeviceName, AccountName = InitiatingProcessAccountName, FileName, FolderPath, InitiatingProcessFileName, SHA256
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching unsigned driver loaded prior to credential process access and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the unsigned driver loaded prior to credential process access alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the unsigned driver loaded prior to credential process access event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to unsigned driver loaded prior to credential process access, then rotate credentials used on the host.
