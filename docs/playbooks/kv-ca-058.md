# [KV-CA-058] Unauthorized Read or Copy of Local Password Manager Vault

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1555.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Unauthorized Read or Copy of Local Password Manager Vault. The rule analyzes DeviceFileEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceFileEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:FullName -> `InitiatingProcessAccountName`

## Detection Query (KQL)
```kql
DeviceFileEvents
| where FileName matches regex @"(?i)\.(kdbx|psafe3|opvault|agilekeychain|1pux|keychain)$" or FileName in~ ("Login Data", "logins.json", "key4.db")
| where FolderPath has_any ("\\Temp\\", "\\Downloads\\", "\\Users\\Public\\", "\\AppData\\Local\\Temp\\")
| project Timestamp, DeviceName, InitiatingProcessAccountName, FileName, FolderPath, InitiatingProcessFileName, InitiatingProcessCommandLine
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching unauthorized read or copy of local password manager vault and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the unauthorized read or copy of local password manager vault alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the unauthorized read or copy of local password manager vault event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to unauthorized read or copy of local password manager vault, then rotate credentials used on the host.
