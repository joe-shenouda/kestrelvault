# [KV-CA-056] Anomalous Process Reading Protected User Credential Keys

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1555.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Anomalous Process Reading Protected User Credential Keys. The rule analyzes DeviceFileEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceFileEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceFileEvents
| where FolderPath has_any ("\\Microsoft\\Protect\\", "\\Protect\\S-1-5-21-")
| where InitiatingProcessFileName !in~ ("lsass.exe", "svchost.exe", "explorer.exe", "dllhost.exe", "MsMpEng.exe")
| summarize FileCount = dcount(FileName), Files = make_set(FileName, 5) by DeviceName, InitiatingProcessAccountName, InitiatingProcessFileName
| where FileCount >= 3
| project Timestamp = now(), DeviceName, AccountName = InitiatingProcessAccountName, InitiatingProcessFileName, FileCount, Files
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude signed backup and EDR agents by binary hash and documented parent process.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the anomalous process reading protected user credential keys alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the anomalous process reading protected user credential keys event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to anomalous process reading protected user credential keys, then rotate credentials used on the host.
