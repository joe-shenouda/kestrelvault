# [KV-EX-027] AzCopy Pushing Local Data to Unrecognized Storage Account

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1567.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
NRT Exfiltration detection for AzCopy Pushing Local Data to Unrecognized Storage Account using DeviceProcessEvents (MITRE ATT&CK T1567.002), correlating Host (DeviceName); Account (AccountName).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("azcopy.exe", "azcopy")
| where ProcessCommandLine has_any ("copy", "sync", "upload", "cp ")
| where ProcessCommandLine has_any ("https://", "blob.core.windows.net", "file.core.windows.net", "dfs.core.windows.net", "--from-to", "SAS")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved data-movement jobs should use a managed identity and documented destination storage account.

## Analyst Triage Steps
1. Inspect the triggering DeviceProcessEvents record(s) and pivot on DeviceName, AccountName to validate whether the activity matches an approved change or expected administrative workflow.
2. Quantify data volume, destination domains/IPs, and accessed files or mailboxes to scope potential data loss and identify staging artifacts.

## Containment Steps
1. Block egress destinations or revoke compromised OAuth/sharing tokens, disable affected accounts, and initiate data-breach preservation procedures.
2. Document root cause, preserve supporting DeviceProcessEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
