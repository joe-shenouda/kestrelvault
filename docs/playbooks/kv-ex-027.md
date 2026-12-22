# [KV-EX-027] AzCopy Pushing Local Data to Unrecognized Storage Account

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1567.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
AzCopy Pushing Local Data to Unrecognized Storage Account. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
1. Compare the azcopy pushing local data to unrecognized storage account control-plane event with an approved change ticket, pipeline run, or deployment window.
2. Review the caller identity, source IP, target resource, and recent role or secret access around the operation.

## Containment Steps
1. Revert the unauthorized cloud configuration change and rotate any credentials, keys, or secrets exposed by it.
2. Restrict the caller or remove the role assignment tied to azcopy pushing local data to unrecognized storage account, then verify logging and alerts remain enabled.
