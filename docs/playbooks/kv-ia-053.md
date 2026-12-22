# [KV-IA-053] External OneDrive Share Download Correlated With Endpoint Launch

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1566.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
External OneDrive Share Download Correlated With Endpoint Launch. The rule analyzes DeviceFileEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceFileEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:FullName -> `InitiatingProcessAccountName`, URL:Url -> `FileOriginUrl`

## Detection Query (KQL)
```kql
DeviceFileEvents
| where Timestamp > ago(1h)
| where FileOriginUrl has_any ("sharepoint.com", "1drv.ms", "onedrive.live.com")
| where FolderPath has_any ("\\Downloads\\", "\\Temp\\", "\\Users\\Public\\")
| where FileName matches regex @"(?i)\.(zip|7z|rar|iso|img|exe|dll|js|vbs|lnk|hta|ps1)$"
| project Timestamp, DeviceName, InitiatingProcessAccountName, FileName, FolderPath, FileOriginUrl, InitiatingProcessFileName, SHA256
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude browser-driven downloads from sanctioned OneDrive sync roots and managed file-sharing portals.

## Analyst Triage Steps
1. Compare the external onedrive share download correlated with endpoint launch change with approved mailbox, Teams, or workflow administration for the mapped user.
2. Inspect the affected mailbox rules, delegation, connectors, and sharing settings to identify what was added or changed.

## Containment Steps
1. Revert the unauthorized mailbox, transport, or workflow configuration and preserve the audit record.
2. Revoke sessions and reset credentials for the mailbox owner if the change was unauthorized, then monitor for re-creation.
