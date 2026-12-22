# [KV-EX-005] Rclone Invoked to Sync Local Data to External Cloud

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1567.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
NRT Exfiltration detection for Rclone Invoked to Sync Local Data to External Cloud using DeviceProcessEvents (MITRE ATT&CK T1567.002), correlating Host (DeviceName); Account (AccountName).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("rclone.exe", "rclone")
| where ProcessCommandLine has_any ("copy", "sync", "move", "--config", "remote:")
| where ProcessCommandLine has_any ("remote:", "http://", "https://", "ftp", "s3", "drive", "mega", "onedrive", "dropbox")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved backup and migration scripts using rclone require a named device, account and destination allow-list.

## Analyst Triage Steps
1. Inspect the triggering DeviceProcessEvents record(s) and pivot on DeviceName, AccountName to validate whether the activity matches an approved change or expected administrative workflow.
2. Quantify data volume, destination domains/IPs, and accessed files or mailboxes to scope potential data loss and identify staging artifacts.

## Containment Steps
1. Block egress destinations or revoke compromised OAuth/sharing tokens, disable affected accounts, and initiate data-breach preservation procedures.
2. Document root cause, preserve supporting DeviceProcessEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
