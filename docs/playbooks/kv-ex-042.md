# [KV-EX-042] Cleartext FTP Client Uploading Files to External Host

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1048.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
NRT Exfiltration detection for Cleartext FTP Client Uploading Files to External Host using DeviceProcessEvents (MITRE ATT&CK T1048.003), correlating Host (DeviceName); Account (AccountName).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("ftp.exe", "ftp", "lftp.exe", "lftp")
| where ProcessCommandLine has_any ("put ", "mput ", "ftp://", "open ", "-e ", "-u ")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Legacy FTP is prohibited for sensitive data; approved lab transfers require a documented host and destination.

## Analyst Triage Steps
1. Inspect the triggering DeviceProcessEvents record(s) and pivot on DeviceName, AccountName to validate whether the activity matches an approved change or expected administrative workflow.
2. Quantify data volume, destination domains/IPs, and accessed files or mailboxes to scope potential data loss and identify staging artifacts.

## Containment Steps
1. Block egress destinations or revoke compromised OAuth/sharing tokens, disable affected accounts, and initiate data-breach preservation procedures.
2. Document root cause, preserve supporting DeviceProcessEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
