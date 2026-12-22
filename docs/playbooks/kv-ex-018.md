# [KV-EX-018] Endpoint Uploading Data to Anonymous File-Sharing Host

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1567.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
NRT Exfiltration detection for Endpoint Uploading Data to Anonymous File-Sharing Host using DeviceProcessEvents (MITRE ATT&CK T1567.002), correlating Host (DeviceName); Account (AccountName).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("megacopy.exe", "megasync.exe", "mega-get.exe", "curl.exe", "curl", "wget.exe", "wget", "rclone.exe")
| where ProcessCommandLine has_any ("mega.nz", "mega.co.nz", "file.io", "transfer.sh", "anonfiles", "gofile.io", "0x0.st", "bashupload.com", "tmpfiles.org", "ufile.io")
| where ProcessCommandLine has_any ("upload", "-F", "-T", "copy", "send", "POST", "PUT")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching endpoint uploading data to anonymous file-sharing host and record every approved exception in change control.

## Analyst Triage Steps
1. Inspect the triggering DeviceProcessEvents record(s) and pivot on DeviceName, AccountName to validate whether the activity matches an approved change or expected administrative workflow.
2. Quantify data volume, destination domains/IPs, and accessed files or mailboxes to scope potential data loss and identify staging artifacts.

## Containment Steps
1. Block egress destinations or revoke compromised OAuth/sharing tokens, disable affected accounts, and initiate data-breach preservation procedures.
2. Document root cause, preserve supporting DeviceProcessEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
