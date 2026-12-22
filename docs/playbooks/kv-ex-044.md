# [KV-EX-044] Unauthorized Manage-BDE or Encryption Tool Invoked

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1486
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
NRT Exfiltration detection for Unauthorized Manage-BDE or Encryption Tool Invoked using DeviceProcessEvents (MITRE ATT&CK T1486), correlating Host (DeviceName); Account (AccountName).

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
1. Inspect the triggering DeviceProcessEvents record(s) and pivot on DeviceName, AccountName to validate whether the activity matches an approved change or expected administrative workflow.
2. Quantify data volume, destination domains/IPs, and accessed files or mailboxes to scope potential data loss and identify staging artifacts.

## Containment Steps
1. Block egress destinations or revoke compromised OAuth/sharing tokens, disable affected accounts, and initiate data-breach preservation procedures.
2. Document root cause, preserve supporting DeviceProcessEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
