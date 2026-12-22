# [KV-EX-030] Linux Shred or DD Invoked on Critical System Volumes

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1485
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
NRT Exfiltration detection for Linux Shred or DD Invoked on Critical System Volumes using DeviceProcessEvents (MITRE ATT&CK T1485), correlating Host (DeviceName); Account (AccountName).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("shred", "shred.exe", "dd", "wipe", "srm")
| where ProcessCommandLine has_any ("/dev/sd", "/dev/nvme", "/dev/vd", "/boot", "/etc", "/var/lib", "/home", "/mnt", "/data")
| where ProcessCommandLine has_any ("shred", "dd if=", "wipe", "of=/dev/")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved disk retirement and lab resets must run from dedicated build systems without production data mounts.

## Analyst Triage Steps
1. Inspect the triggering DeviceProcessEvents record(s) and pivot on DeviceName, AccountName to validate whether the activity matches an approved change or expected administrative workflow.
2. Quantify data volume, destination domains/IPs, and accessed files or mailboxes to scope potential data loss and identify staging artifacts.

## Containment Steps
1. Block egress destinations or revoke compromised OAuth/sharing tokens, disable affected accounts, and initiate data-breach preservation procedures.
2. Document root cause, preserve supporting DeviceProcessEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
