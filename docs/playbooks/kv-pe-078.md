# [KV-PE-078] SSH Authorized Keys File Modified by Unexpected Process

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1098.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
SSH Authorized Keys File Modified by Unexpected Process. The rule analyzes DeviceFileEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceFileEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:FullName -> `InitiatingProcessAccountName`

## Detection Query (KQL)
```kql
DeviceFileEvents
| where ActionType in~ ("FileCreated", "FileModified", "FileRenamed")
| where FolderPath has_any ("\\.ssh\\", "/.ssh/")
| where FileName in~ ("authorized_keys", "authorized_keys2")
| where InitiatingProcessFileName !in~ ("sshd", "sshd-session", "ssh-keygen", "sshd-keygen", "code.exe", "git.exe", "scp.exe")
| project Timestamp, DeviceName, InitiatingProcessAccountName, FileName, FolderPath, InitiatingProcessFileName, InitiatingProcessCommandLine
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching ssh authorized keys file modified by unexpected process and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the ssh authorized keys file modified by unexpected process alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the ssh authorized keys file modified by unexpected process event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to ssh authorized keys file modified by unexpected process, then rotate credentials used on the host.
