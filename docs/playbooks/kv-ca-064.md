# [KV-CA-064] Non-System Process Reading or Copying Linux Password Shadow

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1003.008
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Non-System Process Reading or Copying Linux Password Shadow. The rule analyzes DeviceFileEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceFileEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:FullName -> `InitiatingProcessAccountName`

## Detection Query (KQL)
```kql
DeviceFileEvents
| where FolderPath has "/etc/"
| where FileName startswith "shadow" or FileName startswith "gshadow"
| where InitiatingProcessFileName !in~ ("passwd", "chage", "useradd", "usermod", "groupadd", "gpasswd", "dpkg", "apt", "unattended-upgrade", "systemd")
| project Timestamp, DeviceName, InitiatingProcessAccountName, FileName, FolderPath, InitiatingProcessFileName, InitiatingProcessCommandLine
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching non-system process reading or copying linux password shadow and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the non-system process reading or copying linux password shadow alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the non-system process reading or copying linux password shadow event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to non-system process reading or copying linux password shadow, then rotate credentials used on the host.
