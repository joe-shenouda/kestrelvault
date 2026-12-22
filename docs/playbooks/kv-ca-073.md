# [KV-CA-073] Unexpected Binary Reading Stored Source Control Credentials

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `Medium`
- **Tactics:** CredentialAccess
- **Techniques:** T1552.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Unexpected Binary Reading Stored Source Control Credentials. The rule analyzes DeviceFileEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceFileEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:FullName -> `InitiatingProcessAccountName`

## Detection Query (KQL)
```kql
DeviceFileEvents
| where FileName =~ ".git-credentials" or (FileName in~ ("credentials", "config") and FolderPath has_any ("\\.git\\", "/.git/", "\\.config\\gh\\", "/.config/gh/"))
| where InitiatingProcessFileName !in~ ("git.exe", "git", "gh.exe", "gh", "code.exe", "ssh.exe", "ssh")
| project Timestamp, DeviceName, InitiatingProcessAccountName, FileName, FolderPath, InitiatingProcessFileName, InitiatingProcessCommandLine
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching unexpected binary reading stored source control credentials and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the unexpected binary reading stored source control credentials alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the unexpected binary reading stored source control credentials event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to unexpected binary reading stored source control credentials, then rotate credentials used on the host.
