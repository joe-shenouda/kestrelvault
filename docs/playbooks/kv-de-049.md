# [KV-DE-049] Container Process Invoking Host Namespace Entry

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1611
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Container Process Invoking Host Namespace Entry. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("nsenter", "nsenter.exe", "runc", "runc.exe", "docker", "docker.exe", "kubectl", "kubectl.exe", "crictl", "crictl.exe")
| where ProcessCommandLine has_any ("nsenter", "--net=/proc/1/ns/net", "--mnt=/proc/1/ns/mnt", "--pid=/proc/1/ns/pid", "--target 1", "hostPID", "/proc/1/root", "privileged")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Break-glass container debugging is restricted to approved maintenance windows and named platform engineers.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the container process invoking host namespace entry alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the container process invoking host namespace entry event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to container process invoking host namespace entry, then rotate credentials used on the host.
