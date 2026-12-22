# [KV-IA-080] Linux Remote Download Piped Directly Into Shell

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1059.004, T1105
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Near-real-time detection of curl or wget output piped directly into a POSIX shell interpreter.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("sh", "bash", "zsh", "dash")
| where ProcessCommandLine has_any ("curl ", "wget ") and ProcessCommandLine has "|"
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude approved CI/CD build runners or container bootstrap scripts.

## Analyst Triage Steps
1. Extract the remote URL from ProcessCommandLine and review child processes.

## Containment Steps
1. Isolate the Linux host and block the remote hosting domain.
