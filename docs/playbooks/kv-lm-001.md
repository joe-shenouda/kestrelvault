# [KV-LM-001] PsExec or Remote Service Execution Across Endpoints

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1569.002, T1570
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Near-real-time detection of PsExec/PAExec binaries or remote sc.exe service creation targeting UNC host paths for lateral movement.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("psexec.exe", "psexesvc.exe", "paexec.exe", "paexecsvc.exe", "PsExec64.exe")
    or (FileName =~ "sc.exe" and ProcessCommandLine has "\\" and ProcessCommandLine has "create")
| project Timestamp, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Sanctioned remote administration servers and signed deployment tools require a named host exception.

## Analyst Triage Steps
1. Inspect ProcessCommandLine to identify the target host (\\<target>), service name, and remote binary path, and verify whether the initiating account is an authorized administrator.
2. Pivot to the target host's DeviceProcessEvents and SecurityEvent (4697/7045) around Timestamp to determine what payload executed under SYSTEM.

## Containment Steps
1. Isolate both the source workstation and target endpoint in Microsoft Defender for Endpoint if the remote service execution is unauthorized.
2. Stop and delete the rogue Windows service, remove staged binaries from ADMIN$/C$, and rotate credentials for the initiating AccountName.
