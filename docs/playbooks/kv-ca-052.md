# [KV-CA-052] Signed Utility Invoked to Dump Credential Process Memory

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1003.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Near-real-time detection of native or signed utilities targeting the local credential process for memory dumps.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("rundll32.exe", "procdump.exe", "procdump64.exe", "createdump.exe", "sqldumper.exe")
| where ProcessCommandLine has_any ("MiniDump", "comsvcs", "lsass", "-ma")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified crash-dump debugging tools only on designated engineering hosts.

## Analyst Triage Steps
1. Inspect ProcessCommandLine for output dump file paths and check for subsequent file exfiltration.

## Containment Steps
1. Isolate DeviceName immediately and rotate credentials for all active logon sessions.
