# [KV-CA-057] Scripted Enumeration of Windows Credential Manager Vault

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1555.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scripted Enumeration of Windows Credential Manager Vault. The rule analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("vaultcmd.exe", "powershell.exe", "pwsh.exe")
| where ProcessCommandLine has_any ("/listcreds", "Get-StoredCredential", "Windows.Security.Credentials", "CredEnumerate", "vaultcmd")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching scripted enumeration of windows credential manager vault and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the scripted enumeration of windows credential manager vault alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the scripted enumeration of windows credential manager vault event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to scripted enumeration of windows credential manager vault, then rotate credentials used on the host.
