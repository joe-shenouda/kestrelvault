# [KV-CA-075] Non-Standard Process Extracting Saved Remote Desktop Secrets

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1555.004, T1021.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Non-Standard Process Extracting Saved Remote Desktop Secrets. The rule analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "reg.exe", "rundll32.exe")
| where ProcessCommandLine has_any ("Microsoft\\Credentials", "TERMSRV", "UnifiedCredentials", "cmdkey /list", "RDP Credentials")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching non-standard process extracting saved remote desktop secrets and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the non-standard process extracting saved remote desktop secrets alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the non-standard process extracting saved remote desktop secrets event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to non-standard process extracting saved remote desktop secrets, then rotate credentials used on the host.
