# [KV-CA-061] Unauthorized Process Accessing Cloud CLI Credential Cache

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1552.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Unauthorized Process Accessing Cloud CLI Credential Cache. The rule analyzes DeviceFileEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceFileEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:FullName -> `InitiatingProcessAccountName`

## Detection Query (KQL)
```kql
DeviceFileEvents
| where FolderPath has_any ("\\.azure\\", "\\.aws\\", "\\.config\\gcloud\\", "\\.kube\\")
| where FileName in~ ("accessTokens.json", "msal_token_cache.json", "credentials", "credentials.json", "application_default_credentials.json", "config")
| where InitiatingProcessFileName in~ ("powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "7z.exe", "WinRAR.exe", "curl.exe", "python.exe", "python3")
| project Timestamp, DeviceName, InitiatingProcessAccountName, FileName, FolderPath, InitiatingProcessFileName, InitiatingProcessCommandLine
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching unauthorized process accessing cloud cli credential cache and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the unauthorized process accessing cloud cli credential cache alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the unauthorized process accessing cloud cli credential cache event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to unauthorized process accessing cloud cli credential cache, then rotate credentials used on the host.
