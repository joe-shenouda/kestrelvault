# [KV-CA-069] Unsigned Driver Loaded Prior to Credential Process Access

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1014
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Near-real-time CredentialAccess detection for Unsigned Driver Loaded Prior to Credential Process Access using DeviceImageLoadEvents (MITRE ATT&CK T1014), correlating Host (DeviceName); Account (AccountName).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceImageLoadEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceImageLoadEvents
| where FileName endswith ".sys"
| where FolderPath has_any ("\\Temp\\", "\\Users\\Public\\", "\\AppData\\", "\\Downloads\\", "\\ProgramData\\")
| project Timestamp, DeviceName, AccountName = InitiatingProcessAccountName, FileName, FolderPath, InitiatingProcessFileName, SHA256
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching unsigned driver loaded prior to credential process access and record every approved exception in change control.

## Analyst Triage Steps
1. Inspect the triggering DeviceImageLoadEvents record(s) and pivot on DeviceName, AccountName to validate whether the activity matches an approved change or expected administrative workflow.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting DeviceImageLoadEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
