# [KV-CA-093] Enterprise Certificate Authority Private Key Backup or Export

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1552.004, T1649
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Scheduled CredentialAccess detection for Enterprise Certificate Authority Private Key Backup or Export using DeviceProcessEvents (MITRE ATT&CK T1552.004, T1649), correlating Host (DeviceName); Account (AccountName).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where Timestamp > ago(1h)
| where FileName =~ "certutil.exe"
| where ProcessCommandLine has_any ("-backupKey", "-restoreKey", "-exportPFX", "-importPFX", "-backupDB")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved CA backup and restore windows must be change-controlled and tied to the certificate services owner.

## Analyst Triage Steps
1. Inspect the triggering DeviceProcessEvents record(s) and pivot on DeviceName, AccountName to validate whether the activity matches an approved change or expected administrative workflow.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting DeviceProcessEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
