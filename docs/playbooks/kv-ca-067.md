# [KV-CA-067] Network Utility Exporting Cleartext Wireless Profile Keys

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `Medium`
- **Tactics:** CredentialAccess
- **Techniques:** T1552, T1562.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Near-real-time CredentialAccess detection for Network Utility Exporting Cleartext Wireless Profile Keys using DeviceProcessEvents (MITRE ATT&CK T1552, T1562.001), correlating Host (DeviceName); Account (AccountName).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName =~ "netsh.exe"
| where ProcessCommandLine has "wlan"
| where ProcessCommandLine has_any ("key=clear", "show profile", "name=*")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching network utility exporting cleartext wireless profile keys and record every approved exception in change control.

## Analyst Triage Steps
1. Inspect the triggering DeviceProcessEvents record(s) and pivot on DeviceName, AccountName to validate whether the activity matches an approved change or expected administrative workflow.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting DeviceProcessEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
