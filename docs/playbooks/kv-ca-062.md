# [KV-CA-062] Unexpected Process Reading Linux Kerberos Ticket Cache

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1558
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Near-real-time CredentialAccess detection for Unexpected Process Reading Linux Kerberos Ticket Cache using DeviceFileEvents (MITRE ATT&CK T1558), correlating Host (DeviceName); Account (InitiatingProcessAccountName).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceFileEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:FullName -> `InitiatingProcessAccountName`

## Detection Query (KQL)
```kql
DeviceFileEvents
| where FileName startswith "krb5cc" or FolderPath has_any ("/tmp/krb5cc", "/run/user/")
| where InitiatingProcessFileName !in~ ("sshd", "sshd-session", "kinit", "sudo", "systemd", "gssproxy")
| project Timestamp, DeviceName, InitiatingProcessAccountName, FileName, FolderPath, InitiatingProcessFileName, InitiatingProcessCommandLine
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching unexpected process reading linux kerberos ticket cache and record every approved exception in change control.

## Analyst Triage Steps
1. Inspect the triggering DeviceFileEvents record(s) and pivot on DeviceName, InitiatingProcessAccountName to validate whether the activity matches an approved change or expected administrative workflow.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting DeviceFileEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
