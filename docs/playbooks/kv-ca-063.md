# [KV-CA-063] macOS Security Utility Invoked to Dump Keychain Secrets

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1555.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Near-real-time CredentialAccess detection for macOS Security Utility Invoked to Dump Keychain Secrets using DeviceProcessEvents (MITRE ATT&CK T1555.001), correlating Host (DeviceName); Account (AccountName).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("security", "security.exe")
| where ProcessCommandLine has_any ("dump-keychain", "find-generic-password", "find-internet-password", "export", "keychain")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching macos security utility invoked to dump keychain secrets and record every approved exception in change control.

## Analyst Triage Steps
1. Inspect the triggering DeviceProcessEvents record(s) and pivot on DeviceName, AccountName to validate whether the activity matches an approved change or expected administrative workflow.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting DeviceProcessEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
