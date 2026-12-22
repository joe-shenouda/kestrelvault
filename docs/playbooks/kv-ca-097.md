# [KV-CA-097] Anomalous S4U Impersonation Ticket Requested for Admin Account

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1558.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled CredentialAccess detection for Anomalous S4U Impersonation Ticket Requested for Admin Account using SecurityEvent (MITRE ATT&CK T1558.001), correlating Account (TargetUserName); IP (IpAddress); Host (Computer).

## Required Telemetry
- **Connectors:** Windows Security Events via AMA
- **Tables:** `SecurityEvent`
- **Entity mappings:** Account:FullName -> `TargetUserName`, IP:Address -> `IpAddress`, Host:HostName -> `Computer`

## Detection Query (KQL)
```kql
SecurityEvent
| where TimeGenerated > ago(1h)
| where EventID == 4769 and Status == "0x0"
| where TargetUserName matches regex @"(?i)(admin|administrator|krbtgt)"
| where Properties has_any ("S4U", "PA-FOR-USER", "FOR-USER")
| project TimeGenerated, Computer, TargetUserName, ServiceName, IpAddress, Properties
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching anomalous s4u impersonation ticket requested for admin account and record every approved exception in change control.

## Analyst Triage Steps
1. Inspect the triggering SecurityEvent record(s) and pivot on TargetUserName, IpAddress, Computer to validate whether the activity matches an approved change or expected administrative workflow.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting SecurityEvent evidence for incident response, and add vetted exclusions only after owner sign-off.
