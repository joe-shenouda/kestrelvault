# [KV-CA-080] Certificate Request Specifying Privileged Subject Alternative Name

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1649
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Scheduled CredentialAccess detection for Certificate Request Specifying Privileged Subject Alternative Name using SecurityEvent (MITRE ATT&CK T1649), correlating Account (TargetUserName); IP (IpAddress); Host (Computer).

## Required Telemetry
- **Connectors:** Windows Security Events via AMA
- **Tables:** `SecurityEvent`
- **Entity mappings:** Account:FullName -> `TargetUserName`, IP:Address -> `IpAddress`, Host:HostName -> `Computer`

## Detection Query (KQL)
```kql
SecurityEvent
| where TimeGenerated > ago(1h)
| where EventID in (4886, 4887)
| where tostring(Attributes) has_any ("SAN", "Subject Alternative Name", "dNSName", "userPrincipalName", "UPN")
| where tostring(Attributes) has_any ("Global Administrator", "Domain Admin", "Enterprise Admin", "administrator", "krbtgt")
| project TimeGenerated, Computer, Requester, TargetUserName, TemplateInternalName, Attributes, IpAddress
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Allow documented certificate migrations only after the CA owner confirms the subject and SAN policy.

## Analyst Triage Steps
1. Inspect the triggering SecurityEvent record(s) and pivot on TargetUserName, IpAddress, Computer to validate whether the activity matches an approved change or expected administrative workflow.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting SecurityEvent evidence for incident response, and add vetted exclusions only after owner sign-off.
