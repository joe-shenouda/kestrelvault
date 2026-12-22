# [KV-CA-025] Continued Token Usage After Session Revocation Event

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1550.001, T1528
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled CredentialAccess detection for Continued Token Usage After Session Revocation Event using AuditLogs, SigninLogs (MITRE ATT&CK T1550.001, T1528), correlating Account (UserPrincipalName); IP (IPAddress).

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `AuditLogs`, `SigninLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `IPAddress`

## Detection Query (KQL)
```kql
let Revocations = AuditLogs
| where TimeGenerated > ago(2h) and Result =~ "success"
| where OperationName has_any ("Revoke user sessions", "Revoke sign-in sessions", "Invalidate all refresh tokens", "User revoked all refresh tokens")
| extend UserPrincipalName = tolower(tostring(TargetResources[0].userPrincipalName))
| where isnotempty(UserPrincipalName)
| project RevokeTime = TimeGenerated, UserPrincipalName;
SigninLogs
| where TimeGenerated > ago(1h) and ResultType == "0"
| extend UserPrincipalName = tolower(UserPrincipalName)
| join kind=inner (Revocations) on UserPrincipalName
| where TimeGenerated > RevokeTime
| project TimeGenerated, UserPrincipalName, IPAddress, AppDisplayName, SessionId, RevokeTime
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Allow a documented propagation delay of up to five minutes for session revocation before suppressing a source.

## Analyst Triage Steps
1. Inspect the triggering AuditLogs, SigninLogs record(s) and pivot on UserPrincipalName, IPAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting AuditLogs, SigninLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
