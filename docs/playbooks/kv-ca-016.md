# [KV-CA-016] Off-Hours MFA Push Notification Burst Against Single User

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** CredentialAccess
- **Techniques:** T1621
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled CredentialAccess detection for Off-Hours MFA Push Notification Burst Against Single User using SigninLogs (MITRE ATT&CK T1621), correlating Account (UserPrincipalName); IP (PrimaryIP).

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `PrimaryIP`

## Detection Query (KQL)
```kql
SigninLogs
| where TimeGenerated > ago(1h) and ResultType in ("500121", "50074")
| where datetime_part("Hour", TimeGenerated) < 7 or datetime_part("Hour", TimeGenerated) >= 19
| summarize TimeGenerated = max(TimeGenerated), Denials = count(), IPs = dcount(IPAddress), IPList = make_set(IPAddress, 5), Apps = dcount(AppDisplayName) by UserPrincipalName
| where Denials >= 5
| extend PrimaryIP = tostring(IPList[0])
| project TimeGenerated, UserPrincipalName, PrimaryIP, Denials, IPs, Apps
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Adjust the after-hours window for legitimate shift workers and on-call accounts approved by HR.

## Analyst Triage Steps
1. Inspect the triggering SigninLogs record(s) and pivot on UserPrincipalName, PrimaryIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting SigninLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
