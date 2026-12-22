# [KV-CA-032] Tenant-Wide Surge in Smart Lockout Events

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** CredentialAccess
- **Techniques:** T1110.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled CredentialAccess detection for Tenant-Wide Surge in Smart Lockout Events using SigninLogs (MITRE ATT&CK T1110.003), correlating Account (SampleUser).

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `SampleUser`

## Detection Query (KQL)
```kql
SigninLogs
| where TimeGenerated > ago(30m)
| where ResultType == "50053"
| summarize TimeGenerated = max(TimeGenerated), Lockouts = count(), Users = dcount(UserPrincipalName), UserList = make_set(UserPrincipalName, 5), IPs = dcount(IPAddress) by Location
| where Users >= 8
| extend SampleUser = tostring(UserList[0])
| project TimeGenerated, Location, SampleUser, Lockouts, Users, IPs
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching tenant-wide surge in smart lockout events and record every approved exception in change control.

## Analyst Triage Steps
1. Inspect the triggering SigninLogs record(s) and pivot on SampleUser to validate whether the activity matches an approved change or expected administrative workflow.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting SigninLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
