# [KV-CA-046] Anomalous Self-Service Password Reset Verification Failures

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** CredentialAccess
- **Techniques:** T1110.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled CredentialAccess detection for Anomalous Self-Service Password Reset Verification Failures using SigninLogs (MITRE ATT&CK T1110.001), correlating Account (SampleUser).

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `SampleUser`

## Detection Query (KQL)
```kql
SigninLogs
| where TimeGenerated > ago(1h)
| where ResultType != "0"
| where AppDisplayName has_any ("Self-Service Password Reset", "Self-service password reset", "Password Reset")
| summarize TimeGenerated = max(TimeGenerated), Failures = count(), Users = dcount(UserPrincipalName), UserList = make_set(UserPrincipalName, 5), IPs = dcount(IPAddress) by AppDisplayName
| where Failures >= 10
| extend SampleUser = tostring(UserList[0])
| project TimeGenerated, AppDisplayName, SampleUser, Failures, Users, IPs
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching anomalous self-service password reset verification failures and record every approved exception in change control.

## Analyst Triage Steps
1. Inspect the triggering SigninLogs record(s) and pivot on SampleUser to validate whether the activity matches an approved change or expected administrative workflow.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting SigninLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
