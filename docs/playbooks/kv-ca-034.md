# [KV-CA-034] Automated Password Spray via ROPC OAuth Endpoint

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1110.003, T1098.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled CredentialAccess detection for Automated Password Spray via ROPC OAuth Endpoint using SigninLogs (MITRE ATT&CK T1110.003, T1098.001), correlating IP (IPAddress); Account (SampleUser).

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** IP:Address -> `IPAddress`, Account:FullName -> `SampleUser`

## Detection Query (KQL)
```kql
SigninLogs
| where TimeGenerated > ago(1h)
| where ResultType in ("50126", "50053")
| where AuthenticationProtocol in~ ("roPC", "ropc")
| summarize TimeGenerated = max(TimeGenerated), Failures = count(), Targets = dcount(UserPrincipalName), UserList = make_set(UserPrincipalName, 5) by IPAddress
| where Targets >= 8
| extend SampleUser = tostring(UserList[0])
| project TimeGenerated, IPAddress, SampleUser, Targets, Failures
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching automated password spray via ropc oauth endpoint and record every approved exception in change control.

## Analyst Triage Steps
1. Inspect the triggering SigninLogs record(s) and pivot on IPAddress, SampleUser to validate whether the activity matches an approved change or expected administrative workflow.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting SigninLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
