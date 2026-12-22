# [KV-CA-027] Single External IP Spraying Invalid Passwords Across Users

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** CredentialAccess
- **Techniques:** T1110.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled CredentialAccess detection for Single External IP Spraying Invalid Passwords Across Users using SigninLogs (MITRE ATT&CK T1110.003), correlating IP (IPAddress); Account (SampleUser).

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** IP:Address -> `IPAddress`, Account:FullName -> `SampleUser`

## Detection Query (KQL)
```kql
let TrustedIPs = _GetWatchlist('kv_trusted_ips') | project IPAddress = tostring(IPAddress);
SigninLogs
| where TimeGenerated > ago(1h)
| where ResultType in ("50126", "50053")
| where isnotempty(IPAddress) and IPAddress !in (TrustedIPs)
| summarize TimeGenerated = max(TimeGenerated), Failures = count(), TargetAccounts = dcount(UserPrincipalName), UserList = make_set(UserPrincipalName, 5) by IPAddress
| where TargetAccounts >= 10 and Failures >= 15
| extend SampleUser = tostring(UserList[0])
| project TimeGenerated, IPAddress, SampleUser, TargetAccounts, Failures
```

## Tuning & Exclusions
- **Watchlists:** `kv_trusted_ips`
- **Guidance:** Exclude verified administrative workflows matching single external ip spraying invalid passwords across users and record every approved exception in change control.

## Analyst Triage Steps
1. Inspect the triggering SigninLogs record(s) and pivot on IPAddress, SampleUser to validate whether the activity matches an approved change or expected administrative workflow. Check allowlist alignment against kv_trusted_ips.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting SigninLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
