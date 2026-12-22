# [KV-CA-039] Valid Password Verified by Spraying IP Blocked Only at MFA

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1110.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled CredentialAccess detection for Valid Password Verified by Spraying IP Blocked Only at MFA using SigninLogs (MITRE ATT&CK T1110.003), correlating IP (IPAddress); Account (SampleUser).

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** IP:Address -> `IPAddress`, Account:FullName -> `SampleUser`

## Detection Query (KQL)
```kql
let TrustedIPs = _GetWatchlist('kv_trusted_ips') | project IPAddress = tostring(IPAddress);
SigninLogs
| where TimeGenerated > ago(1h)
| where ResultType in ("50074", "50076", "500121")
| where isnotempty(IPAddress) and IPAddress !in (TrustedIPs)
| summarize TimeGenerated = max(TimeGenerated), ChallengeCount = count(), Targets = dcount(UserPrincipalName), UserList = make_set(UserPrincipalName, 5), Apps = dcount(AppDisplayName) by IPAddress
| where Targets >= 6
| extend SampleUser = tostring(UserList[0])
| project TimeGenerated, IPAddress, SampleUser, Targets, ChallengeCount, Apps
```

## Tuning & Exclusions
- **Watchlists:** `kv_trusted_ips`
- **Guidance:** Add approved penetration-testing and corporate VPN egress addresses to kv_trusted_ips.

## Analyst Triage Steps
1. Inspect the triggering SigninLogs record(s) and pivot on IPAddress, SampleUser to validate whether the activity matches an approved change or expected administrative workflow. Check allowlist alignment against kv_trusted_ips.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting SigninLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
