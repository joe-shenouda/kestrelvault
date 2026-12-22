# [KV-IA-039] External IP Probing Multiple Invalid Tenant Accounts

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** InitialAccess
- **Techniques:** T1110.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled InitialAccess detection for External IP Probing Multiple Invalid Tenant Accounts using SigninLogs (MITRE ATT&CK T1110.003), correlating IP (IPAddress); Account (SampleUser).

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** IP:Address -> `IPAddress`, Account:FullName -> `SampleUser`

## Detection Query (KQL)
```kql
let TrustedIPs = _GetWatchlist('kv_trusted_ips') | project IPAddress = tostring(IPAddress);
SigninLogs
| where TimeGenerated > ago(1h)
| where ResultType in ("50126", "50034", "50053")
| where isnotempty(IPAddress) and IPAddress !in (TrustedIPs)
| summarize TimeGenerated = max(TimeGenerated), Failures = count(), TargetAccounts = dcount(UserPrincipalName), UserList = make_set(UserPrincipalName, 5) by IPAddress
| where TargetAccounts >= 10
| extend SampleUser = tostring(UserList[0])
| project TimeGenerated, IPAddress, SampleUser, TargetAccounts, Failures
```

## Tuning & Exclusions
- **Watchlists:** `kv_trusted_ips`
- **Guidance:** Add penetration-testing and corporate egress ranges to kv_trusted_ips before enabling this rule.

## Analyst Triage Steps
1. Inspect the triggering SigninLogs record(s) and pivot on IPAddress, SampleUser to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting SigninLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
