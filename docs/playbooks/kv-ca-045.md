# [KV-CA-045] Exchange Web Services Targeted Password Spray

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** CredentialAccess
- **Techniques:** T1110.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Exchange Web Services Targeted Password Spray. The rule analyzes SigninLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
| where AppDisplayName has_any ("Exchange Online", "Office 365 Exchange Online", "Exchange Web Services")
| where isnotempty(IPAddress) and IPAddress !in (TrustedIPs)
| summarize Failures = count(), Targets = dcount(UserPrincipalName), UserList = make_set(UserPrincipalName, 5) by IPAddress
| where Targets >= 6
| extend SampleUser = tostring(UserList[0])
| project TimeGenerated = now(), IPAddress, SampleUser, Targets, Failures
```

## Tuning & Exclusions
- **Watchlists:** `kv_trusted_ips`
- **Guidance:** Exclude verified administrative workflows matching exchange web services targeted password spray and record every approved exception in change control.

## Analyst Triage Steps
1. Compare the exchange web services targeted password spray change with approved mailbox, Teams, or workflow administration for the mapped user.
2. Inspect the affected mailbox rules, delegation, connectors, and sharing settings to identify what was added or changed.

## Containment Steps
1. Revert the unauthorized mailbox, transport, or workflow configuration and preserve the audit record.
2. Revoke sessions and reset credentials for the mailbox owner if the change was unauthorized, then monitor for re-creation.
