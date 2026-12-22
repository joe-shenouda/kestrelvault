# [KV-CA-036] Low-and-Slow Password Spray Clustered by Hosting ASN

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** CredentialAccess
- **Techniques:** T1110.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Low-and-Slow Password Spray Clustered by Hosting ASN. The rule analyzes SigninLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `SampleUser`

## Detection Query (KQL)
```kql
let TrustedASNs = _GetWatchlist('kv_trusted_asns') | project ASN = tostring(AutonomousSystemNumber);
SigninLogs
| where TimeGenerated > ago(1h)
| where ResultType in ("50126", "50053")
| extend ASN = tostring(AutonomousSystemNumber)
| where isnotempty(ASN) and ASN !in (TrustedASNs)
| summarize Failures = count(), Targets = dcount(UserPrincipalName), UserList = make_set(UserPrincipalName, 5), DistinctIPs = dcount(IPAddress) by ASN
| where Targets >= 25 and Failures >= 40
| extend SampleUser = tostring(UserList[0])
| project TimeGenerated = now(), ASN, SampleUser, Targets, Failures, DistinctIPs
```

## Tuning & Exclusions
- **Watchlists:** `kv_trusted_asns`
- **Guidance:** Exclude verified administrative workflows matching low-and-slow password spray clustered by hosting asn and record every approved exception in change control.

## Analyst Triage Steps
1. Compare the low-and-slow password spray clustered by hosting asn control-plane event with an approved change ticket, pipeline run, or deployment window.
2. Review the caller identity, source IP, target resource, and recent role or secret access around the operation.

## Containment Steps
1. Revert the unauthorized cloud configuration change and rotate any credentials, keys, or secrets exposed by it.
2. Restrict the caller or remove the role assignment tied to low-and-slow password spray clustered by hosting asn, then verify logging and alerts remain enabled.
