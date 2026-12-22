# [KV-CA-036] Low-and-Slow Password Spray Clustered by Hosting ASN

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** CredentialAccess
- **Techniques:** T1110.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled CredentialAccess detection for Low-and-Slow Password Spray Clustered by Hosting ASN using SigninLogs (MITRE ATT&CK T1110.003), correlating Account (SampleUser).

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
| summarize TimeGenerated = max(TimeGenerated), Failures = count(), Targets = dcount(UserPrincipalName), UserList = make_set(UserPrincipalName, 5), DistinctIPs = dcount(IPAddress) by ASN
| where Targets >= 25 and Failures >= 40
| extend SampleUser = tostring(UserList[0])
| project TimeGenerated, ASN, SampleUser, Targets, Failures, DistinctIPs
```

## Tuning & Exclusions
- **Watchlists:** `kv_trusted_asns`
- **Guidance:** Exclude verified administrative workflows matching low-and-slow password spray clustered by hosting asn and record every approved exception in change control.

## Analyst Triage Steps
1. Inspect the triggering SigninLogs record(s) and pivot on SampleUser to validate whether the activity matches an approved change or expected administrative workflow. Check allowlist alignment against kv_trusted_asns.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting SigninLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
