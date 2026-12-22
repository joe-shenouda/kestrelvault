# [KV-CA-049] Coordinated Spray Across Both On-Premises AD and Entra ID

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1078.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled CredentialAccess detection for Coordinated Spray Across Both On-Premises AD and Entra ID using SecurityEvent, SigninLogs (MITRE ATT&CK T1078.004), correlating Account (TargetUserName); IP (SampleIP).

## Required Telemetry
- **Connectors:** Microsoft Entra ID, Windows Security Events via AMA
- **Tables:** `SecurityEvent`, `SigninLogs`
- **Entity mappings:** Account:FullName -> `TargetUserName`, IP:Address -> `SampleIP`

## Detection Query (KQL)
```kql
let CloudFails = SigninLogs
| where TimeGenerated > ago(1h)
| where ResultType in ("50126", "50053")
| summarize CloudFails = count(), CloudAccounts = dcount(UserPrincipalName), CloudIPs = dcount(IPAddress) by UserPrincipalName
| where CloudFails >= 10;
SecurityEvent
| where TimeGenerated > ago(1h)
| where EventID == 4625
| summarize TimeGenerated = max(TimeGenerated), OnPremFails = count(), Hosts = dcount(Computer), SampleIP = any(IpAddress) by TargetUserName
| where OnPremFails >= 10
| join kind=inner (CloudFails) on $left.TargetUserName == $right.UserPrincipalName
| project TimeGenerated, TargetUserName, OnPremFails, CloudFails, CloudAccounts, CloudIPs, Hosts, SampleIP
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Service accounts with documented dual-environment probes need an explicit exception approved by both platform owners.

## Analyst Triage Steps
1. Inspect the triggering SecurityEvent, SigninLogs record(s) and pivot on TargetUserName, SampleIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting SecurityEvent, SigninLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
