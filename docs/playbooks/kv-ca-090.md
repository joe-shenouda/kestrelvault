# [KV-CA-090] Workstation Answering Broadcast Name Resolution to Capture Hashes

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1557.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Workstation Answering Broadcast Name Resolution to Capture Hashes. The rule analyzes SecurityEvent telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Windows Security Events via AMA
- **Tables:** `SecurityEvent`
- **Entity mappings:** IP:Address -> `IpAddress`, Host:HostName -> `Workstation`, Account:FullName -> `SampleUser`

## Detection Query (KQL)
```kql
SecurityEvent
| where TimeGenerated > ago(1h)
| where EventID == 4624 and LogonType == 3 and AuthenticationPackageName =~ "NTLM"
| where isnotempty(Workstation) and not(TargetUserName endswith "$")
| summarize Authentications = count(), Accounts = dcount(TargetUserName), AccountList = make_set(TargetUserName, 5) by IpAddress, Workstation
| where Accounts >= 3
| extend SampleUser = tostring(AccountList[0])
| project TimeGenerated = now(), IpAddress, Workstation, SampleUser, Authentications, Accounts
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved vulnerability scanners and print servers should authenticate from dedicated service accounts on allow-listed hosts.

## Analyst Triage Steps
1. Review the workstation answering broadcast name resolution to capture hashes alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate workstation answering broadcast name resolution to capture hashes and determine scope.

## Containment Steps
1. Contain the affected entity associated with workstation answering broadcast name resolution to capture hashes using the least disruptive control and preserve evidence.
2. Remediate the root cause for workstation answering broadcast name resolution to capture hashes, rotate exposed credentials, and document the validation outcome.
