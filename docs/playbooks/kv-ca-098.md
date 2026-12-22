# [KV-CA-098] NTLM Network Logon Burst Across Hosts Using Stolen Hash

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1550.002, T1562.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
NTLM Network Logon Burst Across Hosts Using Stolen Hash. The rule analyzes SecurityEvent telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Windows Security Events via AMA
- **Tables:** `SecurityEvent`
- **Entity mappings:** Account:FullName -> `TargetUserName`, IP:Address -> `IpAddress`

## Detection Query (KQL)
```kql
SecurityEvent
| where TimeGenerated > ago(1h)
| where EventID == 4624 and LogonType == 3 and AuthenticationPackageName =~ "NTLM"
| where not(TargetUserName endswith "$")
| summarize Logons = count(), Hosts = dcount(Computer), HostList = make_set(Computer, 5) by TargetUserName, IpAddress
| where Hosts >= 3
| project TimeGenerated = now(), TargetUserName, IpAddress, Logons, Hosts, HostList
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching ntlm network logon burst across hosts using stolen hash and record every approved exception in change control.

## Analyst Triage Steps
1. Validate the ntlm network logon burst across hosts using stolen hash directory or certificate event against authorized administrative work and change records.
2. Inspect the acting principal, target object, attributes, and related authentication events to confirm scope and intent.

## Containment Steps
1. Remove the unauthorized directory object, permission, or certificate and revoke affected tickets or sessions.
2. Rotate credentials or KRBTGT or CA material if compromise is confirmed, and preserve directory audit evidence.
