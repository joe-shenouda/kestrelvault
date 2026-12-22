# [KV-CA-089] Domain Controller Machine Account Initiating Outbound SMB Auth

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1557.001, T1021.002, T1570
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Domain Controller Machine Account Initiating Outbound SMB Auth. The rule analyzes SecurityEvent telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Windows Security Events via AMA
- **Tables:** `SecurityEvent`
- **Entity mappings:** Account:FullName -> `TargetUserName`, IP:Address -> `IpAddress`

## Detection Query (KQL)
```kql
SecurityEvent
| where TimeGenerated > ago(1h)
| where EventID == 4624 and LogonType == 3
| where TargetUserName endswith "$"
| where AuthenticationPackageName =~ "NTLM" or AuthenticationPackageName =~ "Kerberos"
| summarize Authentications = count(), Targets = dcount(Computer), TargetList = make_set(Computer, 5) by TargetUserName, IpAddress
| where Targets >= 3
| project TimeGenerated = now(), TargetUserName, IpAddress, Authentications, Targets, TargetList
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching domain controller machine account initiating outbound smb auth and record every approved exception in change control.

## Analyst Triage Steps
1. Validate the domain controller machine account initiating outbound smb auth directory or certificate event against authorized administrative work and change records.
2. Inspect the acting principal, target object, attributes, and related authentication events to confirm scope and intent.

## Containment Steps
1. Remove the unauthorized directory object, permission, or certificate and revoke affected tickets or sessions.
2. Rotate credentials or KRBTGT or CA material if compromise is confirmed, and preserve directory audit evidence.
