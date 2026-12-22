# [KV-CA-011] Session Continuity From Compliant to Non-Compliant Host

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1550.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Session Continuity From Compliant to Non-Compliant Host. The rule analyzes SigninLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `PrimaryIP`

## Detection Query (KQL)
```kql
SigninLogs
| where TimeGenerated > ago(1h) and ResultType == "0"
| extend ComplianceState = tostring(DeviceDetail.isCompliant)
| where isnotempty(SessionId)
| summarize States = dcount(ComplianceState), StateList = make_set(ComplianceState, 3), IPs = dcount(IPAddress), IPList = make_set(IPAddress, 5) by UserPrincipalName, SessionId
| where States >= 2 and IPs >= 2
| extend PrimaryIP = tostring(IPList[0])
| project UserPrincipalName, SessionId, States, StateList, IPs, PrimaryIP
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching session continuity from compliant to non-compliant host and record every approved exception in change control.

## Analyst Triage Steps
1. Verify with the account owner whether the session continuity from compliant to non-compliant host activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to session continuity from compliant to non-compliant host.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with session continuity from compliant to non-compliant host, and block confirmed malicious infrastructure.
