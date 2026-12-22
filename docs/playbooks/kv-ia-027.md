# [KV-IA-027] B2B Guest Invitation Redeemed From Consumer Mail Provider

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** InitialAccess
- **Techniques:** T1078
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled InitialAccess detection for B2B Guest Invitation Redeemed From Consumer Mail Provider using AuditLogs (MITRE ATT&CK T1078), correlating Account (UserPrincipalName); IP (ActorIP).

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `AuditLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `ActorIP`

## Detection Query (KQL)
```kql
AuditLogs
| where TimeGenerated > ago(1h) and Result =~ "success"
| where OperationName has_any ("Redeem external user invite", "Redeem invitation", "Accept external user invitation", "Invite redemption")
| extend UserPrincipalName = tostring(InitiatedBy.user.userPrincipalName), ActorIP = tostring(InitiatedBy.user.ipAddress)
| where UserPrincipalName has_any ("@gmail.com", "@outlook.com", "@hotmail.com", "@yahoo.com", "@proton.me", "@protonmail.com", "@live.com", "@icloud.com")
| project TimeGenerated, UserPrincipalName, ActorIP, OperationName, TargetApp = tostring(TargetResources[0].displayName)
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Allow-list approved contractor domains through a separate B2B allow-list rather than suppressing consumer domains.

## Analyst Triage Steps
1. Inspect the triggering AuditLogs record(s) and pivot on UserPrincipalName, ActorIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting AuditLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
