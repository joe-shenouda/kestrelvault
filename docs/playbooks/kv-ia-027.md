# [KV-IA-027] B2B Guest Invitation Redeemed From Consumer Mail Provider

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** InitialAccess
- **Techniques:** T1078
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
B2B Guest Invitation Redeemed From Consumer Mail Provider. The rule analyzes AuditLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
1. Verify with the account owner whether the b2b guest invitation redeemed from consumer mail provider activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to b2b guest invitation redeemed from consumer mail provider.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with b2b guest invitation redeemed from consumer mail provider, and block confirmed malicious infrastructure.
