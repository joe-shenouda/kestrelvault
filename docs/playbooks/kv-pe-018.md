# [KV-PE-018] Unplanned Seamless SSO Account Modification Detected

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1484.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Unplanned Seamless SSO Account Modification Detected. The rule analyzes SecurityEvent telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Windows Security Events via AMA
- **Tables:** `SecurityEvent`
- **Entity mappings:** Account:FullName -> `SubjectUserName`, Host:HostName -> `Computer`

## Detection Query (KQL)
```kql
SecurityEvent
| where TimeGenerated > ago(1h)
| where EventID in (4724, 4742, 4738)
| where TargetUserName has_any ("AZUREADSSOACC", "AZUREADSSOACC$", "SeamlessSSO", "Seamless SSO")
    or AccountName has_any ("AZUREADSSOACC", "AZUREADSSOACC$")
| project TimeGenerated, Computer, EventID, Activity, SubjectUserName, TargetUserName, AccountName, TargetSid, CommandLine
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Entra Connect seamless SSO key rollover must be scheduled with the identity team and confirmed in change control.

## Analyst Triage Steps
1. Verify with the account owner whether the unplanned seamless sso account modification detected activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to unplanned seamless sso account modification detected.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with unplanned seamless sso account modification detected, and block confirmed malicious infrastructure.
