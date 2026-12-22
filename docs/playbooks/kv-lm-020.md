# [KV-LM-020] Single Account Authenticating to Unusual Host Count

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1021
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Single Account Authenticating to Unusual Host Count. Analyzes IdentityLogonEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `IdentityLogonEvents`
- **Entity mappings:** Account:Name -> `AccountName`, Host:HostName -> `DeviceName`

## Detection Query (KQL)
```kql
IdentityLogonEvents
| where Timestamp > ago(1h)
| where Protocol =~ "Kerberos"
| where isnotempty(DestinationDeviceName)
| summarize Targets = dcount(DestinationDeviceName), TargetList = make_set(DestinationDeviceName, 5), Logons = count() by AccountName, DeviceName
| where Targets >= 15
| project Timestamp = now(), AccountName, DeviceName, Targets, TargetList, Logons
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Service accounts and vulnerability scanners in kv_approved_automation should be excluded after identity review.

## Analyst Triage Steps
1. Verify with the account owner whether the single account authenticating to unusual host count activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to single account authenticating to unusual host count.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with single account authenticating to unusual host count, and block confirmed malicious infrastructure.
