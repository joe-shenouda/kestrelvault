# [KV-LM-027] Single User Pivoting Across Multiple VMs via Bastion

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1021.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Single User Pivoting Across Multiple VMs via Bastion. Analyzes MicrosoftAzureBastionAuditLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Bastion
- **Tables:** `MicrosoftAzureBastionAuditLogs`
- **Entity mappings:** Account:FullName -> `UserEmail`, IP:Address -> `ClientIpAddress`

## Detection Query (KQL)
```kql
MicrosoftAzureBastionAuditLogs
| where TimeGenerated > ago(1h)
| summarize VMs = dcount(TargetResourceId), VmList = make_set(TargetResourceId, 5), Sessions = count() by UserEmail, ClientIpAddress
| where VMs >= 3
| project TimeGenerated = now(), UserEmail, ClientIpAddress, VMs, Sessions, VmList
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved operations staff who routinely manage multiple VMs through Bastion need a documented exception.

## Analyst Triage Steps
1. Verify with the account owner whether the single user pivoting across multiple vms via bastion activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to single user pivoting across multiple vms via bastion.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with single user pivoting across multiple vms via bastion, and block confirmed malicious infrastructure.
