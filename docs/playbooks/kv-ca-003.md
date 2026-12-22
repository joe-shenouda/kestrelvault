# [KV-CA-003] Session Token Reused From Unmanaged Device

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1550.004, T1528
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Flags sessions that originate on a compliant device and subsequently authenticate from an unmanaged device.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `PrimaryIP`

## Detection Query (KQL)
```kql
SigninLogs
| where TimeGenerated > ago(1h) and ResultType == "0" and isnotempty(OriginalRequestId)
| extend IsCompliant = tostring(DeviceDetail.isCompliant), DeviceId = tostring(DeviceDetail.deviceId)
| summarize ComplianceStates = make_set(IsCompliant), IPs = make_set(IPAddress, 5), Devices = dcount(DeviceId) by UserPrincipalName, OriginalRequestId
| where ComplianceStates has "true" and (ComplianceStates has "false" or ComplianceStates has "")
| extend PrimaryIP = tostring(IPs[0])
| project UserPrincipalName, OriginalRequestId, ComplianceStates, Devices, PrimaryIP
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude test accounts used for Intune compliance enrollment validation.

## Analyst Triage Steps
1. Compare IPAddress and OS fingerprints between the compliant and unmanaged sign-ins.

## Containment Steps
1. Revoke active sessions and require password reset plus re-authentication on a managed host.
